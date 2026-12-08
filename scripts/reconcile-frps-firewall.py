#!/usr/bin/python3 -I
"""Continuously reconcile explicit FRP endpoints using live, locked FRPC evidence."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import signal
import sqlite3
import stat
import subprocess
import sys
import time
import tomllib
import uuid

POLICY = Path("/etc/frp-manager/frps-firewall-automation.json")
COORDINATOR = Path("/etc/frp-manager/firewall-coordinator.json")
FIREWALL = "/usr/local/sbin/frp-manager-firewall"
INSPECTOR = "/usr/local/sbin/frp-manager-retirement-watch"
WORKER = "/usr/local/sbin/frp-manager-apply-tunnel"
COMMAND = "/usr/local/sbin/frp-manager-firewall-reconcile receiver"
MAX_PACKET = 65536
MAX_AGE = 20
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
MODE = "continuous"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def triple(value):
    require(type(value) is list and len(value) == 3, "Invalid FRP endpoint evidence")
    name, protocol, port = value
    require(type(name) is str and NAME.fullmatch(name) and protocol in ("tcp", "udp")
            and type(port) is int and 1 <= port <= 65535, "Invalid FRP endpoint evidence")
    return name, protocol, port


def inventory(config):
    require(not config.get("includes"), "FRPC includes require a complete inventory")
    proxies = config.get("proxies", [])
    require(type(proxies) is list and len(proxies) <= 128, "FRPC inventory exceeds limit")
    result = [triple([p.get("name"), p.get("type"), p.get("remotePort")]) for p in proxies]
    require(len({x[0].lower() for x in result}) == len(result)
            and len({x[1:] for x in result}) == len(result), "Duplicate FRPC proxy name or endpoint")
    return result


def unambiguously_removed(before, after, name):
    """Recognize a delete operation that removed exactly one complete proxy."""
    proxies = before.get("proxies", [])
    matches = [p for p in proxies if p.get("name") == name]
    if len(matches) != 1:
        return None
    original = dict(before)
    original["proxies"] = [p for p in proxies if p.get("name") != name]
    if not original["proxies"] and "proxies" not in after:
        del original["proxies"]
    if original != after:
        return None
    proxy = matches[0]
    return triple([proxy.get("name"), proxy.get("type"), proxy.get("remotePort")])


def history_snapshot(db, current):
    versions = db.execute(
        "SELECT id,recorded_at,action,tunnel,sha256,config FROM versions ORDER BY id DESC LIMIT 65"
    ).fetchall()[::-1]
    require(versions and versions[-1][5] == current, "FRPC config does not match history")
    decoded = []
    for version, stamp, action, name, digest, blob in versions:
        require(hashlib.sha256(blob).hexdigest() == digest, "FRPC history digest mismatch")
        decoded.append(tomllib.loads(blob.decode()))
    removals = []
    for i, (version, stamp, action, name, _, _) in enumerate(versions[1:], 1):
        if action != "delete" or versions[i - 1][0] != version - 1:
            continue
        endpoint = unambiguously_removed(decoded[i - 1], decoded[i], name)
        end = versions[i + 1][1] if i + 1 < len(versions) else "9999"
        events = db.execute(
            "SELECT outcome,rollback_failed FROM operation_events WHERE action=? AND tunnel=? "
            "AND recorded_at>=? AND recorded_at<? LIMIT 2", ("delete", name, stamp, end)
        ).fetchall()
        if endpoint and events == [("success", 0)]:
            removals.append([version, list(endpoint)])
    return {"version": versions[-1][0], "digest": versions[-1][4],
            "inventory": [list(x) for x in inventory(decoded[-1])], "deleted": removals}


def read_evidence(inspector, worker):
    history = inspector["STATE"] / "history.db"
    require(not any(os.path.lexists(str(history) + x) for x in ("-wal", "-journal")),
            "FRPC history needs recovery")
    raw = inspector["root_bytes"]
    live = raw(inspector["FRPC"], 2**20)
    with closing(sqlite3.connect(":memory:")) as db:
        db.deserialize(raw(history, 2**26, forbidden=0o077))
        evidence = history_snapshot(db, live)
    first_pid = active_pid("frpc")
    running = worker["status_map"](tomllib.loads(live.decode()))
    require(active_pid("frpc") == first_pid, "FRPC restarted during evidence collection")
    evidence["running"] = [item for item in evidence["inventory"] if running.get((item[1], item[0])) == "running"]
    evidence["observed_at"] = int(time.time())
    return evidence


def active_pid(unit):
    show = subprocess.run(["/usr/bin/systemctl", "show", unit, "-p", "MainPID", "--value"],
                          check=True, capture_output=True, text=True, timeout=5).stdout.strip()
    require(show.isdecimal() and int(show) > 0, "FRPC is unavailable")
    return show


def ssh_exchange(config, packet):
    result = subprocess.run(
        ["/usr/bin/ssh", "-F", "/dev/null", "-T", "-i", config["identity"],
         "-oIdentitiesOnly=yes", "-oStrictHostKeyChecking=yes", "-oBatchMode=yes",
         "-oUserKnownHostsFile=" + config["known_hosts"], "-oGlobalKnownHostsFile=/dev/null",
         "-oConnectTimeout=5", config["destination"], COMMAND],
        input=packet, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45, check=False,
    )
    if result.returncode:
        prefix = b"Synchronization refused: "
        message = result.stderr.strip()
        if message.startswith(prefix) and len(message) < 256 and b"\n" not in message and message.isascii():
            raise ValueError(message[len(prefix):].decode())
        raise ValueError("Pinned OVH SSH transport or receiver unavailable")
    return result.stdout


def coordinate():
    inspector = runpy.run_path(INSPECTOR)
    worker = runpy.run_path(WORKER)
    cfg = json.loads(inspector["root_bytes"](COORDINATOR, 4096, forbidden=0o077))
    require(type(cfg) is dict and set(cfg) == {"destination", "identity", "known_hosts"}
            and all(type(x) is str for x in cfg.values())
            and re.fullmatch(r"[a-z_][a-z0-9_-]*@[A-Za-z0-9][A-Za-z0-9.:-]*", cfg["destination"])
            and all(Path(cfg[key]).is_absolute() for key in ("identity", "known_hosts")), "Invalid coordinator configuration")
    fd = os.open(inspector["LOCK"], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as lock:
        info = os.fstat(lock.fileno())
        require(info.st_uid == 0 and stat.S_ISREG(info.st_mode) and not info.st_mode & 0o022,
                "Untrusted FRPC lock")
        fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        evidence = read_evidence(inspector, worker)
        packet = json.dumps(evidence, separators=(",", ":")).encode()
        require(len(packet) <= MAX_PACKET, "FRPC evidence exceeds limit")
        response = ssh_exchange(cfg, packet)
        require(len(response) <= MAX_PACKET, "OVH response exceeds limit")
        result = json.loads(response)
        require(type(result) is dict, "Invalid OVH response")
        return result


def parse_policy(raw):
    policy = json.loads(raw)
    require(type(policy) is dict and set(policy) == {"version", "apply_enabled", "ipv6", "tcp", "udp", "protected_ports"}
            and type(policy["version"]) is int and policy["version"] == 1
            and type(policy["apply_enabled"]) is bool and type(policy["ipv6"]) is bool, "Invalid automation policy")
    for key in ("tcp", "udp"):
        entries = policy[key]
        require(type(entries) is list and len(entries) <= 32, "Invalid administrator port ranges")
        for entry in entries:
            require(type(entry) is list and len(entry) == 2 and all(type(p) is int for p in entry)
                    and 1 <= entry[0] <= entry[1] <= 65535, "Invalid administrator port range")
    protected = policy["protected_ports"]
    require(type(protected) is list and all(type(p) is int and 1 <= p <= 65535 for p in protected),
            "Invalid infrastructure port list")
    return policy


def evidence_fields(packet, now):
    value = json.loads(packet)
    require(type(value) is dict and set(value) == {"version", "digest", "inventory", "running", "deleted", "observed_at"}
            and type(value["version"]) is int and value["version"] >= 1
            and type(value["digest"]) is str and re.fullmatch(r"[a-f0-9]{64}", value["digest"])
            and type(value["observed_at"]) is int and -2 <= now - value["observed_at"] < MAX_AGE,
            "Stale or invalid FRPC evidence")
    for key in ("inventory", "running", "deleted"):
        require(type(value[key]) is list and len(value[key]) <= 128, "Invalid FRPC evidence collection")
    configured = set(map(triple, value["inventory"]))
    running = set(map(triple, value["running"]))
    require(len({x[0].lower() for x in configured}) == len({x[1:] for x in configured})
            == len(configured) == len(value["inventory"]) and running <= configured, "Ambiguous FRPC evidence")
    deletions = {}
    for entry in value["deleted"]:
        require(type(entry) is list and len(entry) == 2 and type(entry[0]) is int
                and 1 < entry[0] <= value["version"], "Invalid FRPC deletion history")
        endpoint = triple(entry[1])
        deletions[endpoint] = max(deletions.get(endpoint, 0), entry[0])
    return value, configured, running, deletions


def ownership(rows):
    active = {}
    cursor = (0, None)
    intent = None
    for row in rows:
        if row.get("mode") != MODE:
            continue
        event = row.get("event")
        if event == "observed":
            require(row["version"] >= cursor[0]
                    and (row["version"] != cursor[0] or row["digest"] == cursor[1]), "Rewritten automation history")
            cursor = row["version"], row["digest"]
        if event == "intent":
            require(intent is None and row["action"] in ("open", "close"), "Conflicting firewall audit intent")
            intent = row["action"], triple(row["tunnel"]), row["owner"], row["version"]
        if event == "rolled_back":
            require(intent and intent[1:] == (triple(row["tunnel"]), row["owner"], row["version"]),
                    "Rollback audit does not match an intent")
            intent = None
        if event in ("opened", "closed"):
            tunnel = triple(row["tunnel"])
            require(re.fullmatch(r"frp-manager-sync-[a-f0-9]{32}", row["owner"]), "Invalid managed rule owner")
            operation = "open" if event == "opened" else "close"
            require(intent == (operation, tunnel, row["owner"], row["version"]),
                    "Ownership audit does not match an intent")
            intent = None
            if event == "opened":
                require(tunnel[1:] not in active, "Duplicate ownership records")
                active[tunnel[1:]] = tunnel, row["owner"], row["version"]
            else:
                require(tunnel[1:] in active and active[tunnel[1:]][:2] == (tunnel, row["owner"]),
                        "Closing audit does not match an owner")
                del active[tunnel[1:]]
    require(intent is None, "A previous audit intent is unresolved")
    return active, cursor


def plan(f, policy, evidence, active, rules, constraints):
    _, configured, running, deletions = evidence
    ranges, reserved = constraints
    endpoints = {x[1:] for x in configured}
    conflicts, actions = [], []
    def allowed(endpoint):
        proto, port = endpoint
        return (port not in {22, *policy["protected_ports"]} and endpoint not in reserved
                and any(lo <= port <= hi for lo, hi in ranges)
                and any(lo <= port <= hi for lo, hi in policy[proto]))
    known_comments = {f["rule_comment"](item[1], endpoint) for endpoint, item in active.items()}
    require(not any(row.comment.startswith(f["TAG"]) and row.comment not in known_comments for row in rules),
            "Unrecognized managed rule tag; review before synchronization")
    for endpoint, (tunnel, owner, opened_version) in sorted(active.items()):
        owned = f["matching_rules"](rules, [endpoint], owner)
        require(len(owned) == (2 if policy["ipv6"] else 1)
                and f["firewall_state"](rules, endpoint, policy["ipv6"]) == "rule_present",
                "Managed rule ownership or rule families changed")
        if tunnel not in configured:
            if endpoint not in endpoints and allowed(endpoint) and deletions.get(tunnel, 0) > opened_version:
                actions.append(("close", tunnel, owner))
            else:
                conflicts.append(tunnel)
    for tunnel in sorted(running):
        endpoint = tunnel[1:]
        if not allowed(endpoint) or endpoint in active:
            continue
        state = f["firewall_state"](rules, endpoint, policy["ipv6"])
        if state == "missing":
            actions.append(("open", tunnel, None))
        elif state == "conflict":
            conflicts.append(tunnel)
    return actions, conflicts


def persistent_rules(f, endpoint, comment, kernel_rules):
    """Match the exact generated UFW tuple and rule, preserving all other lines."""
    proto, port = endpoint
    result, counts = [], []
    for name, kernel_rule in zip(("user.rules", "user6.rules"), kernel_rules):
        data = f["read_root_file"](Path("/etc/ufw") / name, 2**20).decode()
        lines = [line for line in data.splitlines() if line.strip()]
        indices = [i for i, line in enumerate(lines) if line.startswith(f"### tuple ### allow {proto} {port} ")]
        require(len(indices) <= 1, "Duplicate persisted UFW allowances")
        if indices:
            i = indices[0]
            rulespec = kernel_rule.replace(f" -m {proto}", "")
            require(lines[i].endswith(" in comment=" + comment.encode().hex())
                    and i + 1 < len(lines) and lines[i + 1] == rulespec,
                    "Persisted firewall comment or rule disagrees with ownership")
            del lines[i:i+2]
        result.append(lines)
        counts.append(len(indices))
    return result, counts


def transact(f, run, policy, action, tunnel, owner, rules, snapshot, verify, audit):
    endpoint = tunnel[1:]
    ipv6 = policy["ipv6"]
    port = f["port_spec"](endpoint)
    tag = f["rule_comment"](owner, endpoint)
    add = ("allow", "in", port, "comment", tag)
    delete = ("delete", *add)
    ufw = f["UFW"]
    live = lambda: f["kernel_retirement_snapshot"](run, endpoint, ipv6)
    kernel, exact = live()
    f["check_ufw_rate_limit_baseline"](kernel, ipv6)
    count = int(action == "close")
    require(all(lines.count(rule) == count for lines, rule in zip(kernel, exact)), "Live firewall disagrees with UFW")
    unchanged_kernel = [[line for line in lines if line != rule] for lines, rule in zip(kernel, exact)]
    persisted, persisted_counts = persistent_rules(f, endpoint, tag, exact)
    require(set(persisted_counts) == {count}, "Persisted firewall does not match the live allowance")
    indices = set(f["matching_rules"](rules, [endpoint], owner))
    untouched = [row for i, row in enumerate(rules) if i not in indices]

    def check(expected):
        current = snapshot()
        owned = f["matching_rules"](current, [endpoint], owner)
        require([row for i, row in enumerate(current) if i not in owned] == untouched,
                "Unrelated UFW rules changed")
        live_rules, _ = live()
        require([[line for line in lines if line != rule] for lines, rule in zip(live_rules, exact)] == unchanged_kernel,
                "Unrelated live rules changed")
        counts = [lines.count(rule) for lines, rule in zip(live_rules, exact)]
        current_persisted, stored_counts = persistent_rules(f, endpoint, tag, exact)
        require(current_persisted == persisted, "Unrelated persisted UFW rules changed")
        if expected is not None:
            require(len(owned) == expected * (2 if ipv6 else 1) and set(counts) == set(stored_counts) == {expected},
                    "Incomplete managed rule operation")
        return owned, counts, stored_counts

    args = add if action == "open" else delete
    run(ufw, "--dry-run", *args)
    verify()
    require(snapshot() == rules and live()[0] == kernel
            and persistent_rules(f, endpoint, tag, exact) == (persisted, persisted_counts),
            "Firewall changed after preflight")
    pending = f["STATE"] / "pending.json"
    with pending.open("x") as stream:
        f["durable_write"](stream, json.dumps({"action": action, "owner": owner, "tunnel": tunnel}))
    f["fsync_state"]()
    try:
        audit("intent", action=action, tunnel=tunnel, owner=owner, comment=tag)
        verify()
        run(ufw, *args)
        check(1-count)
        verify()
        audit("opened" if action == "open" else "closed", tunnel=tunnel, owner=owner)
    except (ValueError, OSError, KeyboardInterrupt) as error:
        try:
            owned, counts, stored_counts = check(None)
            require(all(n <= 1 for n in counts), "Unexpected live duplicates during rollback")
            if len(owned) != count * (2 if ipv6 else 1) or set(counts) != {count} or set(stored_counts) != {count}:
                audit("restore_intent", tunnel=tunnel, owner=owner)
                run(ufw, *(delete if action == "open" else add))
            check(count)
            audit("rolled_back", tunnel=tunnel, owner=owner)
        except (ValueError, OSError, KeyboardInterrupt) as rollback_error:
            audit("rollback_failed", tunnel=tunnel, owner=owner)
            raise ValueError("Rollback could not be verified; pending transaction retained") from rollback_error
        pending.unlink()
        f["fsync_state"]()
        raise ValueError("Firewall transaction failed and was rolled back") from error
    pending.unlink()
    f["fsync_state"]()


def reconcile(f, packet, dry_run=False):
    run = f["execute"]
    state = f["STATE"]
    f["trusted_directory"](state)
    read = f["read_root_file"]
    with f["open_state_file"]("sync.lock") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(not os.path.lexists(state / "pending.json"), "A previous transaction requires manual review")
        require(not os.path.lexists(f["RETIRE_POLICY"]), "Pilot policy is still installed")
        former = f["load_policy"]()
        require(not former.apply_enabled and not former.write_ports, "Legacy addition must remain read-only")
        raw = read(POLICY, 16384, private=True)
        policy = parse_policy(raw)
        require(former.ipv6 == policy["ipv6"], "Automation IPv6 policy disagrees with observation")
        evidence = evidence_fields(packet, int(time.time()))
        value = evidence[0]
        audit_log = state / "automation.jsonl"
        rows = (json.loads(row) for row in read(audit_log, 2**20, private=True).splitlines()) if audit_log.exists() else ()
        active, cursor = ownership(rows)
        require(value["version"] > cursor[0] or (value["version"], value["digest"]) == cursor,
                "FRPC version regressed or its digest changed")
        frps_hash = read(f["FRPS"], 65536)
        constraints = f["frps_constraints"](frps_hash)
        snapshot = lambda: f["firewall_snapshot"](run, policy["ipv6"])
        rules = snapshot()
        actions, conflicts = plan(f, policy, evidence, active, rules, constraints)
        pid, listeners = f["listener_states"](run, [item[1][1:] for item in actions])
        eligible = []
        for action, tunnel, owner in actions:
            if listeners[tunnel[1:]] == ("frps" if action == "open" else "absent"):
                eligible.append((action, tunnel, owner))
            else:
                conflicts.append(tunnel)
        report = {"apply_enabled": policy["apply_enabled"], "actions": eligible, "conflicts": conflicts,
                  "frpc_version": value["version"], "managed": len(active)}
        if dry_run or not policy["apply_enabled"]:
            for action, tunnel, owner in eligible:
                args = ("delete",) if action == "close" else ()
                tag = f["rule_comment"](owner or f["TAG"] + "0"*32, tunnel[1:])
                run(f["UFW"], "--dry-run", *args, "allow", "in", f["port_spec"](tunnel[1:]), "comment", tag)
            return report
        with f["open_state_file"]("automation.jsonl") as stream:
            def audit(event, **details):
                f["durable_write"](stream, json.dumps({"time": datetime.now(timezone.utc).isoformat(),
                    "mode": MODE, "event": event, "version": value["version"], "digest": value["digest"],
                    **details}, separators=(",", ":")))
            if value["version"] > cursor[0]:
                audit("observed")
            if eligible:
                action, tunnel, owner = eligible[0]
                def verify():
                    evidence_fields(packet, int(time.time()))
                    endpoint = tunnel[1:]
                    require(read(POLICY, 16384, private=True) == raw and f["load_policy"]() == former
                            and not os.path.lexists(f["RETIRE_POLICY"]) and read(f["FRPS"], 65536) == frps_hash
                            and f["listener_states"](run, [endpoint]) == (pid, {endpoint: listeners[endpoint]}),
                            "Policy or FRPS listener changed during apply")
                owner = owner or f["TAG"] + uuid.uuid4().hex
                transact(f, run, policy, action, tunnel, owner, rules, snapshot, verify, audit)
                report["completed"] = [action, tunnel, owner]
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("mode", choices=("coordinate", "receiver", "dry-run"))
    args = parser.parse_args()
    require(os.geteuid() == 0, "Root-owned service required")
    os.umask(0o077)
    try:
        if args.mode == "coordinate":
            result = coordinate()
        else:
            signal.alarm(12)
            packet = sys.stdin.buffer.read(MAX_PACKET + 1)
            signal.alarm(0)
            require(len(packet) <= MAX_PACKET, "Input exceeds evidence limit")
            result = reconcile(runpy.run_path(FIREWALL), packet, dry_run=args.mode == "dry-run")
        print(json.dumps(result, separators=(",", ":")))
    except (ValueError, OSError, subprocess.SubprocessError, sqlite3.Error) as error:
        # Remote input and private application data are never included in the error.
        reason = error.args[0] if type(error) is ValueError else "FRP evidence, transport, or firewall unavailable"
        print(f"Synchronization refused: {reason}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
