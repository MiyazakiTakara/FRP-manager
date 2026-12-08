#!/usr/bin/python3 -I
"""Reconcile explicitly approved FRPS port rules on the local UFW host."""
import argparse
from collections import Counter
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
import uuid
from datetime import datetime, timezone
from typing import NamedTuple

POLICY = Path("/etc/frp-manager/frps-firewall.json")
RETIRE_POLICY = Path("/etc/frp-manager/frps-firewall-retire.json")
FRPS = Path("/etc/frp/frps.toml")
UFW_DEFAULTS = Path("/etc/default/ufw")
STATE = Path("/var/lib/frp-manager-firewall")
UFW = "/usr/sbin/ufw"
SYSTEMCTL = "/usr/bin/systemctl"
SS = "/usr/bin/ss"
ROW = re.compile(r"(.+?)\s+(ALLOW|DENY|REJECT|LIMIT) (IN|OUT|FWD)\s{2,}(.+)")
PORTS = re.compile(r"([0-9,:]+)(?:/(tcp|udp))?(?:\s|$)")
TAG = "frp-manager-sync-"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


class Refused(ValueError):
    """Fixed, safe diagnostic describing a failed precondition."""


class Rule(NamedTuple):
    destination: str
    action: str
    direction: str
    source: str
    comment: str


def trusted_directory(path):
    for directory in (path, *path.parents):
        info = directory.lstat()
        if info.st_uid != 0 or info.st_mode & 0o022 or not stat.S_ISDIR(info.st_mode):
            raise Refused("Untrusted configuration or state directory")


def read_root_file(path, limit, private=False):
    trusted_directory(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        forbidden = 0o077 if private else 0o022
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & forbidden:
            raise Refused("Untrusted configuration file ownership or permissions")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise Refused("Configuration file exceeds size limit")
    return data


def unique_object(items):
    result = {}
    for key, value in items:
        if key in result:
            raise Refused("Duplicate policy field")
        result[key] = value
    return result


def port_number(value):
    return type(value) is int and 1 <= value <= 65535


class Policy(NamedTuple):
    apply_enabled: bool
    ipv6: bool
    ports: list
    write_ports: list


def parse_endpoints(entries):
    if type(entries) is not list or len(entries) > 32:
        raise Refused("Invalid firewall policy endpoint list")
    endpoints = set()
    for entry in entries:
        if (type(entry) is not dict or set(entry) != {"protocol", "port"}
                or entry["protocol"] not in ("tcp", "udp") or not port_number(entry["port"])):
            raise Refused("Invalid TCP/UDP policy entry")
        endpoint = (entry["protocol"], entry["port"])
        if endpoint in endpoints:
            raise Refused("Duplicate firewall policy endpoint")
        endpoints.add(endpoint)
    return sorted(endpoints)


def parse_policy(raw):
    policy = json.loads(raw, object_pairs_hook=unique_object)
    fields = {"version", "apply_enabled", "ipv6", "ports"}
    if (type(policy) is not dict or type(policy.get("version")) is not int
            or policy["version"] not in (1, 2)):
        raise Refused("Invalid firewall policy schema")
    version = policy["version"]
    if version == 2:
        fields.add("write_ports")
    if (set(policy) != fields or type(policy["apply_enabled"]) is not bool
            or type(policy["ipv6"]) is not bool):
        raise Refused("Invalid firewall policy schema")
    ports = parse_endpoints(policy["ports"])
    write_ports = ports if version == 1 else parse_endpoints(policy["write_ports"])
    if not set(write_ports) <= set(ports):
        raise Refused("Writable endpoints must also appear in the observation policy")
    return Policy(policy["apply_enabled"], policy["ipv6"], ports, write_ports)


def load_policy():
    try:
        return parse_policy(read_root_file(POLICY, 16384, private=True))
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise Refused("Malformed firewall policy") from exc


def execute(binary, *args):
    try:
        result = subprocess.run(
            [binary, *args], env=ENV, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=5, check=False,
        )
    except (OSError, subprocess.TimeoutExpired, UnicodeError) as exc:
        raise Refused(f"{Path(binary).name} unavailable or timed out") from exc
    if result.returncode or result.stderr.strip() or len(result.stdout) > 1024 * 1024:
        raise Refused(f"{Path(binary).name} command failed or returned unexpected output")
    return result.stdout


def verbose_rules(output):
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if (not lines or lines[0] != "Status: active"
            or len(lines) < 3 or not re.match(r"^Default: (?:deny|reject) \(incoming\),", lines[2])):
        raise Refused("UFW must be active with a deny/reject incoming default")
    if len(lines) < 4 or not lines[1].startswith("Logging: ") or not lines[3].startswith("New profiles: "):
        raise Refused("Unrecognized UFW verbose status")
    lines = lines[4:]
    if lines:
        if len(lines) < 2 or lines[0].split() != ["To", "Action", "From"] or lines[1].split() != ["--", "------", "----"]:
            raise Refused("Unrecognized UFW rule table")
        lines = lines[2:]
    rules = []
    for line in lines:
        body, _, comment = line.partition(" # ")
        match = ROW.fullmatch(body.rstrip())
        if not match:
            raise Refused("Unrecognized UFW rule")
        rules.append(Rule(*match.groups(), comment))
    return rules


def firewall_snapshot(run, ipv6):
    defaults = read_root_file(UFW_DEFAULTS, 16384).decode()
    settings = re.findall(r"^\s*IPV6\s*=\s*(yes|no)\s*(?:#.*)?$", defaults, re.MULTILINE)
    if settings != ["yes" if ipv6 else "no"]:
        raise Refused("UFW IPv6 setting differs from the policy")
    rules = verbose_rules(run(UFW, "status", "verbose"))
    if not ipv6 and any("(v6)" in rule.destination or "(v6)" in rule.source for rule in rules):
        raise Refused("UFW shows IPv6 rules despite the IPv4-only policy")
    return rules


def rule_relation(rule, endpoint):
    """Return whether an inbound rule is the exact public allowance or overlaps."""
    if rule.direction != "IN":
        return None
    protocol, port = endpoint
    match = PORTS.match(rule.destination)
    if not match:
        # A destination IP, Anywhere or an unknown profile might cover the port.
        return "overlap"
    if match[2] and match[2] != protocol:
        return None
    for part in match[1].split(","):
        bounds = part.split(":")
        if len(bounds) > 2 or any(not item for item in bounds):
            return "overlap"
        low, high = int(bounds[0]), int(bounds[-1])
        if low <= port <= high:
            expected = f"{port}/{protocol}"
            for family, suffix in (("ipv4", ""), ("ipv6", " (v6)")):
                if (rule.destination == expected + suffix and rule.source == "Anywhere" + suffix
                        and rule.action == "ALLOW"):
                    return family
            return "overlap"
    return None


def firewall_state(rules, endpoint, ipv6):
    expected = Counter({"ipv4": 1, **({"ipv6": 1} if ipv6 else {})})
    matches = Counter(relation for rule in rules if (relation := rule_relation(rule, endpoint)))
    if matches == expected:
        return "rule_present"
    return "conflict" if matches else "missing"


def frps_constraints(raw):
    if b"{{" in raw:
        raise Refused("Templated FRPS configuration requires manual review")
    try:
        config = tomllib.loads(raw.decode())
    except (UnicodeError, tomllib.TOMLDecodeError, RecursionError) as exc:
        raise Refused("Malformed FRPS configuration") from exc
    allowed = config.get("allowPorts")
    if not isinstance(allowed, list) or not allowed:
        raise Refused("FRPS must have an explicit allowPorts list")
    ranges = []
    for item in allowed:
        if isinstance(item, dict) and set(item) == {"single"} and port_number(item["single"]):
            ranges.append((item["single"], item["single"]))
        elif (isinstance(item, dict) and set(item) == {"start", "end"}
              and all(port_number(item[key]) for key in item) and item["start"] <= item["end"]):
            ranges.append((item["start"], item["end"]))
        else:
            raise Refused("Invalid FRPS allowPorts entry")
    reserved = set()
    web, gateway = config.get("webServer", {}), config.get("sshTunnelGateway", {})
    if not isinstance(web, dict) or not isinstance(gateway, dict):
        raise Refused("Invalid FRPS listener configuration")
    for protocol, ports in (
        ("tcp", [config.get("bindPort", 7000), config.get("vhostHTTPPort", 0),
                 config.get("vhostHTTPSPort", 0), config.get("tcpmuxHTTPConnectPort", 0),
                 web.get("port", 0), gateway.get("bindPort", 0)]),
        ("udp", [config.get("kcpBindPort", 0), config.get("quicBindPort", 0)]),
    ):
        for port in ports:
            if type(port) is not int or not 0 <= port <= 65535:
                raise Refused("Invalid FRPS listener port")
            if port:
                reserved.add((protocol, port))
    return sorted(set(ranges)), sorted(reserved)


def listener_states(run, endpoints):
    pid = run(SYSTEMCTL, "show", "--property=MainPID", "--value", "frps.service").strip()
    if not re.fullmatch(r"[1-9][0-9]*", pid):
        raise Refused("FRPS main process is unavailable")
    listeners = {endpoint: [] for endpoint in endpoints}
    for line in run(SS, "-H", "-O", "-l", "-n", "-t", "-u", "-p").splitlines():
        fields = line.split(maxsplit=6)
        if len(fields) < 6 or fields[0] not in ("tcp", "udp"):
            raise Refused("Unrecognized socket listing")
        address, sep, port = fields[4].rpartition(":")
        if not sep or not port.isascii() or not port.isdecimal():
            raise Refused("Unrecognized listening socket port")
        endpoint = fields[0], int(port)
        if endpoint in listeners:
            owners = set(re.findall(r"\bpid=([0-9]+),", fields[6])) if len(fields) == 7 else set()
            address = address.strip("[]").split("%", 1)[0]
            if address == "*":
                public_bind = True
            else:
                try:
                    ip = ipaddress.ip_address(address)
                except ValueError as exc:
                    raise Refused("Unrecognized FRPS listening address") from exc
                mapped = getattr(ip, "ipv4_mapped", None)
                public_bind = not (mapped or ip).is_loopback
            listeners[endpoint].append((owners == {pid}, public_bind))
    if run(SYSTEMCTL, "show", "--property=MainPID", "--value", "frps.service").strip() != pid:
        raise Refused("FRPS main process changed during preflight")
    states = {}
    for key, sockets in listeners.items():
        if not sockets:
            states[key] = "absent"
        elif not all(owned for owned, _ in sockets):
            states[key] = "conflict"
        else:
            states[key] = "frps" if any(public for _, public in sockets) else "loopback-only"
    return pid, states


def port_spec(endpoint):
    protocol, port = endpoint
    return f"{port}/{protocol}"


def build_plan(run, policy, rules):
    ipv6, endpoints = policy.ipv6, policy.write_ports
    constraints = frps_constraints(read_root_file(FRPS, 65536))
    ranges, reserved = constraints
    states = {endpoint: firewall_state(rules, endpoint, ipv6) for endpoint in endpoints}
    missing = [key for key, value in states.items() if value == "missing"]
    pid, listeners = listener_states(run, missing) if missing else (None, {})
    adds, problems = [], []
    for endpoint, state in states.items():
        spec = port_spec(endpoint)
        if endpoint in reserved:
            problems.append(f"{spec}: reserved FRPS listener")
        elif not any(low <= endpoint[1] <= high for low, high in ranges):
            problems.append(f"{spec}: outside FRPS allowPorts")
        elif state == "conflict":
            problems.append(f"{spec}: overlapping, duplicate, or single-family UFW rule")
        elif state == "missing":
            if listeners[endpoint] == "frps":
                adds.append(endpoint)
            else:
                problems.append(f"{spec}: {listeners[endpoint]} FRPS listener ownership")
    digest = hashlib.sha256(json.dumps(
        [policy, rules, ranges, reserved, pid, adds, problems], separators=(",", ":")
    ).encode()).hexdigest()
    return digest, adds, problems, constraints, pid


def addition(run, endpoint, comment, ipv6, dry_run=False):
    flags = ("--dry-run",) if dry_run else ()
    output = run(UFW, *flags, "allow", "in", port_spec(endpoint), "comment", comment)
    if not dry_run:
        expected = ["Rule added", "Rule added (v6)"] if ipv6 else ["Rule added"]
        if output.splitlines() != expected:
            raise Refused("UFW did not confirm a new rule for each required address family")


def rule_comment(transaction, endpoint):
    return f"{transaction}-{endpoint[0]}-{endpoint[1]}"


def matching_rules(rules, attempted, transaction):
    """Recognize only exact rows created by this invocation's unique comments."""
    owned = []
    comments = {rule_comment(transaction, key): key for key in attempted}
    families = set()
    for i, rule in enumerate(rules):
        if not rule.comment.startswith(transaction + "-"):
            continue
        endpoint = comments.get(rule.comment)
        family = rule_relation(rule, endpoint) if endpoint else None
        if family not in ("ipv4", "ipv6") or (endpoint, family) in families:
            raise Refused("Unexpected transaction rule, manual review required")
        families.add((endpoint, family))
        owned.append(i)
    return owned


def checked_snapshot(snapshot, original, attempted, transaction):
    rules = snapshot()
    owned = matching_rules(rules, attempted, transaction)
    if [rule for i, rule in enumerate(rules) if i not in owned] != original:
        raise Refused("Unrelated UFW rules changed, manual review required")
    return rules, owned


def sync(run, snapshot, original, adds, ipv6, transaction, audit, recheck, finish):
    attempted = []
    expected = original
    try:
        for endpoint in adds:
            recheck([endpoint])
            if snapshot() != expected:
                raise Refused("UFW changed during apply")
            comment = rule_comment(transaction, endpoint)
            audit("add_intent", port=port_spec(endpoint), comment=comment)
            attempted.append(endpoint)
            addition(run, endpoint, comment, ipv6)
            expected, owned = checked_snapshot(snapshot, original, attempted, transaction)
            if (len(owned) != len(attempted) * (2 if ipv6 else 1)
                    or any(firewall_state(expected, key, ipv6) != "rule_present" for key in attempted)):
                raise Refused("UFW did not install the expected tagged rules")
            audit("add_verified", port=port_spec(endpoint))
        recheck(adds)
        if snapshot() != expected:
            raise Refused("UFW changed before final verification")
        audit("applied", ports=[port_spec(key) for key in adds])
        finish()
        return expected
    except (ValueError, OSError, KeyboardInterrupt) as exc:
        reason = str(exc) if isinstance(exc, Refused) else "Apply interrupted or configuration/state read failed"
        try:
            for endpoint in reversed(attempted):
                rules, owned = checked_snapshot(snapshot, original, attempted, transaction)
                comment = rule_comment(transaction, endpoint)
                indices = {index for index in owned if rules[index].comment == comment}
                if not indices:
                    continue
                audit("rollback_delete_intent", comment=comment, port=port_spec(endpoint))
                if snapshot() != rules:
                    raise Refused("UFW changed before rollback delete")
                run(UFW, "delete", "allow", "in", port_spec(endpoint), "comment", comment)
                if snapshot() != [rule for i, rule in enumerate(rules) if i not in indices]:
                    raise Refused("UFW rollback delete did not match expected state")
            audit("rolled_back", reason=reason)
            finish()
        except (ValueError, OSError, KeyboardInterrupt) as rollback_error:
            audit("rollback_failed", reason="Inspect pending transaction and UFW rules")
            raise Refused("Rollback incomplete; manual review required") from rollback_error
        raise Refused(reason + "; transaction rolled back") from exc


def report(policy, rules):
    return {"available": True, "scope": "ufw_user_rules",
            "ports": [{"protocol": protocol, "port": port,
                       "state": firewall_state(rules, (protocol, port), policy.ipv6)}
                      for protocol, port in policy.ports]}


def durable_write(handle, data):
    handle.write(data + "\n")
    handle.flush()
    os.fsync(handle.fileno())


def fsync_state():
    fd = os.open(STATE, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def open_state_file(name):
    fd = os.open(STATE / name, os.O_WRONLY | os.O_APPEND | os.O_CREAT |
                 os.O_NONBLOCK | os.O_NOFOLLOW, 0o600)
    stream = os.fdopen(fd, "a")
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        stream.close()
        raise Refused("Untrusted firewall state file")
    return stream


def valid_digest(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def retirement_policy():
    value = json.loads(read_root_file(RETIRE_POLICY, 4096, private=True), object_pairs_hook=unique_object)
    fields = {"version", "apply_enabled", "ipv6", "tunnel", "protocol", "port", "owner",
              "baseline_version", "baseline_sha256", "approval", "issued_at", "expires_at"}
    if (type(value) is not dict or set(value) != fields
            or type(value["version"]) is not int or value["version"] != 2
            or type(value["apply_enabled"]) is not bool or type(value["ipv6"]) is not bool
            or type(value["tunnel"]) is not str
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", value["tunnel"]) is None
            or value["protocol"] not in ("tcp", "udp") or not port_number(value["port"])
            or type(value["owner"]) is not str
            or re.fullmatch(TAG + r"[a-f0-9]{32}", value["owner"]) is None
            or type(value["baseline_version"]) is not int or value["baseline_version"] < 1
            or not valid_digest(value["baseline_sha256"])
            or type(value["approval"]) is not str
            or re.fullmatch(r"[a-f0-9]{32}", value["approval"]) is None
            or type(value["issued_at"]) is not int or type(value["expires_at"]) is not int
            or not 0 < value["expires_at"] - value["issued_at"] <= 600):
        raise Refused("Invalid retirement policy; a version 2 time-bounded approval is required")
    return value


def retirement_active(policy, now=None):
    if now is None:
        now = int(time.time())
    return policy["apply_enabled"] and policy["issued_at"] <= now < policy["expires_at"]


def expire_retirement(audit):
    try:
        policy = retirement_policy()
    except FileNotFoundError:
        return {"configured": False}, False
    if policy["apply_enabled"] and int(time.time()) >= policy["expires_at"]:
        policy["apply_enabled"] = False
        with tempfile.NamedTemporaryFile(mode="w", dir=RETIRE_POLICY.parent, delete=False) as handle:
            staged = Path(handle.name)
            durable_write(handle, json.dumps(policy, separators=(",", ":")))
        try:
            os.replace(staged, RETIRE_POLICY)
        finally:
            staged.unlink(missing_ok=True)
        fd = os.open(RETIRE_POLICY.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        audit("retirement_expired", approval=policy["approval"], owner=policy["owner"])
    return {"configured": True, "apply_enabled": policy["apply_enabled"],
            "approval_active": retirement_active(policy)}, False


def retirement_result():
    policy = retirement_policy()
    rows = (json.loads(line) for line in read_root_file(STATE / "audit.jsonl", 2**20, private=True).splitlines())
    events = [row for row in rows if row.get("approval") == policy["approval"]
              and row.get("owner") == policy["owner"]]
    pending = os.path.lexists(STATE / "pending.json")
    result = "uncertain" if pending else "waiting"
    terminal = [row for row in events if row.get("event") in {
        "retired", "retirement_rolled_back", "retirement_rollback_failed", "retirement_delete_intent",
    }]
    if terminal and not pending:
        result = {"retired": "retired", "retirement_rolled_back": "rolled_back"}.get(
            terminal[-1]["event"], "uncertain")
    return {"outcome": result, "pending": pending, "approval": policy["approval"],
            "plan": terminal[-1].get("plan") if terminal else None,
            "approval_active": retirement_active(policy)}


def kernel_retirement_snapshot(run, endpoint, ipv6):
    protocol, port = endpoint
    result, target = [], []
    commands = [("/usr/sbin/iptables-save", "ufw-user-input")]
    if ipv6:
        commands.append(("/usr/sbin/ip6tables-save", "ufw6-user-input"))
    for binary, chain in commands:
        chains = {}
        for line in run(binary, "-t", "filter").splitlines():
            if line.startswith(":"):
                normalized = re.sub(r"^(:[^[]*)\[[0-9]+:[0-9]+\]$", r"\1[0:0]", line)
                name = line[1:].split()[0]
                if name in chains:
                    raise Refused("Duplicate live firewall chain")
                chains[name] = [normalized]
            elif line.startswith("-A "):
                name = line.split()[1]
                if name not in chains:
                    raise Refused("Live firewall rule has no chain")
                chains[name].append(line)
            elif not line.startswith("#") and line not in ("*filter", "COMMIT"):
                raise Refused("Unrecognized live firewall rule output")
        if chain not in chains:
            raise Refused("Live UFW input chain unavailable")
        # Reloads may reorder independent chains. Order within each chain remains significant.
        result.append([line for name in sorted(chains) for line in chains[name]])
        target.append(f"-A {chain} -p {protocol} -m {protocol} --dport {port} -j ACCEPT")
    return result, target


def check_ufw_rate_limit_baseline(kernel, ipv6):
    # UFW reloads both families when deleting. Refuse a known divergence
    # between persisted and live generated chains before a reload can repair it.
    families = [("ufw", "user.rules", "icmp-port-unreachable")]
    if ipv6:
        families.append(("ufw6", "user6.rules", "icmp6-port-unreachable"))
    for live, (prefix, filename, reject_type) in zip(kernel, families):
        persisted = read_root_file(Path("/etc/ufw") / filename, 2**20).decode().splitlines()
        for suffix, target in (("user-limit", "REJECT"), ("user-limit-accept", "ACCEPT")):
            rule = f"-A {prefix}-{suffix} -j {target}"
            rendered = rule + f" --reject-with {reject_type}" if target == "REJECT" else rule
            exists = rule in persisted or rendered in persisted
            if exists != (rendered in live or rule in live):
                raise Refused("Persisted UFW rate-limit footer differs from live filter; review before retirement")


def validate_receipt(policy, receipt):
    expected = {key: policy[key] for key in ("tunnel", "protocol", "port", "baseline_version", "baseline_sha256")}
    now = int(time.time())
    if (type(receipt) is not dict or set(receipt) != set(expected) | {
                "delete_version", "delete_sha256", "deleted_at", "verified_at",
            }
            or any(receipt[key] != value or type(receipt[key]) is not type(value)
                   for key, value in expected.items())
            or type(receipt["delete_version"]) is not int
            or receipt["delete_version"] != policy["baseline_version"] + 1
            or not valid_digest(receipt["delete_sha256"])
            or receipt["delete_sha256"] == policy["baseline_sha256"]
            or type(receipt["deleted_at"]) is not int or type(receipt["verified_at"]) is not int
            or not policy["issued_at"] <= receipt["deleted_at"] < policy["expires_at"]
            or not receipt["deleted_at"] <= receipt["verified_at"] <= now + 5
            or receipt["verified_at"] < now - 30):
        raise Refused("Deletion receipt differs from the approved FRPC change")


def validate_rule_owner(owner, endpoint):
    comment = rule_comment(owner, endpoint)
    port = port_spec(endpoint)
    rows = (json.loads(line) for line in read_root_file(STATE / "audit.jsonl", 2**20, private=True).splitlines())
    evidence = []
    for row in rows:
        if row.get("owner") == owner and row.get("event") == "retired":
            raise Refused("This managed transaction was already retired")
        if row.get("transaction") != owner:
            continue
        event = row.get("event")
        if row.get("mode") != "apply":
            raise Refused("Ownership audit is inconsistent")
        if event == "add_intent" and row.get("port") == port and row.get("comment") == comment:
            evidence.append("intent")
        elif event == "add_verified" and row.get("port") == port:
            evidence.append("verified")
        elif event == "applied" and row.get("ports") == [port]:
            evidence.append("applied")
        elif event not in ("started", "preflight"):
            raise Refused("Ownership audit is inconsistent")
    if evidence != ["intent", "verified", "applied"]:
        raise Refused("No completed single-port ownership transaction")


def retire(run, mode, approved, receipt, transaction, audit, pending):
    policy = retirement_policy()
    endpoint = policy["protocol"], policy["port"]
    owner, ipv6 = policy["owner"], policy["ipv6"]
    port, comment = port_spec(endpoint), rule_comment(owner, endpoint)
    observed = load_policy()
    if (observed.apply_enabled or observed.ipv6 != ipv6 or endpoint not in observed.ports
            or observed.write_ports):
        raise Refused("Addition policy must remain read-only during retirement")
    constraints = frps_constraints(read_root_file(FRPS, 65536))
    if endpoint in constraints[1]:
        raise Refused("Refusing to retire a reserved FRPS listener")
    validate_rule_owner(owner, endpoint)
    snapshot = lambda: firewall_snapshot(run, ipv6)
    original = snapshot()
    owned = matching_rules(original, [endpoint], owner)
    if len(owned) != (2 if ipv6 else 1) or firewall_state(original, endpoint, ipv6) != "rule_present":
        raise Refused("Both exact managed families must be present without overlapping rules")
    remaining = [row for i, row in enumerate(original) if i not in owned]
    # The pilot uses append-only inbound rules. Require a layout that can be restored by appending.
    family = lambda rule: "ipv6" if "(v6)" in rule.destination or "(v6)" in rule.source else "ipv4"
    if (any(rule.direction != "IN" or rule.source not in ("Anywhere", "Anywhere (v6)")
            for rule in original)
            or any(any(family(later) == family(original[i]) for later in original[i + 1:])
                   for i in owned)):
        raise Refused("Managed rules are not last in their families; safe rollback cannot be guaranteed")
    kernel, exact = kernel_retirement_snapshot(run, endpoint, ipv6)
    check_ufw_rate_limit_baseline(kernel, ipv6)
    if any(rows.count(rule) != 1 for rows, rule in zip(kernel, exact)):
        raise Refused("Both managed live allowances must match the UFW configuration")
    kernel_remaining = [[row for row in rows if row != rule] for rows, rule in zip(kernel, exact)]
    pid, listeners = listener_states(run, [endpoint])
    args = ("delete", "allow", "in", port, "comment", comment)
    run(UFW, "--dry-run", *args)
    if receipt is not None:
        validate_receipt(policy, receipt)
    active = retirement_active(policy)
    ready = active and receipt is not None and listeners[endpoint] == "absent"
    digest = hashlib.sha256(json.dumps(
        [policy, observed, receipt, original, kernel, constraints, pid], separators=(",", ":"), sort_keys=True
    ).encode()).hexdigest() if ready else None
    outcome = {"ready": ready, "apply_enabled": policy["apply_enabled"], "approval_active": active,
               "approval": policy["approval"], "expires_at": policy["expires_at"], "plan": digest,
               "retire": port, "owner": owner, "listener": listeners[endpoint]}
    audit("retirement_preflight", plan=digest, port=port, owner=owner, ready=ready,
          approval=policy["approval"])
    if mode == "retire-dry-run":
        return outcome, False
    if not ready or not policy["apply_enabled"] or approved != digest:
        raise Refused("Retirement gate closed, listener still present, or approved plan is stale")

    def confirm():
        if (not retirement_active(policy) or retirement_policy() != policy or load_policy() != observed
                or frps_constraints(read_root_file(FRPS, 65536)) != constraints
                or listener_states(run, [endpoint]) != (pid, {endpoint: "absent"})):
            raise Refused("Retirement policy, FRPS configuration, or listener changed")

    confirm()
    if snapshot() != original or kernel_retirement_snapshot(run, endpoint, ipv6)[0] != kernel:
        raise Refused("UFW changed before retirement")
    with pending.open("x") as handle:
        durable_write(handle, json.dumps({"transaction": transaction, "plan": digest,
                                          "operation": "retire", "owner": owner, "port": port}))
    fsync_state()
    try:
        audit("retirement_delete_intent", port=port, owner=owner, comment=comment,
              receipt=receipt, plan=digest, approval=policy["approval"])
        validate_receipt(policy, receipt)
        if not retirement_active(policy):
            raise Refused("Retirement approval expired before deletion")
        run(UFW, *args)
        if (snapshot() != remaining
                or kernel_retirement_snapshot(run, endpoint, ipv6)[0] != kernel_remaining):
            raise Refused("UFW did not remove exactly the managed entries")
        confirm()
        audit("retired", port=port, owner=owner, plan=digest, approval=policy["approval"])
    except (ValueError, OSError, KeyboardInterrupt) as error:
        try:
            current, _ = checked_snapshot(snapshot, remaining, [endpoint], owner)
            live, _ = kernel_retirement_snapshot(run, endpoint, ipv6)
            if any(rows != before and rows != removed
                   for rows, before, removed in zip(live, kernel, kernel_remaining)):
                raise Refused("Unrelated live firewall rules changed")
            if current != original or live != kernel:
                audit("retirement_restore_intent", port=port, owner=owner, comment=comment)
                if snapshot() != current:
                    raise Refused("UFW changed before restoration")
                # The same exact comment preserves an existing family after a partial deletion.
                run(UFW, "allow", "in", port, "comment", comment)
                if snapshot() != original or kernel_retirement_snapshot(run, endpoint, ipv6)[0] != kernel:
                    raise Refused("Restoration did not match the baseline")
            audit("retirement_rolled_back", port=port, owner=owner, plan=digest, approval=policy["approval"])
            pending.unlink()
            fsync_state()
        except (ValueError, OSError, KeyboardInterrupt) as rollback_error:
            audit("retirement_rollback_failed", port=port, owner=owner, plan=digest, approval=policy["approval"])
            raise Refused("Retirement rollback incomplete; manual review required") from rollback_error
        raise Refused("Retirement failed and managed entries were restored") from error
    pending.unlink()
    fsync_state()
    return dict(outcome, retired=True), False


def administer(mode, approved, run, receipt=None):
    trusted_directory(STATE)
    pending = STATE / "pending.json"
    with open_state_file("sync.lock") as lock, open_state_file("audit.jsonl") as journal:
        transaction = TAG + uuid.uuid4().hex
        def audit(event, **details):
            durable_write(journal, json.dumps({
                "time": datetime.now(timezone.utc).isoformat(),
                "actor_uid": os.getuid(), "sudo_uid": os.environ.get("SUDO_UID", "")[:32],
                "transaction": transaction, "mode": mode, "event": event, **details,
            }, separators=(",", ":")))

        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            if mode == "retire-expire":
                return {"deferred": True}, False
            raise Refused("Another firewall review or apply is in progress") from exc
        try:
            if mode == "retire-expire":
                return expire_retirement(audit)
            audit("started")
            if pending.exists() or pending.is_symlink():
                raise Refused("A previous transaction requires manual review")
            if mode.startswith("retire-"):
                return retire(run, mode, approved, receipt, transaction, audit, pending)
            policy = load_policy()
            snapshot = lambda: firewall_snapshot(run, policy.ipv6)
            rules = snapshot()
            digest, adds, problems, constraints, pid = build_plan(run, policy, rules)
            result = {"plan": digest, "apply_enabled": policy.apply_enabled, "problems": problems,
                      "write_scope": [port_spec(key) for key in policy.write_ports],
                      "add": [port_spec(key) for key in adds], "firewall": report(policy, rules)}
            if mode == "apply" and (not policy.apply_enabled or approved != digest):
                raise Refused("Apply disabled or approved plan differs from current preflight")
            if not problems:
                for key in adds:
                    addition(run, key, rule_comment(transaction, key), policy.ipv6, dry_run=True)
            audit("preflight", plan=digest, write_scope=result["write_scope"],
                  add=result["add"], problems=problems)
            if problems or mode == "dry-run" or not adds:
                return result, bool(problems)
            def recheck(endpoints):
                current = load_policy()
                if (current != policy or frps_constraints(read_root_file(FRPS, 65536)) != constraints
                        or listener_states(run, endpoints) != (pid, dict.fromkeys(endpoints, "frps"))):
                    raise Refused("Administrator policy, FRPS configuration or listener changed")

            with pending.open("x") as handle:
                durable_write(handle, json.dumps({"transaction": transaction, "plan": digest,
                                                  "ports": result["add"]}))
            fsync_state()

            def finish():
                pending.unlink()
                fsync_state()

            verified = sync(run, snapshot, rules, adds, policy.ipv6, transaction, audit, recheck, finish)
            result["firewall"] = report(policy, verified)
            return result, False
        except (OSError, ValueError) as exc:
            reason = str(exc) if isinstance(exc, Refused) else "Policy, configuration or audit/state unavailable"
            audit("refused", reason=reason)
            raise Refused(reason) from exc


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--status", action="store_true")
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--apply", metavar="PLAN_SHA256")
    mode.add_argument("--retire-dry-run", action="store_true")
    mode.add_argument("--retire-apply", metavar="PLAN_SHA256")
    mode.add_argument("--retire-result", action="store_true")
    mode.add_argument("--retire-expire", action="store_true")
    args = parser.parse_args()
    approved = args.retire_apply if args.retire_apply is not None else args.apply
    if approved is not None and not valid_digest(approved):
        parser.error("Apply requires the SHA-256 from an approved dry-run")
    if os.geteuid() != 0:
        parser.error("Must run as root")
    os.umask(0o077)
    try:
        if args.status:
            policy = load_policy()
            data, failed = report(policy, firewall_snapshot(execute, policy.ipv6)), False
        elif args.retire_result:
            data, failed = retirement_result(), False
        elif args.retire_expire:
            data, failed = administer("retire-expire", None, execute)
        elif args.retire_dry_run or args.retire_apply is not None:
            raw = b"" if sys.stdin.isatty() else sys.stdin.buffer.read(4097)
            if len(raw) > 4096:
                raise Refused("Deletion receipt exceeds size limit")
            receipt = json.loads(raw, object_pairs_hook=unique_object) if raw.strip() else None
            if raw.strip() and type(receipt) is not dict:
                raise Refused("Invalid deletion receipt")
            operation = "retire-dry-run" if args.retire_dry_run else "retire-apply"
            data, failed = administer(operation, approved, execute, receipt)
        else:
            data, failed = administer("dry-run" if args.dry_run else "apply", approved, execute)
    except (OSError, ValueError) as exc:
        data = {"available": False, "ports": [],
                "reason": str(exc) if isinstance(exc, Refused) else "Firewall policy or state unavailable"}
        failed = True
    print(json.dumps(data, separators=(",", ":")))
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
