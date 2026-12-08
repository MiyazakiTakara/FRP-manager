#!/usr/bin/env python3
"""Watch one approved panel deletion and retire its owned UFW rule on OVH."""
import argparse
from contextlib import closing
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import sqlite3
import stat
import subprocess
import sys
import time
import tomllib

NAME = "firewall-test"
ENDPOINT = ("tcp", 20099)
STATE = Path("/var/lib/frp-manager")
FRPC = Path("/etc/frp/frpc.toml")
LOCK = Path("/run/lock/frp-manager-tunnel.lock")
REMOTE = "/usr/local/sbin/frp-manager-firewall"


def root_bytes(path, limit, forbidden=0o022):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        metadata = os.fstat(file.fileno())
        if metadata.st_uid != 0 or not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & forbidden:
            raise ValueError("Untrusted FRPC evidence file")
        data = file.read(limit + 1)
    if len(data) > limit:
        raise ValueError("FRPC evidence file exceeds the size limit")
    return data


def file_digest(blob):
    return hashlib.sha256(blob).hexdigest()


def approved_removal(blob):
    original = tomllib.loads(blob.decode())
    if original.get("includes"):
        raise ValueError("FRPC includes require separate inventory verification")
    proxies = original.get("proxies", [])
    matches = [p for p in proxies if (p.get("type"), p.get("remotePort")) == ENDPOINT]
    names = [p for p in proxies if p.get("name") == NAME]
    if len(matches) != 1 or names != matches:
        raise ValueError("The baseline must contain exactly the approved tunnel on its approved port")
    original["proxies"] = [p for p in proxies if p.get("name") != NAME]
    if not original["proxies"]:
        del original["proxies"]
    return original


def change_evidence(db, live, baseline=None):
    rows = db.execute("SELECT id, action, tunnel, sha256, config FROM versions ORDER BY id DESC LIMIT 2").fetchall()
    if not rows:
        raise ValueError("FRPC history has no verified baseline")
    latest = rows[0]
    if latest[3] != file_digest(live) or latest[4] != live:
        raise ValueError("Live FRPC configuration differs from the history baseline")
    if baseline is None:
        approved_removal(live)
        return {"baseline_version": latest[0], "baseline_sha256": latest[3]}
    if (latest[0], latest[3]) == baseline:
        approved_removal(live)
        return {"waiting": True}
    if (len(rows) != 2 or (rows[1][0], rows[1][3]) != baseline
            or file_digest(rows[1][4]) != baseline[1]
            or latest[:3] != (baseline[0] + 1, "delete", NAME)
            or tomllib.loads(live.decode()) != approved_removal(rows[1][4])):
        raise ValueError("Latest FRPC change is not the approved isolated deletion")
    event = db.execute(
        "SELECT action,tunnel,outcome,rollback_failed,recorded_at "
        "FROM operation_events ORDER BY id DESC LIMIT 1"
    ).fetchone()
    recorded = db.execute("SELECT recorded_at FROM versions WHERE id=?", (latest[0],)).fetchone()[0]
    if not event or event[:4] != ("delete", NAME, "success", 0) or event[4] < recorded:
        raise ValueError("FRPC worker did not record a successful deletion")
    return {
        "tunnel": NAME, "protocol": ENDPOINT[0], "port": ENDPOINT[1],
        "baseline_version": baseline[0], "baseline_sha256": baseline[1],
        "delete_version": latest[0], "delete_sha256": latest[3],
    }


def inspect(baseline):
    if os.geteuid() != 0:
        raise ValueError("FRPC evidence must be collected as root")
    fd = os.open(LOCK, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as lock:
        info = os.fstat(lock.fileno())
        if info.st_uid != 0 or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022:
            raise ValueError("Untrusted FRPC worker lock")
        try:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"waiting": True}
        for suffix in ("-journal", "-wal"):
            if os.path.lexists(STATE / ("history.db" + suffix)):
                raise ValueError("FRPC history needs journal recovery")
        live = root_bytes(FRPC, 1024**2)
        original = root_bytes(STATE / "history.db", 64 * 1024**2, forbidden=0o077)
        with closing(sqlite3.connect(":memory:")) as db:
            db.deserialize(original)
            data = change_evidence(db, live, baseline)
        if "delete_version" in data:
            active = subprocess.run(
                ["/usr/bin/systemctl", "is-active", "--quiet", "frpc.service"], timeout=8
            )
            if active.returncode:
                raise ValueError("FRPC service is unavailable after the deletion")
        return data


def ssh(target, identity, pinned, command, payload=b""):
    result = subprocess.run(
        ["ssh", "-F", "/dev/null", "-i", identity, "-o", "IdentitiesOnly=yes",
         "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "HostKeyAlgorithms=ssh-ed25519",
         "-o", "UserKnownHostsFile=" + pinned, "-o", "ConnectTimeout=6", "--", target, shlex.join(command)],
        input=payload, capture_output=True, timeout=30, check=False,
    )
    if result.returncode or len(result.stdout) > 16384:
        raise ValueError(f"{target}: SSH command refused or failed (exit {result.returncode})")
    parsed = json.loads(result.stdout)
    if type(parsed) is not dict:
        raise ValueError("Invalid response from remote administrator command")
    return parsed


def watch(args):
    script = Path(__file__).read_bytes()

    def lxc(*baseline):
        return ssh(args.lxc, args.lxc_key, args.known_hosts,
                   ["/usr/bin/python3", "-", "inspect", *baseline], script)

    def ovh(flag, receipt=None, digest=None):
        command = ["sudo", "-n", REMOTE, flag]
        if digest:
            command.append(digest)
        payload = json.dumps(receipt).encode() if receipt else b""
        return ssh(args.ovh, args.ovh_key, args.known_hosts, command, payload)

    baseline = (str(args.baseline_version), args.baseline_sha256)
    if lxc(*baseline) != {"waiting": True} or lxc() != {
        "baseline_version": args.baseline_version, "baseline_sha256": args.baseline_sha256
    }:
        raise ValueError("FRPC baseline changed before the watcher was armed")
    plan = ovh("--retire-dry-run")
    if (plan.get("retire") != "20099/tcp" or plan.get("owner") != args.owner
            or plan.get("apply_enabled") is not True or plan.get("listener") != "frps"
            or plan.get("ready") is not False):
        raise ValueError("OVH policy, listener, or owner differs from the approved pilot")
    print("ARMED: waiting for the approved panel deletion", flush=True)
    deadline = time.monotonic() + args.timeout
    while time.monotonic() < deadline:
        receipt = lxc(*baseline)
        if receipt != {"waiting": True}:
            plan = ovh("--retire-dry-run", receipt)
            if (plan.get("retire") != "20099/tcp" or plan.get("owner") != args.owner
                    or plan.get("apply_enabled") is not True or plan.get("listener") == "conflict"):
                raise ValueError("OVH scope or listener changed")
            if plan.get("ready") is True:
                digest = plan.get("plan")
                if type(digest) is not str or re.fullmatch(r"[a-f0-9]{64}", digest) is None:
                    raise ValueError("Missing or invalid retirement plan hash")
                if lxc(*baseline) != receipt or time.monotonic() >= deadline:
                    raise ValueError("FRPC evidence or approved window changed before apply")
                print(f"Approved one-port retirement plan {digest}", flush=True)
                # A failed or interrupted apply is never automatically retried.
                result = ovh("--retire-apply", receipt, digest)
                if (result.get("retired") is not True or result.get("plan") != digest
                        or result.get("owner") != args.owner or result.get("retire") != "20099/tcp"):
                    raise ValueError("Retirement outcome uncertain; inspect the OVH audit and pending marker")
                return result
        time.sleep(3)
    raise ValueError("Retirement window expired without a confirmed deletion")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest="action", required=True)
    local = sub.add_parser("inspect")
    local.add_argument("baseline", nargs="*")
    remote = sub.add_parser("watch")
    for option in ("lxc", "lxc-key", "ovh", "ovh-key", "known-hosts", "owner", "baseline-sha256"):
        remote.add_argument("--" + option, required=True)
    remote.add_argument("--baseline-version", type=int, required=True)
    remote.add_argument("--timeout", type=int, default=180, choices=range(30, 601), metavar="30–600")
    args = parser.parse_args()
    try:
        if args.action == "inspect":
            if len(args.baseline) not in (0, 2):
                raise ValueError("Provide either no baseline or a version and digest")
            baseline = (int(args.baseline[0]), args.baseline[1]) if args.baseline else None
            result = inspect(baseline)
        else:
            result = watch(args)
        print(json.dumps(result, separators=(",", ":")))
    except (OSError, ValueError, sqlite3.Error, subprocess.TimeoutExpired) as exc:
        # Format through fixed diagnostics in the remote mode to avoid leaking config data.
        if args.action == "inspect":
            print("FRPC evidence check failed; review locally", file=sys.stderr)
        else:
            print(f"Watch stopped: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
