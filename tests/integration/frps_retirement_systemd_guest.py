"""Offline UFW/FRP/SSH retirement exercise with the actual systemd units."""
import json
import os
from pathlib import Path
import socket
import subprocess
import threading
import time
from types import SimpleNamespace
import unittest
from urllib.request import urlopen

from frps_ssh_guest import (
    FRPC_BIN, FRPS_BIN, KEYS, PEER_IP, Preproduction, UfwIntegration, app, command, fw, listen, ready, stop, ufw,
)

WATCH = "frp-manager-retirement-watch.service"
EXPIRY = "frp-manager-retirement-expire.timer"
ORIGINAL = (("old-a", "tcp", 25565), ("old-b", "tcp", 20001), ("old-c", "udp", 8050))
STATE = Path("/var/lib/frp-manager-retirement-watch")
CONFIG = Path("/etc/frp-manager-retirement")


def put(path, content, mode=0o644):
    path = Path(path)
    path.write_text(content)
    path.chmod(mode)


def ctl(*args):
    return command("/usr/bin/systemctl", *args).strip()


class RetirementSystemd(Preproduction):
    snapshot = staticmethod(UfwIntegration.snapshot)
    probe = staticmethod(UfwIntegration.probe)

    @staticmethod
    def os_fixtures():
        if Path("/proc/1/comm").read_text().strip() != "systemd" or os.getenv("FRP_RETIREMENT_QEMU") != "1":
            raise ValueError("This test requires the offline systemd guest harness")
        systemctl = Path("/usr/bin/systemctl")
        saved = systemctl.with_name("systemctl.local")
        systemctl.rename(saved)
        try:
            Preproduction.os_fixtures()
        finally:
            saved.replace(systemctl)
        (Path("/etc/passwd")).write_text(Path("/etc/passwd").read_text() +
                                        "frp-retirement:x:1236:1236:watcher:/var/lib/empty:/bin/sh\n")
        (Path("/etc/group")).write_text(Path("/etc/group").read_text() + "frp-retirement:x:1236:\n")
        sudoers = Path("/etc/sudoers")
        sudoers.write_text(sudoers.read_text() +
            "frpmanager ALL=(root) NOPASSWD: /usr/local/sbin/frp-manager-retirement-watch inspect *, "
            "/usr/local/sbin/frp-manager-firewall --retire-dry-run, "
            "/usr/local/sbin/frp-manager-firewall --retire-result, "
            "/usr/local/sbin/frp-manager-firewall --retire-apply *\n")
        put("/usr/local/sbin/guest-readonly-dispatch", '''#!/bin/sh
set -f
case "$SSH_ORIGINAL_COMMAND" in
  "sudo -n /usr/local/sbin/frp-manager-security-check")
    exec /usr/bin/sudo -n /usr/local/sbin/frp-manager-security-check;;
  "/usr/local/sbin/frp-manager-retirement-watch inspect "*)
    exec /usr/bin/sudo -n $SSH_ORIGINAL_COMMAND;;
  "sudo -n /usr/local/sbin/frp-manager-firewall --retire-dry-run"|"sudo -n /usr/local/sbin/frp-manager-firewall --retire-result"|"sudo -n /usr/local/sbin/frp-manager-firewall --retire-apply "*)
    exec $SSH_ORIGINAL_COMMAND;;
  *) exit 126;;
esac
''', 0o755)
        for unit, binary in (("frps", FRPS_BIN), ("frpc", FRPC_BIN)):
            put(f"/etc/systemd/system/{unit}.service", "[Unit]\nDefaultDependencies=no\n"
                f"[Service]\nType=exec\nExecStart={binary} -c /etc/frp/{unit}.toml\n")
        ctl("daemon-reload")

    @classmethod
    def start(cls, *args, log):
        if args[0] == FRPS_BIN:
            ctl("start", "frps.service")
            cls.stack.callback(ctl, "stop", "frps.service")
            return SimpleNamespace(pid=int(ctl("show", "-p", "MainPID", "--value", "frps.service")))
        return super().start(*args, log=log)

    @classmethod
    def configure_frp(cls):
        super().configure_frp()
        fw.FRPS.write_text(fw.FRPS.read_text().replace("24001", "20099"))
        with cls.worker.SOURCE.open("a") as source:
            for name, protocol, port in ORIGINAL:
                local = 18081 if protocol == "udp" else 18080
                source.write(f'\n[[proxies]]\nname = "{name}"\ntype = "{protocol}"\n'
                             f'localIP = "{PEER_IP}"\nlocalPort = {local}\nremotePort = {port}\n')

    @classmethod
    def restart_frpc(cls):
        ctl("restart", "frpc.service")
        ready(lambda: listen(7400))

    def panel_request(self, action):
        if action == "create":
            request = {"tunnel": {"name": "firewall-test", "protocol": "tcp", "local_ip": PEER_IP,
                                  "local_port": 18080, "public_port": 20099}}
        else:
            request = {"action": "delete", "name": "firewall-test"}
        self.worker.REQUEST.write_text(json.dumps(request))
        try:
            self.worker.worker()
        except SystemExit as error:
            raise AssertionError(self.worker.STATUS.read_text()) from error
        self.assertEqual(json.loads(self.worker.STATUS.read_text())["state"], "success")

    def policy(self, apply=False):
        fw.POLICY.write_text(json.dumps({"version": 2, "apply_enabled": apply, "ipv6": True,
                                       "ports": [{"protocol": "tcp", "port": 20099}],
                                       "write_ports": [{"protocol": "tcp", "port": 20099}] if apply else []}))

    def events(self):
        return [json.loads(row) for row in (fw.STATE / "audit.jsonl").read_text().splitlines()]

    def approve(self, owner, approval, seconds):
        inspector = "/usr/local/sbin/frp-manager-retirement-watch"
        baseline = json.loads(command(inspector, "inspect"))
        now = int(time.time())
        bounds = {"approval": approval, "expires_at": now + seconds}
        policy = dict(baseline, version=2, apply_enabled=True, ipv6=True, tunnel="firewall-test",
                      protocol="tcp", port=20099, owner=owner, issued_at=now, **bounds)
        put(fw.RETIRE_POLICY, json.dumps(policy), 0o600)
        CONFIG.mkdir(exist_ok=True)
        for name, source in (("client", KEYS / "client"), ("known_hosts", KEYS / "known_hosts")):
            path = CONFIG / name
            path.write_bytes(source.read_bytes())
            path.chmod(0o600)
            os.chown(path, 1236, 1236)
        profile = dict(baseline, lxc=f"frpmanager@{PEER_IP}", ovh=f"frpmanager@{PEER_IP}", owner=owner,
                       lxc_key=str(CONFIG/"client"), ovh_key=str(CONFIG/"client"),
                       known_hosts=str(CONFIG/"known_hosts"), **bounds)
        conf = CONFIG/"watch.json"
        put(conf, json.dumps(profile), 0o640)
        os.chown(conf, 0, 1236)

    def assert_original_tunnels(self):
        proxies = {t["name"]: t["status"] for t in app.get_tunnels()["tunnels"]}
        for name, protocol, port in ORIGINAL:
            self.assertEqual(proxies.get(name), "running")
            self.assertTrue(self.probe(protocol, port))

    def test_expiry_restart_and_owned_deletion(self):
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(udp.close)
        udp.bind((PEER_IP, 18081))
        threading.Thread(target=UfwIntegration.echo_udp, args=(udp,), daemon=True).start()
        self.assert_original_tunnels()
        self.panel_request("create")
        baseline = self.snapshot()
        self.policy(True)
        plan, failed = fw.administer("dry-run", None, fw.execute)
        self.assertFalse(failed, plan)
        result, failed = fw.administer("apply", plan["plan"], fw.execute)
        self.assertFalse(failed, result)
        ufw("reload")  # Normalize the freshly installed guest's generated UFW footer.
        owner = next(row["transaction"] for row in self.events() if row["event"] == "add_intent")
        self.policy()
        with_rule = self.snapshot()
        self.assertTrue(self.probe("tcp", 20099))
        self.approve(owner, "a"*32, 25)
        ctl("start", EXPIRY)
        ctl("start", WATCH)
        ready(lambda: self.preflights("a"*32) >= 1, timeout=20)
        stop(self.sshd)
        ready(lambda: not json.loads(fw.RETIRE_POLICY.read_text())["apply_enabled"], timeout=45)
        self.assertEqual(self.snapshot(), with_rule)
        self.assertTrue(any(row["event"] == "retirement_expired" and row.get("approval") == "a"*32
                            for row in self.events()))
        ready(lambda: ctl("show", "-p", "ActiveState", "--value", WATCH) == "inactive", timeout=20)
        self.start_ssh()
        self.panel_request("delete")
        self.assertEqual(self.snapshot(), with_rule)
        self.assertFalse(self.probe("tcp", 20099))
        self.assertFalse(any(row.get("approval") == "a"*32 and row["event"] == "retirement_delete_intent"
                             for row in self.events()))
        print("PASS independent expiry during real SSH outage; delayed delete leaves rules intact", flush=True)

        self.panel_request("create")
        self.approve(owner, "b"*32, 180)
        ctl("start", WATCH)
        ready(lambda: self.preflights("b"*32) >= 1, timeout=25)
        old_pid = ctl("show", "-p", "MainPID", "--value", WATCH)
        ctl("kill", "-s", "SIGKILL", "--kill-whom=main", WATCH)
        ready(lambda: (pid := ctl("show", "-p", "MainPID", "--value", WATCH)) not in ("0", old_pid), timeout=25)
        ready(lambda: self.preflights("b"*32) >= 2, timeout=25)
        self.assertGreaterEqual(int(ctl("show", "-p", "NRestarts", "--value", WATCH)), 1)
        self.assertEqual(self.snapshot(), with_rule)
        self.assertTrue(self.probe("tcp", 20099))
        self.panel_request("delete")
        ready(lambda: self.outcome() == "retired", timeout=50)
        self.assertEqual(self.snapshot(), baseline)
        self.assert_original_tunnels()
        self.assertFalse(self.probe("tcp", 20099))
        with urlopen(f"http://{PEER_IP}:18080/probe.txt", timeout=4) as response:
            self.assertEqual(response.read().decode().strip(), "preproduction-echo")
        self.assertFalse((fw.STATE / "pending.json").exists())
        self.assertTrue((STATE / (("b"*32)+".intent")).is_file())
        ready(lambda: ctl("show", "-p", "ActiveState", "--value", WATCH) == "inactive", timeout=20)
        ctl("start", WATCH)
        ready(lambda: ctl("show", "-p", "ActiveState", "--value", WATCH) == "inactive", timeout=20)
        self.assertEqual(self.outcome(), "retired")
        self.assertEqual(sum(r["event"] == "retirement_delete_intent" and r.get("approval")=="b"*32
                             for r in self.events()), 1)
        print("PASS SIGKILL/restart before real FRPC deletion, exact live+persisted removal, no dispatch replay",
              flush=True)

    def preflights(self, approval):
        return sum(row["event"] == "retirement_preflight" and row.get("approval") == approval for row in self.events())

    @staticmethod
    def outcome():
        return json.loads(command("/usr/local/sbin/frp-manager-firewall", "--retire-result"))["outcome"]


if __name__ == "__main__":
    suite = unittest.TestSuite([RetirementSystemd("test_expiry_restart_and_owned_deletion")])
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
