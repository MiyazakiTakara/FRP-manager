"""Offline QEMU rehearsal with real FRPS, FRPC, UFW and OpenSSH.

Requires the guest safety marker from ufw_guest.py, matching FRP binaries in
/usr/local/bin, a disposable OpenSSH installation, sudo, and runuser. The
guest has no NIC. The shell checks use a synthetic service supervisor because
the initramfs guest has no systemd. The actual FRPC worker is exercised.
"""
from contextlib import ExitStack
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest

from ufw_guest import PEER_IP, ROOT, UfwIntegration, command, fw, safe_guest, ufw

sys.path.insert(0, str(ROOT))
import app

BASELINE_PORTS = ["22/tcp", "7000/tcp", "8050/udp", "20001/tcp", "25565/tcp"]
OBSERVED = {("udp", 8050), ("tcp", 20001), ("tcp", 25565)}
TEST_PORT = 24001
KEYS = Path("/run/rehearsal")
FRPS_BIN = "/usr/local/bin/frps"
FRPC_BIN = "/usr/local/bin/frpc"
SSHD = "/usr/sbin/sshd"


def load_worker():
    spec = importlib.util.spec_from_file_location("frpc_worker", ROOT / "scripts/apply-tunnel.py")
    worker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(worker)
    return worker


def ready(check, timeout=15):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        if check():
            return
        time.sleep(0.25)
    raise AssertionError("Guest service did not reach its expected state")


def listen(port):
    return any(line.split()[3].endswith(f":{port}")
               for line in command("ss", "-H", "-l", "-n", "-t").splitlines())


def read_policy(enabled=False):
    ports = [{"protocol": protocol, "port": port}
             for protocol, port in sorted(OBSERVED | {("tcp", TEST_PORT)})]
    fw.POLICY.write_text(json.dumps({
        "version": 1, "apply_enabled": enabled, "ipv6": True, "ports": ports
    }))
    fw.POLICY.chmod(0o600)


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def ssh_client(*args, expected=0):
    result = subprocess.run(
        ["ip", "netns", "exec", "ufw-client", "ssh", "-F", "/dev/null", "-i", str(KEYS / "client"),
         "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
         "-o", f"UserKnownHostsFile={KEYS / 'known_hosts'}", f"frpmanager@{PEER_IP}", *args],
        capture_output=True, text=True, timeout=20,
    )
    if result.returncode != expected:
        raise AssertionError(f"SSH exited {result.returncode}: {result.stderr}")
    return result.stdout


class Preproduction(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        safe_guest()
        cls.stack = ExitStack()
        cls.addClassCleanup(cls.stack.close)
        cls.worker = load_worker()
        cls.frpc = None
        cls.sshd = None
        for directory in (KEYS, fw.STATE, fw.POLICY.parent, fw.FRPS.parent, cls.worker.STATE,
                          Path("/run/lock"), Path("/run/sshd"), Path("/var/lib/empty")):
            directory.mkdir(parents=True, exist_ok=True)
        KEYS.chmod(0o700)
        cls.os_fixtures()
        UfwIntegration.prepare_network()
        command("ip", "link", "set", "lo", "up")
        ufw("--force", "enable")
        for port in BASELINE_PORTS:
            ufw("allow", "in", port, "comment", "manual baseline")
        cls.baseline = ufw("status", "verbose")
        cls.original_rule_files = cls.rule_files()
        read_policy()
        cls.configure_frp()
        cls.frps = cls.start(FRPS_BIN, "-c", str(fw.FRPS), log="frps")
        Path("/run/rehearsal/frps.pid").write_text(str(cls.frps.pid))
        ready(lambda: listen(7000))
        target_dir = KEYS / "web"
        target_dir.mkdir()
        (target_dir / "probe.txt").write_text("preproduction-echo\n")
        cls.target = cls.start("/usr/bin/python3", "-m", "http.server", "18080", "--bind", PEER_IP,
                               "--directory", str(target_dir), log="target")
        cls.restart_frpc()
        cls.configure_ssh()
        cls.start_ssh()
        app.OVH_HOST = PEER_IP
        app.OVH_USER = "frpmanager"
        app.SSH_KEY = str(KEYS / "client")
        os.environ["FRPS_SSH_KNOWN_HOSTS"] = str(KEYS / "known_hosts")
        original_command = app.command
        original_run = cls.worker.run

        def app_command(*args, timeout=10):
            if args[0] == "ssh":
                args = ("ip", "netns", "exec", "ufw-client", "ssh", "-F", "/dev/null", *args[1:])
            return original_command(*args, timeout=timeout)

        def worker_run(args, timeout=25):
            if args == ["systemctl", "restart", "frpc"]:
                cls.restart_frpc()
                return subprocess.CompletedProcess(args, 0)
            return original_run(args, timeout=timeout)

        app.command = app_command
        cls.worker.run = worker_run
        cls.addClassCleanup(setattr, app, "command", original_command)
        cls.addClassCleanup(setattr, cls.worker, "run", original_run)

    @classmethod
    def start(cls, *args, log):
        handle = cls.stack.enter_context((KEYS / f"{log}.log").open("ab"))
        process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=handle, stderr=handle)
        cls.stack.callback(stop, process)
        return process

    @staticmethod
    def os_fixtures():
        Path("/etc/passwd").write_text(
            "root:x:0:0:root:/root:/bin/sh\n"
            "sshd:x:74:74:guest sshd:/var/lib/empty:/bin/false\n"
            "frpmanager:x:1234:1234:guest observer:/var/lib/empty:/bin/sh\n"
            "frpmanager-svc:x:1235:1235:guest service:/var/lib/empty:/bin/sh\n"
        )
        Path("/etc/group").write_text("root:x:0:\nsshd:x:74:\nfrpmanager:x:1234:\nfrpmanager-svc:x:1235:\n")
        Path("/etc/shadow").write_text("root:*:20000:0:99999:7:::\nsshd:*:20000:0:99999:7:::\n"
                                       "frpmanager:NP:20000:0:99999:7:::\n"
                                       "frpmanager-svc:NP:20000:0:99999:7:::\n")
        Path("/etc/shadow").chmod(0o600)
        Path("/etc/nsswitch.conf").write_text("passwd: files\ngroup: files\nshadow: files\nhosts: files dns\n")
        Path("/etc/hosts").write_text("127.0.0.1 localhost rehearsal\n")
        Path("/etc/pam.d").mkdir(exist_ok=True)
        for name in ("sudo", "runuser"):
            Path("/etc/pam.d", name).write_text(
                "auth required pam_permit.so\naccount required pam_permit.so\nsession required pam_permit.so\n"
            )
        Path("/etc/sudoers").write_text(
            'root ALL=(ALL) ALL\n'
            'frpmanager ALL=(root) NOPASSWD: /usr/local/sbin/frp-manager-security-check ""\n'
        )
        Path("/etc/sudoers").chmod(0o440)
        Path("/usr/bin/systemctl").write_text(
            '#!/bin/sh\n'
            'case "$*" in\n'
            '  "show --property=MainPID --value frps.service") '
            'pid=$(cat /run/rehearsal/frps.pid); kill -0 "$pid" && printf "%s\\n" "$pid";;\n'
            '  "is-active frps.service"|"is-active frpc"|"is-active --quiet frpc")\n'
            '    case "$*" in *frps.service) name=frps;; *) name=frpc;; esac\n'
            '    pid=$(cat "/run/rehearsal/$name.pid"); kill -0 "$pid" && echo active;;\n'
            '  *) exit 2;;\n'
            'esac\n'
        )
        Path("/usr/bin/systemctl").chmod(0o755)
        Path("/usr/local/sbin/guest-readonly-dispatch").write_text(
            '#!/bin/sh\n'
            'case "$SSH_ORIGINAL_COMMAND" in\n'
            ' "sudo -n /usr/local/sbin/frp-manager-security-check") '
            'exec /usr/bin/sudo -n /usr/local/sbin/frp-manager-security-check;;\n'
            ' *) exit 126;;\n'
            'esac\n'
        )
        Path("/usr/local/sbin/guest-readonly-dispatch").chmod(0o755)

    @classmethod
    def configure_frp(cls):
        fw.FRPS.write_text(
            'bindPort = 7000\nauth.method = "token"\nauth.token = "rehearsal-only-token"\n'
            'transport.tls.force = true\n'
            'allowPorts = [{single = 8050}, {single = 20001}, {single = 25565}, {single = 24001}]\n'
        )
        fw.FRPS.chmod(0o600)
        cls.worker.SOURCE.write_text(
            'serverAddr = "127.0.0.1"\nserverPort = 7000\n'
            'auth.method = "token"\nauth.token = "rehearsal-only-token"\n'
            'webServer.addr = "127.0.0.1"\nwebServer.port = 7400\n'
            'webServer.user = "rehearsal"\nwebServer.password = "rehearsal-only-api"\n'
        )
        cls.worker.ENABLED.touch()
        cls.worker.MANAGE_ENABLED.touch()

    @classmethod
    def restart_frpc(cls):
        if cls.frpc is not None:
            stop(cls.frpc)
        cls.frpc = cls.start(FRPC_BIN, "-c", str(cls.worker.SOURCE), log="frpc")
        Path("/run/rehearsal/frpc.pid").write_text(str(cls.frpc.pid))
        ready(lambda: listen(7400))

    @staticmethod
    def configure_ssh():
        ssh_dir = Path("/etc/ssh")
        ssh_dir.mkdir(exist_ok=True)
        for name in ("host", "client"):
            command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(KEYS / name))
        host_public = (KEYS / "host.pub").read_text()
        client_public = (KEYS / "client.pub").read_text()
        (KEYS / "known_hosts").write_text(f"{PEER_IP} {host_public}")
        (ssh_dir / "authorized_keys").write_text(f"restrict {client_public}")
        (ssh_dir / "sshd_config").write_text(
            f"ListenAddress {PEER_IP}\nPort 22\nHostKey {KEYS / 'host'}\n"
            "AuthorizedKeysFile /etc/ssh/authorized_keys\nPidFile /run/sshd.pid\n"
            "PermitRootLogin no\nAllowUsers frpmanager\nDisableForwarding yes\n"
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\n"
            "ForceCommand /usr/local/sbin/guest-readonly-dispatch\n"
        )
        command(SSHD, "-t", "-f", str(ssh_dir / "sshd_config"))

    @classmethod
    def start_ssh(cls):
        cls.sshd = cls.start(SSHD, "-D", "-e", "-f", "/etc/ssh/sshd_config", log="sshd")
        ready(lambda: listen(22))

    @staticmethod
    def rule_files():
        return [Path(path).read_bytes() for path in ("/etc/ufw/user.rules", "/etc/ufw/user6.rules")]

    def current_proxy(self):
        return next((t for t in app.get_tunnels()["tunnels"] if t["name"] == "rehearsal-tcp"), None)

    def test_pinned_ssh_observer_has_no_write_access(self):
        result = app.get_frps_security()
        self.assertTrue(result["available"])
        self.assertTrue(any(check["name"] == "FRPS service" and check["result"] == "passed"
                            for check in result["checks"]))
        states = app.get_firewall_states()
        self.assertTrue(all(states[key] == "rule_present" for key in OBSERVED))
        self.assertEqual(states[("tcp", TEST_PORT)], "missing")
        ssh_client("sudo -n /usr/local/sbin/frp-manager-firewall --status", expected=126)
        for denied in ("/usr/local/sbin/frp-manager-firewall", "/usr/sbin/ufw"):
            result = subprocess.run(
                ["runuser", "-u", "frpmanager", "--", "/usr/bin/sudo", "-n", "-l", denied],
                capture_output=True, text=True, timeout=10,
            )
            self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.rule_files(), self.original_rule_files)

    def test_real_tunnel_create_apply_observe_outage_delete(self):
        self.worker.REQUEST.write_text(json.dumps({
            "tunnel": {"name": "rehearsal-tcp", "protocol": "tcp", "local_ip": PEER_IP,
                       "local_port": 18080, "public_port": TEST_PORT},
        }))
        self.worker.worker()
        self.assertEqual(json.loads(self.worker.STATUS.read_text())["state"], "success")
        self.assertEqual(self.current_proxy()["status"], "running")
        self.assertFalse(UfwIntegration.probe("tcp", TEST_PORT))
        self.assertEqual(app.get_firewall_states()[("tcp", TEST_PORT)], "missing")

        result, failed = fw.administer("dry-run", None, fw.execute)
        self.assertFalse(failed, result)
        self.assertEqual(result["add"], [f"{TEST_PORT}/tcp"])
        self.assertEqual(self.rule_files(), self.original_rule_files)
        with self.assertRaisesRegex(fw.Refused, "Apply disabled"):
            fw.administer("apply", result["plan"], fw.execute)
        read_policy(enabled=True)
        result, failed = fw.administer("dry-run", None, fw.execute)
        self.assertFalse(failed, result)
        result, failed = fw.administer("apply", result["plan"], fw.execute)
        self.assertFalse(failed, result)
        self.assertEqual(app.get_firewall_states()[("tcp", TEST_PORT)], "rule_present")
        self.assertEqual(self.fetch_through_proxy(), "preproduction-echo")
        self.assert_manual_rules()

        stop(self.sshd)
        with self.assertRaisesRegex(RuntimeError, "Connection refused"):
            app.get_frps_security()
        self.assertEqual(app.get_firewall_states(), {})
        self.assertEqual(self.current_proxy()["status"], "running")
        self.assertEqual(self.fetch_through_proxy(), "preproduction-echo")
        self.start_ssh()
        self.assertEqual(app.get_firewall_states()[("tcp", TEST_PORT)], "rule_present")

        self.worker.REQUEST.write_text(json.dumps({"action": "delete", "name": "rehearsal-tcp"}))
        self.worker.worker()
        self.assertEqual(json.loads(self.worker.STATUS.read_text())["state"], "success")
        self.assertIsNone(self.current_proxy())
        self.assertEqual(app.get_firewall_states()[("tcp", TEST_PORT)], "rule_present")
        self.assertFalse(listen(TEST_PORT))
        self.assertEqual(
            [row["action"] for row in json.loads(self.worker.HISTORY_PUBLIC.read_text())["versions"][:2]],
            ["delete", "create"],
        )

        events = (fw.STATE / "audit.jsonl").read_text().splitlines()
        intent = next(json.loads(line) for line in reversed(events)
                      if json.loads(line)["event"] == "add_intent")
        self.assertEqual(intent["port"], f"{TEST_PORT}/tcp")
        read_policy()
        ufw("delete", "allow", "in", intent["port"], "comment", intent["comment"])
        self.assertEqual(ufw("status", "verbose"), self.baseline)
        self.assertEqual(app.get_firewall_states()[("tcp", TEST_PORT)], "missing")
        self.assertFalse(UfwIntegration.probe("tcp", TEST_PORT))
        self.assertTrue(all(app.get_firewall_states()[key] == "rule_present" for key in OBSERVED))

    def assert_manual_rules(self):
        baseline = [line for line in self.baseline.splitlines() if "# manual baseline" in line]
        current = [line for line in ufw("status", "verbose").splitlines() if "# manual baseline" in line]
        self.assertEqual(len(baseline), 10)
        self.assertEqual(current, baseline)

    @staticmethod
    def fetch_through_proxy():
        return command(
            "ip", "netns", "exec", "ufw-client", "/usr/bin/python3", "-c",
            "from urllib.request import urlopen; from sys import argv;"
            "print(urlopen(argv[1], timeout=4).read().decode().strip())",
            f"http://{PEER_IP}:{TEST_PORT}/probe.txt",
        ).strip()


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Preproduction)
    sys.exit(0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1)
