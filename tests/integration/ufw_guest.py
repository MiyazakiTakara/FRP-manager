"""Integration suite for a disposable, offline QEMU guest with UFW.

The VM must boot with frp_ufw_disposable=1 and no physical/virtual NIC. The
suite uses a guest-only veth pair and a PID fixture for the FRPS systemd unit.
"""
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import threading
import unittest

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "scripts/frps-firewall.py"
spec = importlib.util.spec_from_file_location("frp_firewall", MODULE)
fw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fw)


def command(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=20)
    if result.returncode:
        raise AssertionError(f"{args} exited {result.returncode}: {result.stdout}{result.stderr}")
    return result.stdout


def ufw(*args):
    return command(fw.UFW, *args)


def policy(ports, enabled=True):
    fw.POLICY.write_text(json.dumps({
        "version": 1, "apply_enabled": enabled, "ipv6": True,
        "ports": [{"protocol": proto, "port": port} for proto, port in ports],
    }))
    fw.POLICY.chmod(0o600)


MINECRAFT = ("tcp", 25565)
DOWNLOADS = ("tcp", 20001)
UDP = ("udp", 24002)
PROXY_PORTS = [DOWNLOADS, UDP, ("tcp", 24003), ("udp", 24004)]
PEER_IP = "192.0.2.1"


def safe_guest():
    arguments = Path("/proc/cmdline").read_text().split()
    if (os.geteuid() != 0 or "frp_ufw_disposable=1" not in arguments
            or set(os.listdir("/sys/class/net")) != {"lo"}):
        raise SystemExit("Use only an offline disposable guest with frp_ufw_disposable=1 and no NIC")


class UfwIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        safe_guest()
        fw.STATE.mkdir(parents=True, exist_ok=True)
        fw.POLICY.parent.mkdir(parents=True, exist_ok=True)
        fw.FRPS.parent.mkdir(parents=True, exist_ok=True)
        fw.FRPS.write_text("bindPort = 7000\nallowPorts = [{single = 20001}, {single = 25565}, "
                           "{ start = 24000, end = 24010 }]\n")
        cls.addClassCleanup(fw.FRPS.unlink)
        cls.addClassCleanup(fw.POLICY.unlink, missing_ok=True)
        cls.prepare_network()
        ufw("--force", "enable")
        ufw("allow", "in", "22/tcp", "comment", "manual management")
        ufw("allow", "in", "25565/tcp", "comment", "manual game")
        ufw("deny", "in", "24008:24010/udp", "comment", "manual restriction")
        for protocol, port in PROXY_PORTS:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM)
            cls.addClassCleanup(sock.close)
            sock.bind(("0.0.0.0", port))
            if protocol == "tcp":
                sock.listen(5)
            else:
                threading.Thread(target=cls.echo_udp, args=(sock,), daemon=True).start()

    @staticmethod
    def echo_udp(sock):
        try:
            while True:
                data, peer = sock.recvfrom(1024)
                sock.sendto(data, peer)
        except OSError:
            pass

    @staticmethod
    def prepare_network():
        command("ip", "netns", "add", "ufw-client")
        command("ip", "link", "add", "ufw-server", "type", "veth", "peer", "name", "ufw-peer")
        command("ip", "address", "add", f"{PEER_IP}/30", "dev", "ufw-server")
        command("ip", "link", "set", "ufw-server", "up")
        command("ip", "link", "set", "ufw-peer", "netns", "ufw-client")
        command("ip", "-n", "ufw-client", "address", "add", "192.0.2.2/30", "dev", "ufw-peer")
        command("ip", "-n", "ufw-client", "link", "set", "ufw-peer", "up")
        command("ip", "-n", "ufw-client", "link", "set", "lo", "up")

    @staticmethod
    def run_ufw(binary, *args):
        if binary == fw.SYSTEMCTL:
            if args != ("show", "--property=MainPID", "--value", "frps.service"):
                raise AssertionError(args)
            return str(os.getpid())
        return fw.execute(binary, *args)

    @staticmethod
    def probe(protocol, port):
        program = """
import socket, sys
p, address, port = sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_STREAM if p == 'tcp' else socket.SOCK_DGRAM) as sock:
    sock.settimeout(0.6)
    try:
        sock.connect((address, int(port)))
        if p == 'udp':
            sock.send(b'ufw-guest')
            assert sock.recv(32) == b'ufw-guest'
    except (TimeoutError, ConnectionRefusedError):
        sys.exit(2)
"""
        result = subprocess.run(
            ["ip", "netns", "exec", "ufw-client", "/usr/bin/python3", "-c", program,
             protocol, PEER_IP, str(port)], capture_output=True, text=True, timeout=10,
        )
        if result.returncode not in (0, 2):
            raise AssertionError(result.stderr)
        return result.returncode == 0

    @staticmethod
    def snapshot():
        return ufw("status", "verbose")

    def test_conflict_blocks_whole_plan(self):
        policy([("udp", 24009), ("tcp", 24003)])
        baseline = self.snapshot()
        preview, failed = fw.administer("dry-run", None, self.run_ufw)
        self.assertTrue(failed)
        self.assertEqual(preview["add"], ["24003/tcp"])
        self.assertTrue(any("24009/udp: overlapping" in reason for reason in preview["problems"]))
        _, failed = fw.administer("apply", preview["plan"], self.run_ufw)
        self.assertTrue(failed)
        self.assertEqual(self.snapshot(), baseline)

    def test_read_only_status_leaves_persistent_rules_untouched(self):
        policy([MINECRAFT, DOWNLOADS], enabled=False)
        files = [Path("/etc/ufw/user.rules"), Path("/etc/ufw/user6.rules")]
        before = [path.read_bytes() for path in files]
        baseline = self.snapshot()
        status = json.loads(command("/usr/bin/python3", str(MODULE), "--status"))
        self.assertEqual([(row["port"], row["state"]) for row in status["ports"]],
                         [(20001, "missing"), (25565, "rule_present")])
        self.assertEqual(self.snapshot(), baseline)
        self.assertEqual([path.read_bytes() for path in files], before)

    def test_rollback_restores_real_rules_after_second_add(self):
        def fail_after_add(binary, *args):
            result = self.run_ufw(binary, *args)
            if args[:3] == ("allow", "in", "24004/udp"):
                raise fw.Refused("Injected error after real UFW write")
            return result

        policy([("tcp", 24003), ("udp", 24004)])
        baseline = self.snapshot()
        result, failed = fw.administer("dry-run", None, self.run_ufw)
        self.assertFalse(failed, result)
        with self.assertRaisesRegex(fw.Refused, "transaction rolled back"):
            fw.administer("apply", result["plan"], fail_after_add)
        self.assertEqual(self.snapshot(), baseline)
        self.assertFalse((fw.STATE / "pending.json").exists())
        self.assertFalse(self.probe("tcp", 24003))
        self.assertFalse(self.probe("udp", 24004))

    def test_scoped_tcp_apply_leaves_observed_missing_port_closed(self):
        target = ("tcp", 24003)
        policy([MINECRAFT, DOWNLOADS, target])
        scoped = json.loads(fw.POLICY.read_text())
        scoped.update(version=2, write_ports=[{"protocol": target[0], "port": target[1]}])
        fw.POLICY.write_text(json.dumps(scoped))
        preview, failed = fw.administer("dry-run", None, self.run_ufw)
        self.assertFalse(failed, preview)
        self.assertEqual(preview["write_scope"], ["24003/tcp"])
        self.assertEqual(preview["add"], ["24003/tcp"])
        applied, failed = fw.administer("apply", preview["plan"], self.run_ufw)
        self.assertFalse(failed, applied)
        self.assertEqual({p["port"]: p["state"] for p in applied["firewall"]["ports"]},
                         {20001: "missing", 24003: "rule_present", 25565: "rule_present"})
        self.assertFalse(self.probe(*DOWNLOADS))
        self.assertTrue(self.probe(*target))

    def test_tcp_udp_idempotence_and_manual_preservation(self):
        policy([MINECRAFT, DOWNLOADS, UDP], enabled=False)
        baseline = self.snapshot()
        result, failed = fw.administer("dry-run", None, self.run_ufw)
        self.assertFalse(failed, result)
        self.assertEqual(result["add"], ["20001/tcp", "24002/udp"])
        self.assertEqual(self.snapshot(), baseline)
        with self.assertRaisesRegex(fw.Refused, "Apply disabled"):
            fw.administer("apply", result["plan"], self.run_ufw)
        self.assertFalse(self.probe(*DOWNLOADS))
        self.assertFalse(self.probe(*UDP))

        policy([MINECRAFT, DOWNLOADS, UDP])
        result, failed = fw.administer("dry-run", None, self.run_ufw)
        self.assertFalse(failed, result)
        result, failed = fw.administer("apply", result["plan"], self.run_ufw)
        self.assertFalse(failed, result)
        self.assertTrue(self.probe(*DOWNLOADS))
        self.assertTrue(self.probe(*UDP))
        for binary, chain in (("iptables", "ufw-user-input"), ("ip6tables", "ufw6-user-input")):
            for protocol, port in (DOWNLOADS, UDP):
                command(binary, "-C", chain, "-p", protocol, "--dport", str(port), "-j", "ACCEPT")

        current = self.snapshot()
        existing = [line for line in baseline.splitlines() if "# manual " in line]
        self.assertEqual([line for line in current.splitlines() if "# manual " in line], existing)
        result, failed = fw.administer("dry-run", None, self.run_ufw)
        self.assertFalse(failed, result)
        self.assertEqual(result["add"], [])
        _, failed = fw.administer("apply", result["plan"], self.run_ufw)
        self.assertFalse(failed)
        self.assertEqual(self.snapshot(), current)


if __name__ == "__main__":
    unittest.main(verbosity=2)
