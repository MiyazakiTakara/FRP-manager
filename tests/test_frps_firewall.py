"""Isolated firewall policy, UFW adapter and transaction tests."""
from contextlib import ExitStack
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("frps_firewall", ROOT / "scripts/frps-firewall.py")
fw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fw)

TCP = ("tcp", 25565)
UDP = ("udp", 24002)
CONFIG = b"""
allowPorts = [{single = 25565}, {start = 24000, end = 24100}]
bindPort = 7000
[webServer]
port = 7500
password = "synthetic-secret"
"""
HEADER = """Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip
"""
SSH = fw.Rule("22/tcp (OpenSSH)", "LIMIT", "IN", "Anywhere", "operator rule")


def policy(enabled=False, ipv6=False, endpoints=(TCP, UDP)):
    return json.dumps({"version": 1, "apply_enabled": enabled, "ipv6": ipv6,
                       "ports": [{"protocol": proto, "port": port} for proto, port in endpoints]}).encode()


def ufw_output(rules):
    if not rules:
        return HEADER
    return HEADER + "\nTo                         Action      From\n--                         ------      ----\n" + "\n".join(
        f"{r.destination:<26} {r.action + ' ' + r.direction:<12}{r.source:<26}"
        + (f" # {r.comment}" if r.comment else "") for r in rules
    )


class MockHost:
    def __init__(self, ipv6=False):
        self.ipv6 = ipv6
        self.rules = [SSH]
        self.calls = []
        self.failure = None
        self.fail_delete = False
        self.drift = False
        self.main_pid = "1234"
        self.tcp_owner = self.main_pid

    def __call__(self, binary, *args):
        self.calls.append((binary, *args))
        if (binary, *args) == (fw.UFW, "status", "verbose"):
            return ufw_output(self.rules)
        if binary == fw.SYSTEMCTL:
            if args != ("show", "--property=MainPID", "--value", "frps.service"):
                raise AssertionError(args)
            return self.main_pid + "\n"
        if binary == fw.SS:
            return (f'tcp LISTEN 0 4096 *:25565 *:* users:(("frps",pid={self.tcp_owner},fd=3))\n'
                    f'udp UNCONN 0 0 *:24002 *:* users:(("frps",pid={self.main_pid},fd=4))\n')
        if binary != fw.UFW:
            raise AssertionError((binary, args))
        if args[0] == "--dry-run" and args[1:3] == ("allow", "in"):
            return "Simulated UFW rule"
        if args[:2] == ("allow", "in"):
            port, comment = args[2], args[4]
            self.rules.append(fw.Rule(port, "ALLOW", "IN", "Anywhere", comment))
            if port == self.failure:
                if self.drift:
                    self.rules.insert(0, fw.Rule("443/tcp", "ALLOW", "IN", "Anywhere", "external edit"))
                raise fw.Refused("Simulated error after IPv4 write")
            if self.ipv6:
                self.rules.append(fw.Rule(port + " (v6)", "ALLOW", "IN", "Anywhere (v6)", comment))
                return "Rule added\nRule added (v6)\n"
            return "Rule added\n"
        if args[:3] == ("delete", "allow", "in"):
            if self.fail_delete:
                raise fw.Refused("Simulated rollback command failed")
            port, comment = args[3], args[5]
            self.rules = [r for r in self.rules if not (
                r.comment == comment and r.destination.removesuffix(" (v6)") == port
            )]
            return ""
        raise AssertionError((binary, args))

    @property
    def changes(self):
        return [call for call in self.calls if call[1] in ("allow", "delete")]


class ValidationTests(unittest.TestCase):
    def test_strict_ports_policy(self):
        for raw in (policy(endpoints=(TCP, TCP)), policy(endpoints=(("http", 123),)),
                    policy(endpoints=(("udp", True),)), policy(endpoints=(("udp", 65536),)),
                    policy(endpoints=(("udp", 0),)), policy(endpoints=(("udp", "22"),)),
                    b'{"version":1,"version":1}'):
            with self.subTest(raw=raw), self.assertRaises(fw.Refused):
                fw.parse_policy(raw)
        self.assertEqual(fw.parse_policy(policy(endpoints=(TCP, ("udp", 25565))))[2],
                         [TCP, ("udp", 25565)])

    def test_write_scope_requires_strict_observed_subset(self):
        value = json.loads(policy())
        value.update(version=2, write_ports=[{"protocol": "tcp", "port": 20099}])
        with self.assertRaisesRegex(fw.Refused, "must also appear"):
            fw.parse_policy(json.dumps(value))
        value["write_ports"] = [value["ports"][0]] * 2
        with self.assertRaisesRegex(fw.Refused, "Duplicate"):
            fw.parse_policy(json.dumps(value))
        del value["write_ports"]
        with self.assertRaisesRegex(fw.Refused, "policy schema"):
            fw.parse_policy(json.dumps(value))

    def test_frps_ranges_and_reserved_listeners(self):
        ranges, reserved = fw.frps_constraints(CONFIG)
        self.assertEqual(ranges, [(24000, 24100), (25565, 25565)])
        self.assertEqual(reserved, [("tcp", 7000), ("tcp", 7500)])
        raw = b'allowPorts = [{start = 9, end = 2}]'
        for invalid in (raw, b"", b'allowPorts = [{single = true}]', b'# {{template}}'):
            with self.subTest(raw=invalid), self.assertRaises(fw.Refused):
                fw.frps_constraints(invalid)

    def test_verbose_rules_and_uncertainty(self):
        manual = fw.Rule("25565/tcp", "ALLOW", "IN", "Anywhere", "added manually")
        v6 = fw.Rule("25565/tcp (v6)", "ALLOW", "IN", "Anywhere (v6)", "")
        egress = fw.Rule("Anywhere", "DENY", "OUT", "Anywhere", "")
        self.assertEqual(fw.verbose_rules(ufw_output([SSH, manual, v6, egress])), [SSH, manual, v6, egress])
        self.assertEqual(fw.firewall_state([SSH, manual, v6, egress], TCP, True), "rule_present")
        self.assertEqual(fw.firewall_state([SSH, manual], TCP, True), "conflict")
        self.assertEqual(fw.firewall_state([SSH, manual], ("udp", 25565), False), "missing")
        for rule in (fw.Rule("25560:25570/tcp", "DENY", "IN", "Anywhere", ""),
                     fw.Rule("25565", "ALLOW", "IN", "Anywhere", ""),
                     fw.Rule("25565/tcp", "ALLOW", "IN", "10.0.0.0/8", ""),
                     fw.Rule("Anywhere", "DENY", "IN", "Anywhere", "")):
            with self.subTest(rule=rule):
                self.assertEqual(fw.firewall_state([rule], TCP, False), "conflict")
        for data in ("Status: inactive", HEADER.replace("deny", "allow"), HEADER + "unexpected"):
            with self.subTest(data=data), self.assertRaises(fw.Refused):
                fw.verbose_rules(data)

    def test_ufw_timeout_does_not_disclose_subprocess_output(self):
        with patch.object(fw.subprocess, "run", side_effect=subprocess.TimeoutExpired("synthetic-secret", 5)):
            with self.assertRaisesRegex(fw.Refused, "^ufw unavailable or timed out$"):
                fw.execute(fw.UFW, "status", "verbose")

    def test_symlink_policy_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(fw, "trusted_directory"):
            path = Path(temp)
            (path / "file").write_bytes(policy())
            (path / "link").symlink_to(path / "file")
            with self.assertRaises(OSError):
                fw.read_root_file(path / "link", 16384, private=True)


class TransactionTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.state = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.host = MockHost(ipv6=True)
        self.policy = policy(enabled=True, ipv6=True)
        self.config = CONFIG
        stack.enter_context(patch.object(fw, "STATE", self.state))
        stack.enter_context(patch.object(fw, "trusted_directory"))
        stack.enter_context(patch.object(
            fw, "open_state_file", side_effect=lambda name: (self.state / name).open("a")
        ))
        stack.enter_context(patch.object(fw, "read_root_file", side_effect=self.read_config_file))

    def read_config_file(self, path, *_args, **_kwargs):
        return {fw.POLICY: self.policy, fw.FRPS: self.config, fw.UFW_DEFAULTS: b"IPV6=yes\n"}[path]

    def plan(self):
        result, failed = fw.administer("dry-run", None, self.host)
        self.assertFalse(failed, result)
        return result

    def audit_events(self):
        return [json.loads(row) for row in (self.state / "audit.jsonl").read_text().splitlines()]

    def test_plan_apply_and_repeat_without_changing_manual_rules(self):
        manual = fw.Rule("25565/tcp", "ALLOW", "IN", "Anywhere", "manual")
        self.host.rules += [manual, fw.Rule("25565/tcp (v6)", "ALLOW", "IN", "Anywhere (v6)", "manual")]
        baseline = self.host.rules.copy()
        plan = self.plan()
        self.assertEqual(plan["add"], ["24002/udp"])
        self.assertFalse(self.host.changes)
        result, failed = fw.administer("apply", plan["plan"], self.host)
        self.assertFalse(failed)
        self.assertEqual([p["state"] for p in result["firewall"]["ports"]], ["rule_present", "rule_present"])
        self.assertEqual(self.host.rules[:3], baseline)
        self.assertEqual(self.plan()["add"], [])
        self.assertEqual(len(self.host.changes), 1)
        self.assertFalse((self.state / "pending.json").exists())
        self.assertTrue(any(event["event"] == "applied" for event in self.audit_events()))
        self.assertNotIn("synthetic-secret", str(self.audit_events()))

    def test_observed_only_endpoint_cannot_be_opened_by_apply(self):
        value = json.loads(self.policy)
        value.update(version=2, write_ports=[{"protocol": UDP[0], "port": UDP[1]}])
        self.policy = json.dumps(value).encode()
        plan = self.plan()
        self.assertEqual(plan["write_scope"], ["24002/udp"])
        self.assertEqual(plan["add"], ["24002/udp"])
        result, failed = fw.administer("apply", plan["plan"], self.host)
        self.assertFalse(failed, result)
        self.assertEqual([port["state"] for port in result["firewall"]["ports"]],
                         ["missing", "rule_present"])
        self.assertEqual(len(self.host.changes), 1)
        self.assertEqual(self.host.changes[0][3], "24002/udp")

    def test_policy_gate_and_stale_plan(self):
        self.policy = policy(ipv6=True)
        plan = self.plan()
        with self.assertRaisesRegex(fw.Refused, "Apply disabled"):
            fw.administer("apply", plan["plan"], self.host)
        self.policy = policy(enabled=True, ipv6=True)
        plan = self.plan()
        self.host.rules.append(fw.Rule("443/tcp", "ALLOW", "IN", "Anywhere", "manual"))
        with self.assertRaisesRegex(fw.Refused, "approved plan differs"):
            fw.administer("apply", plan["plan"], self.host)
        self.assertFalse(self.host.changes)

    def test_external_listener_and_reserved_or_outside_port_block_entire_plan(self):
        self.host.tcp_owner = "998"
        self.policy = policy(enabled=True, ipv6=True, endpoints=(TCP, UDP, ("tcp", 7500), ("udp", 9000)))
        result, failed = fw.administer("dry-run", None, self.host)
        self.assertTrue(failed)
        problems = " ".join(result["problems"])
        for expected in ("conflict FRPS listener", "reserved FRPS", "outside FRPS allowPorts"):
            self.assertIn(expected, problems)
        self.assertFalse(self.host.changes)

    def test_concurrent_operator_is_rejected_before_ufw_calls(self):
        with (self.state / "sync.lock").open("a") as lock:
            fw.fcntl.flock(lock, fw.fcntl.LOCK_EX | fw.fcntl.LOCK_NB)
            with self.assertRaisesRegex(fw.Refused, "in progress"):
                fw.administer("apply", "0" * 64, self.host)
        self.assertFalse(self.host.calls)

    def test_ipv6_mismatch_blocks_before_checking_ufw(self):
        self.policy = policy(enabled=True, ipv6=False)
        with self.assertRaisesRegex(fw.Refused, "IPv6 setting differs"):
            fw.administer("dry-run", None, self.host)
        self.assertFalse(self.host.calls)

    def test_partial_dual_stack_failure_restores_exact_baseline(self):
        self.host.failure = "24002/udp"
        with self.assertRaisesRegex(fw.Refused, "rolled back"):
            fw.administer("apply", self.plan()["plan"], self.host)
        self.assertEqual(self.host.rules, [SSH])
        self.assertEqual([call[1] for call in self.host.changes], ["allow", "allow", "delete", "delete"])
        self.assertFalse((self.state / "pending.json").exists())

    def test_invalid_frps_toml_after_first_add_triggers_rollback(self):
        plan = self.plan()

        def run(binary, *args):
            result = self.host(binary, *args)
            if args[:2] == ("allow", "in"):
                self.config = b"secret = ["
            return result

        with self.assertRaisesRegex(fw.Refused, "Malformed FRPS configuration; transaction rolled back"):
            fw.administer("apply", plan["plan"], run)
        self.assertEqual(self.host.rules, [SSH])
        self.assertEqual([call[1] for call in self.host.changes], ["allow", "delete"])
        self.assertFalse((self.state / "pending.json").exists())
        self.assertNotIn("secret", str(self.audit_events()))

    def test_external_edits_prevent_automatic_rollback_and_retry(self):
        self.host.failure = "24002/udp"
        self.host.drift = True
        with self.assertRaisesRegex(fw.Refused, "Rollback incomplete"):
            fw.administer("apply", self.plan()["plan"], self.host)
        self.assertEqual([call[1] for call in self.host.changes], ["allow", "allow"])
        self.assertEqual(self.host.rules[0].comment, "external edit")
        self.assertTrue((self.state / "pending.json").is_file())
        with self.assertRaisesRegex(fw.Refused, "previous transaction"):
            fw.administer("dry-run", None, self.host)

    def test_failed_rollback_retains_audit_and_pending_record(self):
        self.host.failure = "24002/udp"
        self.host.fail_delete = True
        with self.assertRaisesRegex(fw.Refused, "Rollback incomplete"):
            fw.administer("apply", self.plan()["plan"], self.host)
        self.assertTrue((self.state / "pending.json").is_file())
        self.assertIn("rollback_failed", [event["event"] for event in self.audit_events()])


if __name__ == "__main__":
    unittest.main()
