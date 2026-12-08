"""Retirement guards and rollback with synthetic rule and history fixtures."""
from contextlib import ExitStack
import importlib.util
import json
from pathlib import Path
import sqlite3
import tempfile
from datetime import datetime, timezone
import time
import unittest
from unittest.mock import patch

from test_frps_firewall import fw, ufw_output, SSH

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("retirement_watch", ROOT / "scripts/watch-firewall-retirement.py")
watcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watcher)
OWNER = fw.TAG + "c" * 32
PAIR = ("tcp", 20099)
COMMENT = fw.rule_comment(OWNER, PAIR)
V4 = fw.Rule("20099/tcp", "ALLOW", "IN", "Anywhere", COMMENT)
V6 = fw.Rule("20099/tcp (v6)", "ALLOW", "IN", "Anywhere (v6)", COMMENT)
BEFORE = b'''serverAddr = "test.invalid"
[[proxies]]
name = "old"
type = "tcp"
remotePort = 25565
[[proxies]]
name = "firewall-test"
type = "tcp"
remotePort = 20099
'''
AFTER = BEFORE.split(b"[[proxies]]\nname = \"firewall-test\"")[0]
BASE = (7, watcher.file_digest(BEFORE))
NOW = int(time.time())
STAMP = datetime.fromtimestamp(NOW, timezone.utc).isoformat()
APPROVAL = "e" * 32
RECEIPT = {"tunnel": "firewall-test", "protocol": "tcp", "port": 20099,
           "baseline_version": BASE[0], "baseline_sha256": BASE[1],
           "delete_version": 8, "delete_sha256": watcher.file_digest(AFTER),
           "deleted_at": NOW, "verified_at": NOW}


class RetirementTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.state = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.rules = [SSH, V4, V6]
        self.listeners = ""
        self.writes = []
        self.failure = None
        self.policy = {**{k: RECEIPT[k] for k in ("tunnel","protocol","port","baseline_version","baseline_sha256")},
                       "version": 2, "apply_enabled": True, "ipv6": True, "owner": OWNER,
                       "approval": APPROVAL, "issued_at": NOW-5, "expires_at": NOW+180}
        self.observed = {"version": 2, "apply_enabled": False, "ipv6": True,
                         "ports": [{"protocol": "tcp", "port": 20099}], "write_ports": []}
        self.audit = self.state / "audit.jsonl"
        events = [
            {"event": "add_intent", "port": "20099/tcp", "comment": COMMENT},
            {"event": "add_verified", "port": "20099/tcp"},
            {"event": "applied", "ports": ["20099/tcp"]},
        ]
        self.audit.write_text("".join(json.dumps(dict(event, transaction=OWNER, mode="apply")) + "\n"
                                      for event in events))
        stack.enter_context(patch.object(fw, "STATE", self.state))
        stack.enter_context(patch.object(fw, "trusted_directory"))
        stack.enter_context(patch.object(fw, "open_state_file", side_effect=lambda n: (self.state/n).open("a")))
        stack.enter_context(patch.object(fw, "read_root_file", side_effect=self.read))

    def read(self, path, *args, **kwargs):
        return {fw.POLICY: json.dumps(self.observed).encode(),
                fw.RETIRE_POLICY: json.dumps(self.policy).encode(),
                fw.FRPS: b"allowPorts = [{single = 20099}]",
                fw.UFW_DEFAULTS: b"IPV6=yes", self.audit: self.audit.read_bytes(),
                Path("/etc/ufw/user.rules"): b"", Path("/etc/ufw/user6.rules"): b""}[path]

    def run_firewall(self, binary, *args):
        if binary == fw.SYSTEMCTL:
            return "42"
        if binary == fw.SS:
            return self.listeners
        if binary in ("/usr/sbin/iptables-save", "/usr/sbin/ip6tables-save"):
            ipv6 = "ip6tables" in binary
            pair = V6 if ipv6 else V4
            chain = "ufw6-user-input" if ipv6 else "ufw-user-input"
            return f"*filter\n:{chain} - [0:0]\n" + (f"-A {chain} -p tcp -m tcp --dport 20099 -j ACCEPT\n"
                                 if pair in self.rules else "") + "COMMIT\n"
        if args == ("status", "verbose"):
            return ufw_output(self.rules)
        if args == ("--dry-run", "delete", "allow", "in", "20099/tcp", "comment", COMMENT):
            return ""
        self.writes.append(args)
        if args == ("delete", "allow", "in", "20099/tcp", "comment", COMMENT):
            self.rules.remove(V4)
            if self.failure:
                if self.failure == "drift":
                    self.rules.insert(0, fw.Rule("443/tcp", "ALLOW", "IN", "Anywhere", "other"))
                raise fw.Refused("simulated failure after IPv4 deletion")
            self.rules.remove(V6)
        elif args == ("allow", "in", "20099/tcp", "comment", COMMENT):
            self.rules.insert(self.rules.index(V6), V4)
        else:
            raise AssertionError(args)
        return ""

    def preview(self, receipt=RECEIPT):
        data, failed = fw.administer("retire-dry-run", None, self.run_firewall, receipt)
        self.assertFalse(failed)
        return data

    def apply(self, digest, receipt=RECEIPT):
        return fw.administer("retire-apply", digest, self.run_firewall, receipt)

    def test_exact_owned_dual_stack_retirement_and_audit(self):
        draft = self.preview()
        result, failed = self.apply(draft["plan"])
        self.assertFalse(failed)
        self.assertTrue(result["retired"])
        self.assertEqual(self.rules, [SSH])
        self.assertEqual(len(self.writes), 1)
        self.assertFalse((self.state / "pending.json").exists())
        with self.assertRaisesRegex(fw.Refused, "already retired"):
            self.preview()

    def test_missing_receipt_and_live_listener_refuse(self):
        self.assertFalse(self.preview(None)["ready"])
        for owner in (42, 99):
            self.listeners = f'tcp LISTEN 0 128 *:20099 *:* users:(("f",pid={owner},fd=3))\n'
            self.assertFalse(self.preview()["ready"])
            with self.assertRaisesRegex(fw.Refused, "gate closed"):
                self.apply("a" * 64)
        self.assertEqual(self.writes, [])

    def test_different_deletion_receipt_refuses(self):
        with self.assertRaisesRegex(fw.Refused, "Deletion receipt"):
            self.preview(dict(RECEIPT, tunnel="another"))
        self.assertEqual(self.writes, [])

    def test_partial_or_unowned_rules_refuse(self):
        for rules in ([SSH, V4], [SSH, V4, V6._replace(comment="manual")],
                      [SSH, V4, V6, fw.Rule("20098:20101/tcp", "DENY", "IN", "Anywhere", "")]):
            self.rules = rules
            with self.subTest(rules=rules), self.assertRaises(fw.Refused):
                self.preview()
        self.assertEqual(self.writes, [])

    def test_incomplete_ownership_refuses(self):
        self.audit.write_text("".join(self.audit.read_text().splitlines(keepends=True)[:-1]))
        with self.assertRaisesRegex(fw.Refused, "No completed"):
            self.preview()
        self.assertEqual(self.writes, [])

    def test_closed_policy_and_stale_plan_refuse(self):
        draft = self.preview()
        self.policy["apply_enabled"] = False
        with self.assertRaises(fw.Refused):
            self.apply(draft["plan"])
        self.policy["apply_enabled"] = True
        self.rules.insert(0, fw.Rule("443/tcp", "ALLOW", "IN", "Anywhere", "other"))
        with self.assertRaisesRegex(fw.Refused, "stale"):
            self.apply(draft["plan"])
        self.assertEqual(self.writes, [])

    def test_elapsed_approval_denies_even_with_valid_receipt(self):
        plan = self.preview()
        with patch.object(fw.time, "time", return_value=self.policy["expires_at"]):
            fresh = dict(RECEIPT, verified_at=self.policy["expires_at"])
            self.assertFalse(self.preview(fresh)["approval_active"])
            with self.assertRaises(fw.Refused):
                self.apply(plan["plan"], fresh)
        self.assertEqual(self.writes, [])

    def test_stale_receipt_refuses_before_mutation(self):
        with patch.object(fw.time, "time", return_value=NOW + 31):
            with self.assertRaisesRegex(fw.Refused, "Deletion receipt"):
                self.preview()
        self.assertEqual(self.writes, [])

    def test_generated_ufw_footer_drift_blocks_before_deleting(self):
        def read_drift(path, *args, **kwargs):
            if path == Path("/etc/ufw/user6.rules"):
                return b"-A ufw6-user-limit -j REJECT\n"
            return self.read(path, *args, **kwargs)

        with patch.object(fw, "read_root_file", side_effect=read_drift):
            with self.assertRaisesRegex(fw.Refused, "footer differs"):
                self.preview()
        self.assertEqual(self.writes, [])

    def test_partial_failure_restores_both_families(self):
        self.failure = "partial"
        with self.assertRaisesRegex(fw.Refused, "were restored"):
            self.apply(self.preview()["plan"])
        self.assertEqual(self.rules, [SSH, V4, V6])
        self.assertFalse((self.state / "pending.json").exists())

    def test_external_drift_blocks_rollback_and_retry(self):
        self.failure = "drift"
        with self.assertRaisesRegex(fw.Refused, "rollback incomplete"):
            self.apply(self.preview()["plan"])
        self.assertEqual(self.rules[0].comment, "other")
        self.assertTrue((self.state / "pending.json").exists())
        with self.assertRaisesRegex(fw.Refused, "previous transaction"):
            self.preview()


class EvidenceTests(unittest.TestCase):
    def connection(self, result=AFTER, event="success", action="delete"):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript(
            "CREATE TABLE versions(id,action,tunnel,sha256,config,recorded_at); "
            "CREATE TABLE operation_events(id,action,tunnel,outcome,rollback_failed,recorded_at);"
        )
        for version, verb, blob in ((7, "create", BEFORE), (8, action, result)):
            db.execute("INSERT INTO versions VALUES(?,?,?,?,?,?)",
                       (version, verb, "firewall-test", watcher.file_digest(blob), blob, STAMP))
        db.execute("INSERT INTO operation_events VALUES (1,'delete','firewall-test',?,0,?)", (event,STAMP))
        return db

    def test_latest_successful_exact_panel_delete(self):
        with patch.object(watcher.time, "time", return_value=NOW):
            self.assertEqual(watcher.change_evidence(self.connection(), AFTER, BASE), RECEIPT)

    def test_transient_disconnect_without_delete_is_only_waiting(self):
        db = self.connection()
        db.execute("DELETE FROM versions WHERE id=8")
        self.assertEqual(watcher.change_evidence(db, BEFORE, BASE), {"waiting": True})

    def test_failure_additional_config_change_and_reuse_refuse(self):
        reused = AFTER + b'[[proxies]]\nname = "new"\ntype = "tcp"\nremotePort = 20099\n'
        candidates = ((AFTER, "failed", "delete"), (AFTER, "success", "edit"),
                      (reused, "success", "delete"))
        for blob, outcome, action in candidates:
            with self.subTest(outcome=outcome, action=action), self.assertRaises(ValueError):
                watcher.change_evidence(self.connection(blob, outcome, action), blob, BASE)

    def config(self):
        return {"lxc":"root@lxc", "lxc_key":"key", "known_hosts":"known",
                "ovh":"admin@ovh", "ovh_key":"other", "owner":OWNER,
                "baseline_version":BASE[0], "baseline_sha256":BASE[1],
                "approval":APPROVAL, "expires_at":NOW+100}

    def watch_replies(self):
        guard = {"retire": "20099/tcp", "owner": OWNER, "approval_active": True,
                 "approval": APPROVAL, "expires_at": NOW+100}
        waiting = dict(guard, ready=False, listener="frps")
        ready = dict(guard, ready=True, listener="absent", plan="a" * 64)
        return [{"waiting": True}, waiting, RECEIPT, ready, RECEIPT]

    def test_connection_failure_waits_without_firewall_dispatch(self):
        with tempfile.TemporaryDirectory() as state, patch.object(watcher.time, "sleep"), patch.object(
            watcher.time, "time", side_effect=[NOW, NOW+100]
        ), patch.object(watcher, "ssh", side_effect=watcher.TransportError("test SSH failure")) as request:
            self.assertEqual(watcher.watch(self.config(), Path(state))["outcome"], "expired")
        request.assert_called_once()
        self.assertEqual(request.call_args.args[0], "root@lxc")

    def test_watcher_dispatches_once_after_matching_receipt(self):
        replies = self.watch_replies()
        replies.append({"retired": True, "plan": "a" * 64, "retire": "20099/tcp", "owner": OWNER,
                        "approval": APPROVAL, "expires_at": NOW+100})
        with tempfile.TemporaryDirectory() as state, patch.object(watcher.time, "sleep"), patch.object(
            watcher, "ssh", side_effect=replies
        ) as request:
            self.assertTrue(watcher.watch(self.config(), Path(state))["retired"])
            self.assertEqual((Path(state)/(APPROVAL+".intent")).read_text().strip(),"a"*64)
        cmd, payload = request.call_args.args[-2:]
        self.assertEqual(cmd[-2:], ["--retire-apply", "a" * 64])
        self.assertEqual(json.loads(payload), RECEIPT)
        self.assertEqual(request.call_count, 6)

    def test_watcher_does_not_retry_uncertain_apply_and_reads_result(self):
        replies = self.watch_replies() + [watcher.TransportError("test response lost")]
        with tempfile.TemporaryDirectory() as state, patch.object(watcher.time, "sleep"), patch.object(
            watcher, "ssh", side_effect=replies
        ) as request:
            with self.assertRaisesRegex(ValueError, "no replay"):
                watcher.watch(self.config(), Path(state))
            self.assertEqual(request.call_count, 6)
            reply = {"outcome": "retired", "pending": False, "approval": APPROVAL, "plan": "a"*64}
            with patch.object(watcher, "ssh", return_value=reply) as recovery:
                self.assertTrue(watcher.watch(self.config(), Path(state))["recovered"])
            recovery.assert_called_once()
            self.assertEqual(recovery.call_args.args[-2][-1],"--retire-result")
