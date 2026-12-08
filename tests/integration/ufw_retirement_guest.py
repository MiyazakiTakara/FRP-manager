"""One-port retirement against real UFW in the isolated offline QEMU guest."""
import json
import socket
import time
import unittest

from ufw_guest import UfwIntegration, fw, policy, ufw


class RetirementIntegration(UfwIntegration):
    def baseline(self):
        named = ("tcp", 20099)
        fw.FRPS.write_text("bindPort = 7000\nallowPorts = [{single = 20099}]\n")
        sock = socket.socket()
        self.addCleanup(sock.close)
        sock.bind(("0.0.0.0", named[1]))
        sock.listen(1)
        initial = self.snapshot()
        policy([named])
        plan, failed = fw.administer("dry-run", None, self.run_ufw)
        self.assertFalse(failed, plan)
        result, failed = fw.administer("apply", plan["plan"], self.run_ufw)
        self.assertFalse(failed, result)
        # Bring freshly generated rate-limit footers into the live lab before recording retirement.
        ufw("reload")
        self.assertTrue(self.probe(*named))
        audit = (fw.STATE / "audit.jsonl").read_text().splitlines()
        owner = next(json.loads(line)["transaction"] for line in reversed(audit)
                     if json.loads(line)["event"] == "add_intent")
        # Keep the observer policy disarmed while retaining the read-only status.
        source = json.loads(fw.POLICY.read_text())
        source.update(version=2, apply_enabled=False, write_ports=[])
        fw.POLICY.write_text(json.dumps(source))
        witness = {"tunnel": "firewall-test", "protocol": "tcp", "port": 20099,
                   "baseline_version": 10, "baseline_sha256": "f" * 64}
        now = int(time.time())
        fw.RETIRE_POLICY.write_text(json.dumps(dict(witness, version=2, apply_enabled=True, owner=owner,
                                                   ipv6=True, approval=owner[-32:], issued_at=now-5,
                                                   expires_at=now+120)))
        fw.RETIRE_POLICY.chmod(0o600)
        receipt = dict(witness, delete_version=11, delete_sha256="e" * 64,
                       deleted_at=now, verified_at=now)
        draft, failed = fw.administer("retire-dry-run", None, self.run_ufw, receipt)
        self.assertFalse(failed, draft)
        self.assertFalse(draft["ready"])
        sock.close()
        draft, failed = fw.administer("retire-dry-run", None, self.run_ufw, receipt)
        self.assertFalse(failed, draft)
        self.assertTrue(draft["ready"])
        return initial, draft, receipt

    def test_partial_delete_rollback_against_real_ufw(self):
        initial, draft, receipt = self.baseline()
        owned = self.snapshot()

        def delete_one(binary, *args):
            if args[:4] == ("delete", "allow", "in", "20099/tcp"):
                # Inject a failure after the actual IPv4 rule is removed.
                numbered = ufw("status", "numbered").splitlines()
                row = next(line for line in numbered if "20099/tcp " in line and "(v6)" not in line)
                index = row.split("[", 1)[1].split("]", 1)[0].strip()
                ufw("--force", "delete", index)
                raise fw.Refused("Injected error after real IPv4 deletion")
            return self.run_ufw(binary, *args)

        with self.assertRaisesRegex(fw.Refused, "were restored"):
            fw.administer("retire-apply", draft["plan"], delete_one, receipt)
        self.assertEqual(self.snapshot(), owned)
        self.assertFalse((fw.STATE / "pending.json").exists())
        # Exercise the real approved path after verified rollback so the next test starts clean.
        receipt["verified_at"] = int(time.time())
        draft, failed = fw.administer("retire-dry-run", None, self.run_ufw, receipt)
        self.assertFalse(failed, draft)
        result, failed = fw.administer("retire-apply", draft["plan"], self.run_ufw, receipt)
        self.assertFalse(failed, result)
        self.assertEqual(self.snapshot(), initial)

    def test_owned_rule_removal_and_manual_preservation(self):
        initial, draft, receipt = self.baseline()
        result, failed = fw.administer("retire-apply", draft["plan"], self.run_ufw, receipt)
        self.assertFalse(failed, result)
        self.assertTrue(result["retired"])
        self.assertEqual(self.snapshot(), initial)
        self.assertFalse(self.probe("tcp", 20099))
        self.assertFalse((fw.STATE / "pending.json").exists())


if __name__ == "__main__":
    suite = unittest.TestSuite(RetirementIntegration(name) for name in (
        "test_partial_delete_rollback_against_real_ufw", "test_owned_rule_removal_and_manual_preservation",
    ))
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
