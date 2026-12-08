"""Conservative decisions for continuous FRP firewall reconciliation."""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import runpy
import sqlite3
import time
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
AUTO = runpy.run_path(str(SCRIPTS / "reconcile-frps-firewall.py"))
FW = runpy.run_path(str(SCRIPTS / "frps-firewall.py"))
OWNER = "frp-manager-sync-" + "0" * 32
TUNNEL = ("service", "tcp", 24001)
POLICY = {"version": 1, "apply_enabled": True, "ipv6": True,
          "tcp": [[22, 25000]], "udp": [[24000, 24009]], "protected_ports": [24004]}
CONSTRAINTS = ([(22, 25000)], [("tcp", 24003)])


def evidence(configured=(), running=(), deleted=(), version=5, age=0):
    now = int(time.time())
    packet = json.dumps({"version": version, "digest": "a" * 64, "observed_at": now - age,
                         "inventory": configured, "running": running, "deleted": deleted})
    return AUTO["evidence_fields"](packet, now)


def rules(tunnel=TUNNEL, tag=""):
    port = FW["port_spec"](tunnel[1:])
    return [FW["Rule"](port + suffix, "ALLOW", "IN", "Anywhere" + suffix, tag)
            for suffix in ("", " (v6)")]


class AutomationTests(unittest.TestCase):
    def plan(self, observed, active=None, firewall=()):
        return AUTO["plan"](FW, POLICY, observed, active or {}, firewall, CONSTRAINTS)

    def test_running_tcp_and_udp_individual_openings(self):
        udp = ("service-udp", "udp", 24001)
        observed = evidence([TUNNEL, udp], [TUNNEL, udp])
        planned, conflicts = self.plan(observed)
        self.assertEqual(planned, [("open", TUNNEL, None), ("open", udp, None)])
        self.assertFalse(conflicts)

    def test_manual_allow_is_never_adopted(self):
        self.assertEqual(self.plan(evidence([TUNNEL], [TUNNEL]), firewall=rules()), ([], []))
        self.assertEqual(self.plan(evidence(), firewall=rules()), ([], []))

    def test_overlap_refuses_same_port(self):
        result = self.plan(evidence([TUNNEL], [TUNNEL]), firewall=rules()[:1])
        self.assertEqual(result, ([], [TUNNEL]))

    def test_infrastructure_and_frps_range_excluded(self):
        endpoints = [("ssh", "tcp", 22), ("frps", "tcp", 24003),
                     ("protected", "tcp", 24004), ("outside", "tcp", 25001)]
        self.assertEqual(self.plan(evidence(endpoints, endpoints)), ([], []))

    def test_nonrunning_tunnel_never_opens(self):
        self.assertEqual(self.plan(evidence([TUNNEL])), ([], []))

    def test_exact_owner_and_deletion_after_open_required(self):
        owned = {TUNNEL[1:]: (TUNNEL, OWNER, 4)}
        firewall = rules(tag=FW["rule_comment"](OWNER, TUNNEL[1:]))
        self.assertEqual(self.plan(evidence(), owned, firewall), ([], [TUNNEL]))
        self.assertEqual(self.plan(evidence(deleted=[(4, TUNNEL)]), owned, firewall), ([], [TUNNEL]))
        self.assertEqual(self.plan(evidence(deleted=[(5, TUNNEL)]), owned, firewall),
                         ([("close", TUNNEL, OWNER)], []))
        replacement = ("replacement", *TUNNEL[1:])
        self.assertEqual(self.plan(evidence([replacement], [replacement], [(5, TUNNEL)]), owned, firewall),
                         ([], [TUNNEL]))
        with self.assertRaisesRegex(ValueError, "ownership"):
            self.plan(evidence(deleted=[(5, TUNNEL)]), owned, firewall[:1])

    def test_orphaned_tag_halts_automation(self):
        with self.assertRaisesRegex(ValueError, "Unrecognized managed"):
            self.plan(evidence(), firewall=rules(tag=FW["rule_comment"](OWNER, TUNNEL[1:])))

    def test_expired_evidence_and_duplicate_endpoint_rejected(self):
        with self.assertRaisesRegex(ValueError, "Stale"):
            evidence([TUNNEL], [TUNNEL], age=20)
        with self.assertRaisesRegex(ValueError, "Ambiguous"):
            evidence([TUNNEL, ("duplicate", *TUNNEL[1:])])

    def test_ownership_history_survives_restart_and_accepts_new_owner_after_close(self):
        rows = [
            {"mode": "continuous", "event": "observed", "version": 4, "digest": "a" * 64},
            {"mode": "continuous", "event": "intent", "action": "open", "version": 4, "owner": OWNER, "tunnel": list(TUNNEL)},
            {"mode": "continuous", "event": "opened", "version": 4, "owner": OWNER, "tunnel": list(TUNNEL)},
            {"mode": "continuous", "event": "observed", "version": 5, "digest": "b" * 64},
            {"mode": "continuous", "event": "intent", "action": "close", "version": 5, "owner": OWNER, "tunnel": list(TUNNEL)},
            {"mode": "continuous", "event": "closed", "version": 5, "owner": OWNER, "tunnel": list(TUNNEL)},
        ]
        self.assertEqual(AUTO["ownership"](rows[:3])[0], {TUNNEL[1:]: (TUNNEL, OWNER, 4)})
        self.assertEqual(AUTO["ownership"](rows), ({}, (5, "b" * 64)))
        with self.assertRaisesRegex(ValueError, "unresolved"):
            AUTO["ownership"](rows[:-1])
        with self.assertRaisesRegex(ValueError, "Rewritten"):
            AUTO["ownership"](rows + [dict(rows[0], digest="b" * 64)])

    def test_deleted_config_requires_unambiguous_success_in_history(self):
        here = b'[[proxies]]\nname="service"\ntype="tcp"\nremotePort=24001\n'
        removed = b""
        with closing(sqlite3.connect(":memory:")) as db:
            db.executescript("CREATE TABLE versions(id, recorded_at, action, tunnel, sha256, config);"
                             "CREATE TABLE operation_events(action,tunnel,recorded_at,outcome,rollback_failed);")
            for version, stamp, action, config in [(4, "2026-01-01", "create", here),
                                                   (5, "2026-01-02", "delete", removed)]:
                db.execute("INSERT INTO versions VALUES(?,?,?,?,?,?)",
                           (version, stamp, action, "service", hashlib.sha256(config).hexdigest(), config))
            self.assertEqual(AUTO["history_snapshot"](db, removed)["deleted"], [])
            db.execute("INSERT INTO operation_events VALUES('delete','service','2026-01-02','success',0)")
            self.assertEqual(AUTO["history_snapshot"](db, removed)["deleted"], [[5, list(TUNNEL)]])
            db.execute("INSERT INTO operation_events VALUES('delete','service','2026-01-02','failed',1)")
            self.assertEqual(AUTO["history_snapshot"](db, removed)["deleted"], [])
            with self.assertRaisesRegex(ValueError, "does not match"):
                AUTO["history_snapshot"](db, here)


if __name__ == "__main__":
    unittest.main()
