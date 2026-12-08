"""Offline UFW/FRP/SSH/systemd continuous reconciliation test."""
import json
from pathlib import Path
import runpy
import shutil
import socket
import subprocess
import threading
import time
import unittest

from frps_retirement_systemd_guest import RetirementSystemd, ORIGINAL, ctl, put
from frps_ssh_guest import KEYS, PEER_IP, ROOT, UfwIntegration, command, fw, ready, stop, ufw


SYNC = runpy.run_path(str(ROOT / "scripts/reconcile-frps-firewall.py"))
UNIT = "frp-manager-firewall-sync.service"
TIMER = "frp-manager-firewall-sync.timer"


class ContinuousGuest(RetirementSystemd):
    @classmethod
    def configure_frp(cls):
        super().configure_frp()
        with fw.FRPS.open("r+") as stream:
            content = stream.read().replace("{single = 20099}", "{start = 20095, end = 20105}")
            stream.seek(0)
            stream.write(content)
            stream.truncate()

    def panel_request(self, action, name, protocol="tcp", remote=20099):
        request = {"action": "delete", "name": name} if action == "delete" else {
            "tunnel": {"name": name, "protocol": protocol, "local_ip": PEER_IP,
                       "local_port": 18080 if protocol == "tcp" else 18081, "public_port": remote}
        }
        self.worker.REQUEST.write_text(json.dumps(request))
        try:
            self.worker.worker()
        except SystemExit as error:
            raise AssertionError(self.worker.STATUS.read_text()) from error
        self.assertEqual(json.loads(self.worker.STATUS.read_text())["state"], "success")

    def snapshot_input(self):
        inspector = runpy.run_path("/usr/local/sbin/frp-manager-retirement-watch")
        return json.dumps(SYNC["read_evidence"](inspector, vars(self.worker))).encode()

    def reconcile_once(self):
        try:
            ctl("start", UNIT)
        except AssertionError as error:
            response = subprocess.run(["journalctl", "-u", UNIT, "--no-pager", "-n", "16"],
                                      capture_output=True, text=True, timeout=10)
            raise AssertionError(response.stdout) from error
        return json.loads(ctl("show", "-p", "ExecMainStatus", "--value", UNIT))

    def inject_ufw_failure(self, verb):
        original = fw.execute
        context = runpy.run_path(str(ROOT / "scripts/frps-firewall.py"))
        triggered = []

        def injected(binary, *args):
            result = original(binary, *args)
            if binary == fw.UFW and args[0] == verb and not triggered:
                triggered.append(args)
                raise OSError("injected failure after the actual UFW mutation")
            return result

        context["execute"] = injected
        with self.assertRaisesRegex(ValueError, "rolled back"):
            SYNC["reconcile"](context, self.snapshot_input())
        self.assertEqual(len(triggered), 1)
        self.assertFalse((fw.STATE / "pending.json").exists())

    def reboot_volume(self, paths):
        device = Path("/dev/vda")
        if not device.is_block_device():
            return None
        volume = Path("/var/backups/frp-reboot-volume")
        volume.mkdir(parents=True, exist_ok=True)
        command("mount", "-t", "ext4", str(device), str(volume))
        self.addCleanup(command, "/usr/bin/busybox", "umount", str(volume))
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        marker = volume / "boot-id"
        if marker.exists():
            self.assertNotEqual(marker.read_text(), boot_id)
            for path in paths:
                shutil.copy2(volume / path.relative_to("/"), path)
            ufw("reload")
            command("systemd-tmpfiles", "--create", "frp-manager-firewall-sync.conf")
            self.restart_frpc()
            return "restore"
        return volume, boot_id

    @staticmethod
    def save_reboot_fixture(volume, boot_id, paths):
        for path in paths:
            target = volume / path.relative_to("/")
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)
        (volume / "boot-id").write_text(boot_id)
        command("sync")

    def test_continuous_lifecycle(self):
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(udp.close)
        udp.bind((PEER_IP, 18081))
        threading.Thread(target=UfwIntegration.echo_udp, args=(udp,), daemon=True).start()
        ctl("stop", "frp-manager-retirement-expire.timer")
        fw.RETIRE_POLICY.unlink(missing_ok=True)
        self.policy(False)
        put(SYNC["POLICY"], json.dumps({"version": 1, "apply_enabled": False, "ipv6": True,
                                       "tcp": [[20095, 20105], [20001, 20001]],
                                       "udp": [[20095, 20105], [8050, 8050]],
                                       "protected_ports": [7000]}), 0o600)
        # Reuse the disposable observer identity only inside this offline guest.
        sudoers = Path("/etc/sudoers")
        sudoers.write_text(sudoers.read_text() +
            "frpmanager ALL=(root) NOPASSWD: /usr/local/sbin/frp-manager-firewall-reconcile receiver\n")
        command("sudo", "-l", "-U", "frpmanager")
        dispatch = Path("/usr/local/sbin/guest-readonly-dispatch")
        original = dispatch.read_text()
        dispatch.write_text(original.replace('case "$SSH_ORIGINAL_COMMAND" in',
            'case "$SSH_ORIGINAL_COMMAND" in\n'
            '  "/usr/local/sbin/frp-manager-firewall-reconcile receiver")\n'
            '    exec /usr/local/sbin/frp-manager-firewall-receiver;;'))
        put(SYNC["COORDINATOR"], json.dumps({"destination": f"frpmanager@{PEER_IP}",
                                            "identity": str(KEYS / "client"),
                                            "known_hosts": str(KEYS / "known_hosts")}), 0o600)
        ctl("daemon-reload")
        self.addCleanup(ctl, "stop", TIMER)
        ufw("reload")  # Normalize this disposable guest's generated rate-limit chains.
        before = self.snapshot()
        persistent = (self.worker.SOURCE, self.worker.HISTORY_DB, SYNC["POLICY"],
                      fw.STATE / "automation.jsonl", Path("/etc/ufw/user.rules"), Path("/etc/ufw/user6.rules"))
        reboot = self.reboot_volume(persistent)
        if reboot == "restore":
            warm_rules = self.snapshot()
            ctl("enable", "--now", TIMER)
            ready(lambda: ctl("show", "-p", "Result", "--value", UNIT) == "success")
            self.assertEqual(self.reconcile_once(), 0)
            self.assertEqual(self.snapshot(), warm_rules)
            self.panel_request("delete", "reboot-test")
            ready(lambda: self.snapshot() == before, timeout=40)
            self.assert_original_tunnels()
            self.assertFalse((fw.STATE / "pending.json").exists())
            print("FRP_SYNC_REBOOT=PASS", flush=True)
            return
        self.panel_request("create", "tcp-one")
        self.panel_request("create", "udp-one", "udp", 20100)
        self.panel_request("create", "tcp-two", "tcp", 20101)
        self.assertEqual(self.reconcile_once(), 0)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse((fw.STATE / "automation.jsonl").exists())
        policy = json.loads(SYNC["POLICY"].read_text())
        policy["apply_enabled"] = True
        put(SYNC["POLICY"], json.dumps(policy), 0o600)
        self.inject_ufw_failure("allow")
        self.assertEqual(self.snapshot(), before)
        for _ in range(3):
            self.assertEqual(self.reconcile_once(), 0)
        rules = self.snapshot()
        self.assertEqual(len(fw.verbose_rules(rules)), len(fw.verbose_rules(before)) + 6)
        for protocol, port in (("tcp", 20099), ("udp", 20100), ("tcp", 20101)):
            self.assertTrue(self.probe(protocol, port))
        self.assertEqual(self.reconcile_once(), 0)
        self.assertEqual(self.snapshot(), rules)
        self.assert_original_tunnels()

        # A stale snapshot and a missing SSH listener both leave the firewall unchanged.
        evidence = json.loads(self.snapshot_input())
        evidence["observed_at"] = int(time.time()) - 31
        failed = subprocess.run([SYNC["COMMAND"].split()[0], "receiver"], input=json.dumps(evidence).encode(),
                                capture_output=True, timeout=30)
        self.assertEqual(failed.returncode, 1)
        stop(self.sshd)
        self.assertNotEqual(subprocess.run(["systemctl", "start", UNIT], timeout=55).returncode, 0)
        self.assertEqual(self.snapshot(), rules)
        self.start_ssh()
        self.assertEqual(self.reconcile_once(), 0)
        ctl("daemon-reexec")

        self.panel_request("delete", "udp-one")
        self.inject_ufw_failure("delete")
        self.assertEqual(fw.firewall_state(fw.verbose_rules(self.snapshot()), ("udp", 20100), True), "rule_present")
        self.panel_request("delete", "tcp-one")
        self.assertEqual(self.reconcile_once(), 0)
        self.assertEqual(self.reconcile_once(), 0)
        self.assertEqual(len(fw.verbose_rules(self.snapshot())), len(fw.verbose_rules(before)) + 2)
        self.assertTrue(self.probe("tcp", 20101))
        self.panel_request("delete", "tcp-two")
        ctl("start", TIMER)
        ready(lambda: self.snapshot() == before, timeout=35)
        self.assert_original_tunnels()
        self.assertFalse((fw.STATE / "pending.json").exists())
        rows = [json.loads(row) for row in (fw.STATE / "automation.jsonl").read_text().splitlines()]
        self.assertEqual(sum(row["event"] == "opened" for row in rows), 3)
        self.assertEqual(sum(row["event"] == "closed" for row in rows), 3)
        self.assertEqual(sum(row["event"] == "rolled_back" for row in rows), 2)
        ctl("stop", TIMER)
        self.panel_request("create", "conflict-test", "tcp", 20102)
        ufw("allow", "in", "20101:20103/tcp", "comment", "manual overlapping range")
        conflicted = self.snapshot()
        self.assertEqual(self.reconcile_once(), 0)
        self.assertEqual(self.snapshot(), conflicted)
        self.panel_request("delete", "conflict-test")
        self.assertEqual(self.reconcile_once(), 0)
        self.assertEqual(self.snapshot(), conflicted)
        ufw("delete", "allow", "in", "20101:20103/tcp", "comment", "manual overlapping range")
        self.assertEqual(self.snapshot(), before)
        if reboot:
            self.panel_request("create", "reboot-test", "udp", 20105)
            self.assertEqual(self.reconcile_once(), 0)
            self.assertTrue(self.probe("udp", 20105))
            self.save_reboot_fixture(*reboot, persistent)
            print("FRP_SYNC_REBOOT=FIXTURE_SAVED", flush=True)


if __name__ == "__main__":
    suite = unittest.TestSuite([ContinuousGuest("test_continuous_lifecycle")])
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
