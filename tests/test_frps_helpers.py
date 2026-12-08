"""Remote helper must never expose token or credentials."""
import importlib.util
import json
import subprocess
from unittest.mock import patch
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[1]

def script(name):
    spec=importlib.util.spec_from_file_location(name.replace("-","_"),ROOT/"scripts"/name)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

class RemoteExportTests(unittest.TestCase):
    def test_server_security_without_token_leakage(self):
        sec=script("frps-security-check.py")
        checks=sec.assess({"auth":{"method":"token","token":"super-secret-value"},
            "transport":{"tls":{"force":True}},"allowPorts":[{"single":8050}]},0o100600)
        self.assertTrue(any(x["name"]=="FRPS enforced TLS" and x["result"]=="passed" for x in checks))
        self.assertNotIn("super-secret-value",str(checks))

    def test_security_exporter_uses_fixed_read_only_firewall_command(self):
        sec = script("frps-security-check.py")
        expected = {"available": True, "scope": "ufw_user_rules",
                    "ports": [{"protocol": "tcp", "port": 20001, "state": "missing"}]}
        with patch.object(sec.subprocess, "run", return_value=subprocess.CompletedProcess(
                [], 0, stdout=json.dumps(expected))) as run:
            self.assertEqual(sec.firewall_status(), expected)
        self.assertEqual(run.call_args.args[0], [sec.FIREWALL, "--status"])
        with patch.object(sec.subprocess, "run", side_effect=FileNotFoundError):
            self.assertEqual(sec.firewall_status(), {"available": False, "ports": []})

    def test_firewall_states_validate_protocol_and_handle_legacy_helper(self):
        import app
        port = {"protocol": "tcp", "port": 25565, "state": "missing"}
        report = {"firewall": {"available": True, "scope": "ufw_user_rules", "ports": [port]}}
        with patch.object(app, "get_frps_security", return_value=report):
            self.assertEqual(app.get_firewall_states(), {("tcp", 25565): "missing"})
        with patch.object(app, "get_frps_security", return_value={"checks": []}):
            self.assertEqual(app.get_firewall_states(), {})
        report["firewall"]["ports"].append({**port, "state": "rule_present"})
        with patch.object(app, "get_frps_security", return_value=report):
            self.assertEqual(app.get_firewall_states(), {})
        with patch.object(app, "get_frps_security", side_effect=subprocess.TimeoutExpired("ssh", 12)):
            self.assertEqual(app.get_firewall_states(), {})

    def test_frps_071_typed_api_payload(self):
        mod=script("frps-metrics.py")
        payload={"proxies":[{"name":"udp-8050","status":"online",
                             "curConns":0,"todayTrafficIn":0,"todayTrafficOut":0}]}
        self.assertEqual(mod.decode_proxy(payload["proxies"][0])["status"],"online")

    def test_metrics_exporter_is_bounded(self):
        mod=script("frps-metrics.py")
        good=mod.decode_proxy({"name":"udp-8050","todayTrafficIn":1200,
                                "todayTrafficOut":500,"curConns":1,"token":"secret"})
        self.assertEqual(good["counters"]["todayTrafficIn"],1200)
        self.assertNotIn("secret",str(good))
        self.assertIsNone(mod.decode_proxy({"name":"bad/name"}))

if __name__=="__main__":
    unittest.main()
