"""API status tests with synthetic tunnel data and no network or disk database."""
import asyncio
import importlib.util
import subprocess
from pathlib import Path
import unittest
from unittest.mock import patch

import app
import session_store


class TunnelFirewallStatusTests(unittest.TestCase):
    def test_frpc_running_does_not_imply_ufw_rule_present(self):
        spec = importlib.util.spec_from_file_location(
            "test_sso_firewall", Path(__file__).resolve().parents[1] / "sso_app.py"
        )
        dashboard = importlib.util.module_from_spec(spec)
        environment = {
            "OIDC_ISSUER": "https://id.example.invalid",
            "OIDC_CLIENT_ID": "unit-test",
            "OIDC_CLIENT_SECRET": "synthetic",
            "APP_PUBLIC_URL": "https://frp.example.invalid",
            "SESSION_SECRET": "synthetic",
        }
        with patch.dict("os.environ", environment), patch.object(session_store, "initialize"):
            spec.loader.exec_module(dashboard)
        snapshot = {
            "timestamp": "2026-01-01T00:00:00Z", "monitoring": "available",
            "tunnels": [
                {"name": "minecraft", "protocol": "tcp", "public_port": 25565, "status": "running"},
                {"name": "downloads", "protocol": "tcp", "public_port": 20001, "status": "running"},
                {"name": "gamma", "protocol": "http", "public_port": None, "status": "running"},
            ],
        }
        async def mock_thread_call(func):
            return func()

        with patch.object(dashboard, "get_tunnels", return_value=snapshot), patch.object(
            dashboard.asyncio, "to_thread", mock_thread_call
        ):
            with patch.object(dashboard, "get_firewall_states",
                              return_value={("tcp", 25565): "missing", ("tcp", 20001): "rule_present"}):
                result = asyncio.run(dashboard.health_tunnels(user={"roles": ["frp-viewer"]}))
            self.assertEqual([(t["status"], t["firewall_state"], t["public_reachability"])
                              for t in result["tunnels"]],
                             [("running", "missing", "not_checked"),
                              ("running", "rule_present", "not_checked"),
                              ("running", "not_applicable", "not_checked")])
            for failure in ("Host key verification failed.", "Permission denied (publickey)."):
                with (
                    self.subTest(failure=failure),
                    patch.object(app, "OVH_HOST", "ovh.example.invalid"),
                    patch.object(app, "SSH_KEY", "/test/fake-ssh-identity"),
                    patch.object(app.subprocess, "run", return_value=subprocess.CompletedProcess(
                        [], 255, stdout="", stderr=failure
                    )) as ssh,
                ):
                    result = asyncio.run(dashboard.health_tunnels(user={"roles": ["frp-viewer"]}))
                self.assertIn("StrictHostKeyChecking=yes", ssh.call_args.args[0])
                self.assertEqual([t["firewall_state"] for t in result["tunnels"]],
                                 ["unknown", "unknown", "not_applicable"])
                self.assertTrue(all(t["status"] == "running" for t in result["tunnels"]))
