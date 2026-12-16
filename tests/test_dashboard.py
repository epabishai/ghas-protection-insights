import json
import os
import runpy
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock, patch

import core

try:
    from streamlit.testing.v1 import AppTest
except ModuleNotFoundError as exc:
    if exc.name != "streamlit":
        raise
    AppTest = None

SECRET_SCANNING = "pages/1_Secret_Scanning.py"
INVENTORY = "pages/2_Exposure_Inventory.py"


class TestSecretScanningScript(unittest.TestCase):
    def test_audit_feedback_keeps_partial_success_and_does_not_echo_private_input(self):
        ui = ModuleType("streamlit")
        ui.sidebar = Mock()
        plotly = ModuleType("plotly")
        plotly.express = ModuleType("plotly.express")
        modules = {
            "streamlit": ui, "pandas": ModuleType("pandas"),
            "plotly": plotly, "plotly.express": plotly.express,
        }
        with tempfile.TemporaryDirectory() as directory, patch.object(
            core, "DB", Path(directory) / "test.db",
        ), patch.dict(sys.modules, modules), patch(
            "core.subprocess.check_output",
            side_effect=[
                subprocess.CalledProcessError(
                    1, "gh", stderr="gh: PRIVATE_PAYLOAD_SENTINEL (HTTP 404)",
                ),
                "[[]]",
            ],
        ) as fetch:
            refresh = runpy.run_path("dashboard.py")["refresh_audit"]
            refresh("enterprise", ["https://example.test/private-org-input", "offline-org", "acme"])

        message = ui.sidebar.error.call_args.args[0]
        self.assertIn("2 of 3 organizations", message)
        self.assertIn("Organization #1: Use a GitHub organization login", message)
        self.assertIn("`offline-org`", message)
        self.assertIn("HTTP 404", message)
        self.assertNotIn("private-org-input", message)
        self.assertNotIn("PRIVATE_PAYLOAD_SENTINEL", message)
        self.assertEqual(fetch.call_count, 2)
        ui.sidebar.info.assert_called_once_with("Imported 0 new bypass audit events.")

    def test_required_period_and_audit_states_with_mocked_renderer(self):
        ui = ModuleType("streamlit")
        ui.session_state = {"reporting_scope": {
            "enterprise": "local label only", "org_value": "acme", "days": 7,
        }}

        def select_period(label, choices, *, index, key):
            self.assertEqual(choices, [7, 30, 90])
            self.assertIsNotNone(index)
            self.assertIn(ui.session_state[key], choices)
            return ui.session_state.setdefault(key, choices[index])

        ui.sidebar = SimpleNamespace(
            text_input=lambda label, *, key: ui.session_state[key],
            selectbox=select_period,
            button=Mock(return_value=False),
        )
        for method in ("title", "header", "markdown", "link_button", "page_link",
                       "caption", "text", "dataframe", "success", "info", "warning",
                       "subheader"):
            setattr(ui, method, Mock())
        ui.sidebar.radio = Mock(return_value="Live GitHub APIs")
        ui.columns = lambda n: [Mock() for _ in range(n)]
        plotly = ModuleType("plotly")
        plotly.express = ModuleType("plotly.express")
        modules = {
            "streamlit": ui, "pandas": ModuleType("pandas"),
            "plotly": plotly, "plotly.express": plotly.express,
        }
        with tempfile.TemporaryDirectory() as directory, patch.object(
            core, "DB", Path(directory) / "test.db",
        ), patch.dict(sys.modules, modules):
            dashboard = SimpleNamespace(**runpy.run_path("dashboard.py"))
            dashboard.load_events = Mock(return_value=SimpleNamespace(empty=True))
            dashboard.filter_repositories = lambda data, *args, **kwargs: (data, [])
            with patch.dict(sys.modules, {"dashboard": dashboard}):
                self.assertEqual(dashboard.reporting_scope("dashboard")[2], 7)
                ui.session_state["dashboard_reporting_days"] = 90
                self.assertEqual(dashboard.reporting_scope("dashboard")[2], 90)
                runpy.run_path(SECRET_SCANNING)
                ui.link_button.assert_called_once_with("Open acme on GitHub", "https://github.com/acme")
                dashboard.load_events.assert_called_with("local label only", ["acme"], 90, "audit")
                self.assertIn("not yet been refreshed", ui.info.call_args_list[0].args[0])

                # Both pages now hold period keys; a change on either page must carry over.
                ui.session_state["secret_scanning_reporting_days"] = 7
                runpy.run_path(SECRET_SCANNING)
                self.assertEqual(dashboard.reporting_scope("dashboard")[2], 7)
                ui.session_state["dashboard_reporting_days"] = 30
                self.assertEqual(dashboard.reporting_scope("dashboard")[2], 30)
                runpy.run_path(SECRET_SCANNING)
                dashboard.load_events.assert_called_with("local label only", ["acme"], 30, "audit")
                ui.session_state["secret_scanning_reporting_days"] = None
                runpy.run_path(SECRET_SCANNING)
                dashboard.load_events.assert_called_with("local label only", ["acme"], 30, "audit")

                with patch("core.subprocess.check_output", return_value="[[]]"):
                    core.collect("local label only", "acme")
                runpy.run_path(SECRET_SCANNING)
                self.assertIn("successful latest refresh", ui.success.call_args.args[0])
                self.assertIn("does not prove", ui.info.call_args.args[0])

                with patch("core.subprocess.check_output", side_effect=subprocess.CalledProcessError(1, "gh")):
                    with self.assertRaises(core.AuditCollectionError):
                        core.collect("local label only", "offline")
                ui.session_state["secret_scanning_reporting_org_value"] = "acme, offline"
                runpy.run_path(SECRET_SCANNING)
                self.assertIn("collection: partial", ui.warning.call_args.args[0])
                ui.session_state["secret_scanning_reporting_org_value"] = "offline"
                runpy.run_path(SECRET_SCANNING)
                self.assertIn("collection: unavailable", ui.warning.call_args.args[0])


@unittest.skipIf(AppTest is None, "Install requirements.txt to run Streamlit smoke tests")
class TestDashboard(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        directory = stack.enter_context(tempfile.TemporaryDirectory())
        stack.enter_context(patch.object(core, "DB", Path(directory) / "test.db"))
        stack.enter_context(patch.dict(os.environ, {
            "GITHUB_ENTERPRISE": "local label only",
            "GITHUB_ORGS": "acme",
        }))
        self.fetch = stack.enter_context(patch("core.subprocess.check_output"))
        self.app = AppTest.from_file("app.py", default_timeout=15).run()
        self.assertFalse(self.app.exception)

    def open_secret_scanning(self):
        self.app.switch_page(SECRET_SCANNING).run()
        self.assertFalse(self.app.exception)
        self.assertEqual(self.app.title[0].value, "Secret Scanning")

    def refresh(self):
        self.app.sidebar.button[0].click().run()
        self.assertFalse(self.app.exception)

    def test_native_links_are_available_before_audit_collection(self):
        self.assertIn("Secret Scanning", self.app.get("page_link")[0].proto.label)
        self.app.sidebar.text_input[1].set_value("acme, https://example.test/not-an-org").run()
        self.open_secret_scanning()
        links = [item.proto.url for item in self.app.get("link_button")]
        self.assertEqual(links, ["https://github.com/acme"])
        self.assertIn("successfully blocked pushes", self.app.markdown[0].value)
        self.assertIn("push protection bypasses", self.app.markdown[0].value)
        self.assertIn("not yet been refreshed", self.app.info[0].value)
        self.assertTrue(all(metric.value == "N/A" for metric in self.app.metric))
        self.assertIn("Exposure Inventory", self.app.get("page_link")[0].proto.label)
        self.app.switch_page(INVENTORY).run()
        self.assertFalse(self.app.exception)
        self.assertEqual(self.app.title[0].value, "Secret exposure inventory")
        self.fetch.assert_not_called()

    def test_empty_success_then_failure_is_not_a_zero(self):
        self.open_secret_scanning()
        self.fetch.return_value = "[[]]"
        self.refresh()
        self.assertIn("successful latest refresh", self.app.success[0].value)
        self.assertTrue(any("does not prove" in item.value for item in self.app.info))
        self.fetch.side_effect = subprocess.CalledProcessError(1, "gh")
        self.refresh()
        self.assertIn("Audit collection: unavailable", self.app.warning[0].value)
        self.assertTrue(any("not a zero count" in item.value for item in self.app.info))
        self.assertTrue(all(metric.value == "N/A" for metric in self.app.metric))

    def test_partial_refresh_preserves_filters_and_renders_local_audit_trends(self):
        self.app.sidebar.text_input[1].set_value("offline-org, acme").run()
        self.app.sidebar.selectbox[0].set_value(7).run()
        self.app.sidebar.button[0].click().run()  # Generate simulation.
        self.assertTrue(any(metric.label == "Prevention rate" for metric in self.app.metric))
        self.app.sidebar.multiselect[0].set_value(["payments-api"]).run()
        self.open_secret_scanning()
        self.assertEqual(self.app.sidebar.selectbox[0].value, 7)
        self.assertEqual(self.app.sidebar.multiselect[0].value, ["payments-api"])
        timestamp = int(time.time() * 1000)
        def fetch(command, **kwargs):
            if "/orgs/offline-org/audit-log" in command:
                raise subprocess.CalledProcessError(
                    1, "gh", stderr="gh: PRIVATE_PAYLOAD_SENTINEL (HTTP 404)",
                )
            if "/orgs/acme/audit-log" in command:
                return json.dumps([[{"_document_id": "a", "@timestamp": timestamp, "repo": "payments-api"}]])
            return "[[]]"

        self.fetch.side_effect = fetch
        self.refresh()
        error = self.app.sidebar.error[0].value
        self.assertIn("1 of 2 organizations", error)
        self.assertIn("`offline-org`", error)
        self.assertIn("HTTP 404", error)
        self.assertNotIn("PRIVATE_PAYLOAD_SENTINEL", error)
        self.assertIn("Imported 1 new bypass audit events.", self.app.sidebar.info[0].value)
        self.assertIn("Audit collection: partial", self.app.warning[0].value)
        self.assertCountEqual(self.app.dataframe[0].value["Latest refresh"], ["Failed", "Successful"])
        metrics = {metric.label: metric.value for metric in self.app.metric}
        self.assertEqual(metrics["Stored bypass audit events"], "1")
        self.assertEqual(len(self.app.get("plotly_chart")), 3)
        self.assertIn("unknown", self.app.get("plotly_chart")[-1].proto.spec)
        self.assertEqual(self.app.sidebar.multiselect[0].value, ["payments-api"])

    def test_api_feeds_are_filtered_and_never_used_as_native_outcome_totals(self):
        self.open_secret_scanning()
        created = datetime.fromtimestamp(time.time() - 3_600, timezone.utc)
        response = datetime.fromtimestamp(created.timestamp() + 600, timezone.utc)
        alert = {
            "repository": {"full_name": "acme/payments"},
            "number": 7, "push_protection_bypassed": True,
            "push_protection_bypassed_at": created.isoformat(),
            "created_at": "2021-01-01T00:00:00Z",
            "secret": "not-for-display",
        }
        request = {
            "repository": {"full_name": "acme/identity"}, "number": 7,
            "status": "approved", "created_at": created.isoformat(),
            "responses": [{"status": "approved", "created_at": response.isoformat()}],
        }
        self.fetch.side_effect = ["[[]]", json.dumps([[alert], [alert]]), json.dumps([[request]])]
        self.refresh()
        commands = [call.args[0] for call in self.fetch.call_args_list]
        self.assertIn("hide_secret=true", commands[1])
        self.assertIn("is_bypassed=true", commands[1])
        self.assertIn("/orgs/acme/bypass-requests/secret-scanning", commands[2])
        self.assertIn("time_period=month", commands[2])

        def metrics():
            return {metric.label: metric.value for metric in self.app.metric}

        self.assertEqual(metrics()["Bypassed alerts"], "1")
        self.assertEqual(metrics()["Bypass requests"], "1 request")
        self.assertEqual(metrics()["Mean time to response"], "10.0 minutes")
        self.assertEqual(metrics()["Secrets blocked"], "N/A")
        self.assertEqual(metrics()["Total intercepted"], "N/A")
        self.assertNotIn("not-for-display", self.app.dataframe[0].value.to_string())
        self.app.sidebar.multiselect[0].set_value(["acme/payments"]).run()
        self.assertEqual(metrics()["Bypassed alerts"], "1")
        self.assertEqual(metrics()["Bypass requests"], "0 requests")
        self.assertEqual(metrics()["Mean time to response"], "N/A")
        self.app.sidebar.selectbox[0].set_value(90).run()
        self.fetch.side_effect = ["[[]]", "[[]]"]
        self.refresh()
        self.assertEqual(metrics()["Bypass requests"], "N/A")
        self.assertEqual(self.fetch.call_count, 5)

    def test_simulation_outcomes_add_up_in_the_selected_repository(self):
        self.open_secret_scanning()
        self.app.sidebar.radio[0].set_value("Simulation").run()
        self.app.sidebar.button[0].click().run()
        self.app.sidebar.multiselect[0].set_value(["payments-api"]).run()
        self.assertFalse(self.app.exception)
        metrics = {metric.label: metric.value for metric in self.app.metric}
        bypassed, blocked, total = (
            int(metrics[label].replace(",", ""))
            for label in ("Bypassed secrets", "Secrets blocked", "Total intercepted")
        )
        self.assertGreater(bypassed, 0)
        self.assertGreater(blocked, 0)
        self.assertEqual(total, bypassed + blocked)
        self.assertTrue(any(f"{bypassed:,} of {total:,}" == metric.value for metric in self.app.metric))
        self.fetch.assert_not_called()
