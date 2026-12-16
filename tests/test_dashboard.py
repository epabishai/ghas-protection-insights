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
import inventory

try:
    from streamlit.testing.v1 import AppTest
except ModuleNotFoundError as exc:
    if exc.name != "streamlit":
        raise
    AppTest = None

SECRET_SCANNING = "pages/1_Secret_Scanning.py"
INVENTORY = "pages/2_Exposure_Inventory.py"


def iso(ms):
    return datetime.fromtimestamp(ms / 1000, timezone.utc).isoformat()


def stub_modules(ui):
    plotly = ModuleType("plotly")
    plotly.express = ModuleType("plotly.express")
    return {"streamlit": ui, "pandas": ModuleType("pandas"),
            "plotly": plotly, "plotly.express": plotly.express}


class TestSecretScanningScript(unittest.TestCase):
    def test_audit_feedback_uses_enterprise_only_and_does_not_echo_private_input(self):
        ui = ModuleType("streamlit")
        ui.sidebar = Mock()
        with tempfile.TemporaryDirectory() as directory, patch.object(
            core, "DB", Path(directory) / "test.db",
        ), patch.dict(sys.modules, stub_modules(ui)), patch(
            "core.subprocess.check_output",
            side_effect=[
                subprocess.CalledProcessError(1, "gh", stderr="gh: PRIVATE_PAYLOAD_SENTINEL (HTTP 404)"),
                "[[]]",
            ],
        ) as fetch:
            refresh = runpy.run_path("dashboard.py")["refresh_audit"]
            refresh("https://example.test/private-input")
            refresh("acme-ent")
            refresh("acme-ent")

        messages = [call.args[0] for call in ui.sidebar.error.call_args_list]
        self.assertIn("the configured enterprise: Use a GitHub enterprise slug", messages[0])
        self.assertNotIn("private-input", messages[0])
        self.assertIn("`acme-ent`", messages[1])
        self.assertIn("HTTP 404", messages[1])
        self.assertNotIn("PRIVATE_PAYLOAD_SENTINEL", messages[1])
        self.assertEqual([c.args[0][6] for c in fetch.call_args_list], ["/enterprises/acme-ent/audit-log"] * 2)
        ui.sidebar.info.assert_called_once_with("Imported 0 new bypass audit events.")

    def test_period_carry_over_and_live_states_with_mocked_renderer(self):
        ui = ModuleType("streamlit")
        ui.session_state = {"reporting_scope": {"enterprise": "acme-ent", "org_value": "acme", "days": 7}}

        def select_period(label, choices, *, index, key):
            self.assertEqual(choices, [7, 30, 90])
            self.assertIn(ui.session_state[key], choices)
            return ui.session_state.setdefault(key, choices[index])

        ui.sidebar = SimpleNamespace(
            text_input=lambda label, *, key: ui.session_state[key],
            selectbox=select_period, button=Mock(return_value=False),
            radio=Mock(return_value="Live GitHub APIs"), error=Mock(), info=Mock(),
        )
        for method in ("title", "header", "subheader", "markdown", "link_button", "page_link",
                       "caption", "dataframe", "success", "info", "warning", "metric"):
            setattr(ui, method, Mock())
        ui.columns = lambda n: [Mock() for _ in range(n)]
        ui.column_config = Mock()
        now = int(time.time() * 1000)
        with tempfile.TemporaryDirectory() as directory, patch.object(
            core, "DB", Path(directory) / "test.db",
        ), patch.dict(sys.modules, stub_modules(ui)):
            dashboard = SimpleNamespace(**runpy.run_path("dashboard.py"))
            dashboard.load_events = Mock(return_value=SimpleNamespace(empty=True))
            dashboard.filter_repositories = lambda data, *args, **kwargs: (data, [])
            with patch.dict(sys.modules, {"dashboard": dashboard}):
                self.assertEqual(dashboard.reporting_scope("dashboard")[2], 7)
                ui.session_state["dashboard_reporting_days"] = 90
                self.assertEqual(dashboard.reporting_scope("dashboard")[2], 90)
                runpy.run_path(SECRET_SCANNING)
                ui.link_button.assert_called_once_with("Open acme on GitHub", "https://github.com/acme")
                dashboard.load_events.assert_called_with("acme-ent", ["acme"], 90, core.AUDIT_SOURCE)
                self.assertIn("blocked and never bypassed", ui.markdown.call_args_list[0].args[0])
                infos = [c.args[0] for c in ui.info.call_args_list]
                self.assertTrue(any("not yet been refreshed" in i for i in infos))
                self.assertTrue(any("No successful enterprise alert snapshot" in i for i in infos))

                ui.session_state["secret_scanning_reporting_days"] = 30
                runpy.run_path(SECRET_SCANNING)
                self.assertEqual(dashboard.reporting_scope("dashboard")[2], 30)

                ui.info.reset_mock()
                with patch("core.subprocess.check_output", return_value="[[]]"):
                    core.collect("acme-ent")
                runpy.run_path(SECRET_SCANNING)
                self.assertIn("successful latest refresh", ui.success.call_args.args[0])
                self.assertTrue(any("does not prove" in c.args[0] for c in ui.info.call_args_list))

                with patch("core.subprocess.check_output", side_effect=subprocess.CalledProcessError(1, "gh")):
                    with self.assertRaises(core.AuditCollectionError):
                        core.collect("acme-ent")
                ui.info.reset_mock()
                runpy.run_path(SECRET_SCANNING)
                self.assertIn("earlier refresh", ui.warning.call_args.args[0])
                self.assertTrue(any("not a zero count" in c.args[0] for c in ui.info.call_args_list))

                ui.dataframe.reset_mock()
                alerts = [
                    {"repository": {"full_name": "acme/api"}, "number": 1, "state": "resolved",
                     "push_protection_bypassed": True, "push_protection_bypassed_at": iso(now - 3_600_000)},
                    {"repository": {"full_name": "acme/api"}, "number": 2, "state": "open",
                     "push_protection_bypassed": True, "push_protection_bypassed_at": iso(now - 90 * core.DAY_MS)},
                    {"repository": {"full_name": "acme/api"}, "number": 3, "state": "open",
                     "push_protection_bypassed": True},
                    {"repository": {"full_name": "other/api"}, "number": 1, "state": "open",
                     "push_protection_bypassed": True, "push_protection_bypassed_at": iso(now)},
                    {"repository": {"full_name": "acme/web"}, "number": 1, "state": "open",
                     "push_protection_bypassed": False},
                ]
                with patch("core.subprocess.check_output", return_value=json.dumps([alerts])):
                    inventory.collect_alerts("acme-ent", "enterprise", "acme-ent")
                stale = {"repository": {"full_name": "acme/old"}, "number": 9, "state": "open",
                         "push_protection_bypassed": True, "push_protection_bypassed_at": iso(now)}
                with patch("core.subprocess.check_output", return_value=json.dumps([[stale]])):
                    inventory.collect_alerts("acme-ent", "organization", "acme")
                runpy.run_path(SECRET_SCANNING)
                table = ui.dataframe.call_args_list[0].args[0]
                self.assertEqual([(row["Repository"], row["Alert"]) for row in table], [("acme/api", 1)])
                captions = " ".join(c.args[0] for c in ui.caption.call_args_list)
                self.assertIn("1 bypassed alerts have no bypass date", captions)

    def test_repository_matching_keeps_same_basename_separate(self):
        ui = ModuleType("streamlit")
        with patch.dict(sys.modules, stub_modules(ui)):
            matches = runpy.run_path("dashboard.py")["repo_matches"]
        self.assertTrue(matches("acme/api", "acme", ["ACME/api"]))
        self.assertFalse(matches("beta/api", "beta", ["acme/api"]))
        self.assertFalse(matches("beta/api", "beta", ["api"]))
        self.assertTrue(matches("payments-api", "acme", ["payments-api"]))


@unittest.skipIf(AppTest is None, "Install requirements.txt to run Streamlit smoke tests")
class TestDashboard(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        directory = stack.enter_context(tempfile.TemporaryDirectory())
        stack.enter_context(patch.object(core, "DB", Path(directory) / "test.db"))
        stack.enter_context(patch.dict(os.environ, {"GITHUB_ENTERPRISE": "acme-ent", "GITHUB_ORGS": "acme"}))
        self.fetch = stack.enter_context(patch("core.subprocess.check_output"))
        self.app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / "app.py"), default_timeout=15).run()
        self.assertFalse(self.app.exception)

    def open_secret_scanning(self):
        self.app.switch_page(SECRET_SCANNING).run()
        self.assertFalse(self.app.exception)
        self.assertEqual(self.app.title[0].value, "Secret Scanning")

    def refresh(self):
        self.app.sidebar.button[0].click().run()
        self.assertFalse(self.app.exception)

    def metrics(self):
        return {metric.label: metric.value for metric in self.app.metric}

    def test_detections_are_unavailable_and_link_to_native_metrics(self):
        self.app.sidebar.text_input[1].set_value("acme, https://example.test/not-an-org").run()
        self.open_secret_scanning()
        self.assertEqual([item.proto.url for item in self.app.get("link_button")], ["https://github.com/acme"])
        self.assertEqual(self.metrics()["Detections (count)"], "Unavailable")
        self.assertEqual(self.metrics()["Detections (list)"], "Unavailable")
        self.assertEqual(self.metrics()["Bypassed alerts"], "Unavailable")
        self.assertIn("successfully blocked pushes", self.app.markdown[0].value)
        self.assertTrue(any("not yet been refreshed" in item.value for item in self.app.info))
        self.app.switch_page(INVENTORY).run()
        self.assertFalse(self.app.exception)
        self.assertEqual(self.app.title[0].value, "Secret exposure inventory")
        self.fetch.assert_not_called()

    def test_live_refresh_separates_bypassed_alerts_from_audit_events(self):
        self.open_secret_scanning()
        now = int(time.time() * 1000)
        alerts = [
            {"repository": {"full_name": "acme/payments"}, "number": 7, "state": "resolved",
             "push_protection_bypassed": True, "push_protection_bypassed_at": iso(now - 3_600_000),
             "secret": "not-for-display"},
            {"repository": {"full_name": "acme/payments"}, "number": 8, "state": "open",
             "push_protection_bypassed": False},
        ]
        events = [{"_document_id": d, "@timestamp": now, "action": core.AUDIT_ACTION, "org": "acme",
                   "repo": "acme/identity"} for d in ("a", "b")]
        request = {"repository": {"full_name": "acme/identity"}, "number": 7, "status": "approved",
                   "created_at": iso(now - 3_600_000),
                   "responses": [{"status": "approved", "created_at": iso(now - 3_000_000)}]}

        def fetch(command, **kwargs):
            if "/enterprises/acme-ent/audit-log" in command:
                return json.dumps([events])
            if "/enterprises/acme-ent/secret-scanning/alerts" in command:
                return json.dumps([alerts])
            if "/orgs/acme/bypass-requests/secret-scanning" in command:
                return json.dumps([[request]])
            raise AssertionError(command)

        self.fetch.side_effect = fetch
        self.refresh()
        self.assertFalse(any("/orgs/acme/audit-log" in c.args[0] for c in self.fetch.call_args_list))
        metrics = self.metrics()
        self.assertEqual(metrics["Bypassed alerts"], "1")
        self.assertEqual(metrics["Still open"], "0")
        self.assertEqual(metrics["Bypass audit events"], "2")
        self.assertEqual(metrics["Bypass requests"], "1 request")
        self.assertEqual(metrics["Detections (count)"], "Unavailable")
        self.assertNotIn("Total intercepted", metrics)
        self.assertNotIn("not-for-display", self.app.dataframe[0].value.to_string())
        self.assertEqual(len(self.app.get("plotly_chart")), 3)
        self.app.sidebar.multiselect[0].set_value(["acme/payments"]).run()
        self.assertEqual(self.metrics()["Bypassed alerts"], "1")
        self.assertTrue(any("No stored bypass audit events" in item.value for item in self.app.info))

        self.app.switch_page(INVENTORY).run()
        self.assertFalse(self.app.exception)
        metrics = self.metrics()
        self.assertEqual(metrics["Open alerts"], "1")
        self.assertEqual(metrics["Resolved alerts"], "1")
        self.assertEqual(metrics["Alerts with a push protection bypass"], "1")

    def test_simulation_outcomes_add_up_in_the_selected_repository(self):
        self.open_secret_scanning()
        self.app.sidebar.radio[0].set_value("Simulation").run()
        self.app.sidebar.button[0].click().run()
        self.app.sidebar.multiselect[0].set_value(["payments-api"]).run()
        self.assertFalse(self.app.exception)
        metrics = self.metrics()
        bypassed, blocked, total = (
            int(metrics[label].replace(",", ""))
            for label in ("Bypassed secrets", "Secrets blocked", "Total intercepted")
        )
        self.assertGreater(bypassed, 0)
        self.assertGreater(blocked, 0)
        self.assertEqual(total, bypassed + blocked)
        self.fetch.assert_not_called()
