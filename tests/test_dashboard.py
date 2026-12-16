import json
import os
import runpy
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import ExitStack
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
                       "caption", "text", "dataframe", "success", "info", "warning"):
            setattr(ui, method, Mock())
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
        self.app = AppTest.from_file("app.py").run()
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
        self.assertFalse(self.app.metric)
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
        self.assertFalse(self.app.metric)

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
        self.fetch.side_effect = [
            subprocess.CalledProcessError(1, "gh"),
            json.dumps([[{"_document_id": "a", "@timestamp": timestamp, "repo": "payments-api"}]]),
        ]
        self.refresh()
        self.assertIn("Audit collection: partial", self.app.warning[0].value)
        self.assertCountEqual(self.app.dataframe[0].value["Latest refresh"], ["Failed", "Successful"])
        self.assertEqual(self.app.metric[0].value, "1")
        self.assertEqual(len(self.app.get("plotly_chart")), 3)
        self.assertIn("unknown", self.app.get("plotly_chart")[-1].proto.spec)
        self.assertEqual(self.app.sidebar.multiselect[0].value, ["payments-api"])
