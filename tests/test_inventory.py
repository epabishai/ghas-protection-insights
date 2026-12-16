import json
import subprocess
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import core
import inventory


def alert(repo, number, **fields):
    return {"repository": {"full_name": repo}, "number": number, "state": "open", **fields}


class TestInventory(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        directory = stack.enter_context(tempfile.TemporaryDirectory())
        self.db = Path(directory) / "test.db"
        stack.enter_context(patch.object(core, "DB", self.db))
        self.fetch = stack.enter_context(patch("core.subprocess.check_output"))

    def load(self, *pages, scope="enterprise", name="ent"):
        self.fetch.return_value = json.dumps(pages)
        return inventory.collect_alerts("ent", scope, name, now_ms=1)

    def test_scope_selects_documented_endpoint_and_hides_secrets(self):
        for scope, name, endpoint in [
            ("enterprise", "ent", "/enterprises/ent/secret-scanning/alerts"),
            ("organization", "acme", "/orgs/acme/secret-scanning/alerts"),
            ("repository", "acme/api", "/repos/acme/api/secret-scanning/alerts"),
        ]:
            with self.subTest(scope=scope):
                self.load([], scope=scope, name=name)
                command = self.fetch.call_args.args[0]
                self.assertIn(endpoint, command)
                self.assertIn("hide_secret=true", command)
        with self.assertRaises(inventory.AlertCollectionError):
            inventory.collect_alerts("ent", "repository", "https://example.test/x")

    def test_open_resolved_and_bypass_states_are_kept_with_redaction(self):
        self.assertEqual(self.load(
            [alert("acme/api", 1, push_protection_bypassed=True,
                   push_protection_bypassed_at="2026-12-01T00:00:00Z", secret="synthetic-not-stored"),
             alert("beta/api", 1, state="resolved", resolution="revoked", push_protection_bypassed=False),
             alert("acme/api", 2, state="resolved")],
            [alert("acme/api", 1, push_protection_bypassed=True,
                   push_protection_bypassed_at="2026-12-01T00:00:00Z"), {"number": "bad"}],
        ), 3)
        rows = {(a["repo"], a["number"]): a for a in inventory.load_alerts("ent")}
        self.assertEqual(rows["acme/api", 1]["bypassed"], 1)
        self.assertEqual(rows["acme/api", 1]["bypassed_at"], "2026-12-01T00:00:00Z")
        self.assertEqual(rows["beta/api", 1]["bypassed"], 0)
        self.assertIsNone(rows["acme/api", 2]["bypassed"])
        self.assertEqual(inventory.snapshot_status("ent", "enterprise", "ent")[0]["status"], "partial")
        self.assertNotIn(b"synthetic-not-stored", self.db.read_bytes())

    def test_repository_context_and_failure_keeps_previous_snapshot(self):
        self.load([{"number": 4, "state": "open"}], scope="repository", name="acme/api")
        self.assertEqual(inventory.load_alerts("ent", "repository", "acme/api")[0]["repo"], "acme/api")
        self.fetch.side_effect = subprocess.CalledProcessError(1, "gh", stderr="gh: x (HTTP 403)")
        with self.assertRaisesRegex(inventory.AlertCollectionError, "secret scanning alert read access"):
            inventory.collect_alerts("ent", "repository", "acme/api", now_ms=2)
        status = inventory.snapshot_status("ent", "repository", "acme/api")[0]
        self.assertEqual((status["status"], status["succeeded_at"]), ("failed", 1))
        self.assertEqual(len(inventory.load_alerts("ent")), 1)
