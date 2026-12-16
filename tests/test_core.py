import hashlib
import json
import subprocess
import tempfile
import time
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch
import core

class TestSimulation(unittest.TestCase):
    def test_simulation_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            original = core.DB
            core.DB = Path(directory) / "test.db"
            try:
                core.simulate("enterprise", "org", count=100)
                core.simulate("enterprise", "org", count=100)
                with core.connect() as db:
                    count = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
                    self.assertEqual(count, 100)
            finally:
                core.DB = original


class TestAuditCollection(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        directory = stack.enter_context(tempfile.TemporaryDirectory())
        self.db = Path(directory) / "test.db"
        stack.enter_context(patch.object(core, "DB", self.db))
        self.fetch = stack.enter_context(patch("core.subprocess.check_output"))
        self.now = int(time.time() * 1000)

    def load(self, *pages, enterprise="enterprise"):
        self.fetch.return_value = json.dumps(pages)
        return core.collect(enterprise, "org")

    def test_documented_reason_legacy_fallback_and_literal_redaction(self):
        def event(identifier, **fields):
            return {"_document_id": identifier, "@timestamp": self.now, **fields}

        self.assertEqual(self.load(
            [
                event("one", push_protection_bypass_reason="used_in_tests", reason="legacy"),
                event("two", reason="legacy"),
            ],
            [event("three", secret="SYNTHETIC_PRIVATE_VALUE", reason="echo SYNTHETIC_PRIVATE_VALUE")],
        ), 3)
        with core.connect() as db:
            self.assertCountEqual(
                db.execute("SELECT reason FROM events").fetchall(),
                [("used_in_tests",), ("legacy",), (None,)],
            )
        self.assertNotIn(b"SYNTHETIC_PRIVATE_VALUE", self.db.read_bytes())

    def test_repeat_import_enriches_legacy_rows_with_and_without_document_id(self):
        first = {"@timestamp": self.now, "_document_id": "one"}
        second = {"@timestamp": self.now, "repo": "org/repo", "reason": None}
        digest = hashlib.sha256(json.dumps(second, sort_keys=True).encode()).hexdigest()
        with core.connect() as db:
            db.executemany(
                "INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?)",
                [
                    (f"audit:org:{identifier}", "enterprise", "org", repo,
                     self.now, "bypass", None, None, "audit")
                    for identifier, repo in [("one", None), (digest, "org/repo")]
                ],
            )
        enriched = [
            {**first, "push_protection_bypass_reason": "false_positive"},
            {**second, "push_protection_bypass_reason": "fix_later"},
        ]
        self.assertEqual(self.load(enriched), 0)
        self.assertEqual(self.load(enriched), 0)
        self.assertEqual(self.load(enriched, enterprise="other"), 2)
        with core.connect() as db:
            self.assertCountEqual(
                db.execute("SELECT enterprise, reason FROM events").fetchall(),
                [(enterprise, reason) for enterprise in ("enterprise", "other")
                 for reason in ("false_positive", "fix_later")],
            )

    def test_refresh_outcomes_preserve_stored_events(self):
        self.assertEqual(self.load([]), 0)
        with core.connect() as db:
            self.assertEqual(db.execute("SELECT status FROM audit_refreshes").fetchone()[0], "successful")
        self.assertEqual(self.load([{"@timestamp": self.now}, {"@timestamp": "invalid"}]), 1)
        with core.connect() as db:
            self.assertEqual(db.execute("SELECT status FROM audit_refreshes").fetchone()[0], "partial")
        self.fetch.side_effect = subprocess.CalledProcessError(1, "gh")
        with self.assertRaises(core.AuditCollectionError):
            core.collect("enterprise", "org")
        with core.connect() as db:
            self.assertEqual(db.execute("SELECT status FROM audit_refreshes").fetchone()[0], "failed")
            self.assertEqual(db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)

    def test_collection_failures_have_safe_guidance(self):
        private = "PRIVATE_PAYLOAD_SENTINEL"

        def gh_error(stderr):
            return subprocess.CalledProcessError(1, ["gh"], stderr=stderr)

        failures = [
            (FileNotFoundError("gh"), "was not found"),
            (gh_error("unknown flag: --slurp\nUsage: gh api"), "does not support --slurp"),
            (gh_error("To get started with GitHub CLI, please run: gh auth login"), "needs authentication"),
            (gh_error("gh: HTTP 401"), "rejected authentication (HTTP 401)"),
            (gh_error(f"gh: {private} (HTTP 403)\nAuthorize in your web browser: {private}"),
             "refused access (HTTP 403)"),
            (gh_error(f"gh: {private} (HTTP 404)"), "check the organization login"),
            (gh_error(f"gh: API rate limit exceeded for {private} (HTTP 403)"), "rate limited"),
            (gh_error(f"gh: {private} (HTTP 429)"), "rate limited"),
            (gh_error(f"gh: {private} (HTTP 503)"), "server error (HTTP 503)"),
            (gh_error(f"gh: {private}"), "run the github cli audit check"),
            (private, "unexpected audit response"),
            (json.dumps({"message": private}), "unexpected audit response"),
        ]
        for result, guidance in failures:
            with self.subTest(guidance=guidance):
                self.fetch.side_effect = result if isinstance(result, Exception) else None
                self.fetch.return_value = result
                with self.assertRaises(core.AuditCollectionError) as raised:
                    core.collect("enterprise", "org")
                self.assertIn(guidance.lower(), str(raised.exception).lower())
                self.assertNotIn(private, str(raised.exception))

    def test_invalid_org_does_not_invoke_github(self):
        with self.assertRaisesRegex(core.AuditCollectionError, "Use a GitHub organization login"):
            core.collect("enterprise", "https://example.test/not-an-org")
        self.fetch.assert_not_called()

    def test_reasonless_fallback_identity_is_stable_on_repeat_import(self):
        event = {"@timestamp": self.now, "repo": "org/repo"}
        self.assertEqual(self.load([event]), 1)
        self.assertEqual(self.load([{**event, "push_protection_bypass_reason": "used_in_tests"}]), 0)
        self.assertEqual(self.load([event]), 0)
        with core.connect() as db:
            self.assertEqual(db.execute("SELECT reason FROM events").fetchall(), [("used_in_tests",)])
