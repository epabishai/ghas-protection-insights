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

    def event(self, identifier, **fields):
        return {"_document_id": identifier, "@timestamp": self.now, "org": "acme",
                "action": core.AUDIT_ACTION, **fields}

    def load(self, *pages, enterprise="enterprise"):
        self.fetch.return_value = json.dumps(pages)
        return core.collect(enterprise, now_ms=self.now)

    def stored(self, *columns):
        with core.connect() as db:
            return db.execute(f"SELECT {', '.join(columns)} FROM events").fetchall()

    def test_queries_enterprise_audit_log_for_bypass_action_in_window(self):
        self.load([])
        command = self.fetch.call_args.args[0]
        self.assertIn("/enterprises/enterprise/audit-log", command)
        self.assertNotIn("/orgs/", " ".join(command))
        since = time.strftime("%Y-%m-%d", time.gmtime(self.now / 1000 - core.AUDIT_WINDOW_DAYS * 86400))
        self.assertIn(f"phrase=action:{core.AUDIT_ACTION} created:>={since}", command)
        self.assertIn("--paginate", command)

    def test_only_attributed_bypass_events_in_window_are_counted(self):
        old = self.now - (core.AUDIT_WINDOW_DAYS + 1) * core.DAY_MS
        self.assertEqual(self.load(
            [self.event("one", repo="acme/payments"), self.event("dup", repo="payments")],
            [self.event("one", repo="acme/payments"),
             self.event("request", action="secret_scanning_push_protection_request.create"),
             self.event("old", **{"@timestamp": old}),
             self.event("future", **{"@timestamp": self.now + core.DAY_MS}),
             self.event("other-org", org="beta", repo="beta/payments")],
        ), 3)
        self.assertCountEqual(self.stored("org", "repo", "source"), [
            ("acme", "acme/payments", core.AUDIT_SOURCE), ("acme", "acme/payments", core.AUDIT_SOURCE),
            ("beta", "beta/payments", core.AUDIT_SOURCE),
        ])
        self.assertEqual(core.audit_refresh("enterprise")["status"], "successful")

    def test_unattributed_or_invalid_events_make_refresh_partial(self):
        self.assertEqual(self.load([
            self.event("ok"), self.event("no-org", org=None), self.event("bad-ts", **{"@timestamp": "x"}), "noise",
        ]), 1)
        refresh = core.audit_refresh("enterprise")
        self.assertEqual((refresh["status"], refresh["succeeded_at"]), ("partial", self.now))

    def test_reason_redaction_and_enrichment_without_double_counting(self):
        self.assertEqual(self.load([
            self.event("one", push_protection_bypass_reason="used_in_tests", reason="legacy"),
            self.event("two"),
            self.event("three", secret="SYNTHETIC_PRIVATE_VALUE", reason="echo SYNTHETIC_PRIVATE_VALUE"),
        ]), 3)
        self.assertEqual(self.load([self.event("two", reason="false_positive")]), 0)
        self.assertCountEqual(self.stored("reason"), [("used_in_tests",), ("false_positive",), (None,)])
        self.assertNotIn(b"SYNTHETIC_PRIVATE_VALUE", self.db.read_bytes())
        payload = {k: v for k, v in self.event(None).items() if k != "_document_id"}
        self.assertEqual(self.load([payload]), 1)
        self.assertEqual(self.load([{**payload, "push_protection_bypass_reason": "fix_later"}]), 0)
        self.assertEqual(self.load([payload], enterprise="other"), 1)

    def test_refresh_outcomes_preserve_events_and_last_success(self):
        self.load([self.event("one")])
        success = core.audit_refresh("enterprise")
        self.fetch.side_effect = subprocess.CalledProcessError(1, "gh")
        with self.assertRaises(core.AuditCollectionError):
            core.collect("enterprise", now_ms=self.now + 1)
        refresh = core.audit_refresh("enterprise")
        self.assertEqual(refresh["status"], "failed")
        self.assertEqual(refresh["succeeded_at"], success["succeeded_at"])
        self.assertEqual(len(self.stored("id")), 1)
        self.assertIsNone(core.audit_refresh("never-refreshed"))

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
             "read:audit_log"),
            (gh_error(f"gh: {private} (HTTP 404)"), "check the enterprise slug"),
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
                    core.collect("enterprise")
                self.assertIn(guidance.lower(), str(raised.exception).lower())
                self.assertNotIn(private, str(raised.exception))

    def test_invalid_enterprise_does_not_invoke_github(self):
        with self.assertRaisesRegex(core.AuditCollectionError, "Use a GitHub enterprise slug"):
            core.collect("https://example.test/not-an-enterprise")
        self.fetch.assert_not_called()
