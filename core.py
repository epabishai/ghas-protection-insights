"""Local persistence, deterministic simulation, and GitHub audit collection."""
import hashlib
import json
import os
import random
import re
import sqlite3
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

DB = Path(os.getenv("DB_PATH", "data/security.db"))
AUDIT_ACTION = "secret_scanning_push_protection.bypass"
# Events from the enterprise audit log; legacy organization rows keep source "audit".
AUDIT_SOURCE = "enterprise_audit"
AUDIT_WINDOW_DAYS = 90
DAY_MS = 86_400_000


class AuditCollectionError(Exception):
    """An enterprise audit refresh failed, with safe guidance for the operator."""


def github_failure(exc, subject="audit", access="enterprise owner access, the read:audit_log scope, and SSO authorization",
                   target="the enterprise slug"):
    if isinstance(exc, FileNotFoundError):
        return "GitHub CLI (gh) was not found. Install it where the dashboard runs."
    if isinstance(exc, ValueError):
        return f"GitHub CLI returned an unexpected {subject} response. Check `gh --version` and retry."
    if isinstance(exc, subprocess.CalledProcessError):
        stderr = (exc.stderr or "").strip()
        if stderr.split("\n", 1)[0] == "unknown flag: --slurp":
            return "GitHub CLI does not support --slurp. Update gh where the dashboard runs."
        match = re.search(
            r"^gh: (?:(?P<message>[^\n]+) \(HTTP (?P<status>[1-5][0-9]{2})\)"
            r"|HTTP (?P<bare_status>[1-5][0-9]{2}))$",
            stderr,
            re.MULTILINE,
        )
        if match:
            message = match["message"] or ""
            status = match["status"] or match["bare_status"]
            if status == "429" or (status == "403" and message.lower().startswith((
                "api rate limit exceeded", "you have exceeded a secondary rate limit",
            ))):
                return f"GitHub rate limited {subject} requests (HTTP {status}). Wait before retrying."
            if status == "401":
                return "GitHub rejected authentication (HTTP 401). Check the dashboard's GitHub credential."
            if status == "403":
                return f"GitHub refused access (HTTP 403). Check {access}."
            if status == "404":
                return f"GitHub could not find or expose the {subject} API (HTTP 404). Check {target} and access."
            if status.startswith("5"):
                return f"GitHub returned a server error (HTTP {status}). Retry later."
            return f"GitHub rejected the {subject} request (HTTP {status}). Check GitHub CLI and API configuration."
        if stderr.startswith(("To get started with GitHub CLI", "gh: To use GitHub CLI")):
            return "GitHub CLI needs authentication. Set GH_TOKEN in Docker or sign in where the dashboard runs."
    return f"Could not complete the {subject} request. Run the GitHub CLI {subject} check where the dashboard runs."


def valid_org(org):
    return re.fullmatch(r"(?=.{1,39}$)[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*", org) is not None


def connect():
    DB.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id TEXT PRIMARY KEY,
            enterprise TEXT NOT NULL,
            org TEXT NOT NULL,
            repo TEXT,
            ts INTEGER NOT NULL,
            kind TEXT NOT NULL,
            reason TEXT,
            secret_type TEXT,
            source TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS audit_refreshes (
            enterprise TEXT NOT NULL,
            org TEXT NOT NULL,
            status TEXT NOT NULL,
            refreshed_at INTEGER NOT NULL,
            PRIMARY KEY (enterprise, org)
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS enterprise_audit_refreshes (
            enterprise TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            attempted_at INTEGER NOT NULL,
            window_start INTEGER NOT NULL,
            succeeded_at INTEGER,
            succeeded_window_start INTEGER
        )
    """)
    return conn

def simulate(enterprise, org, count=3000, days=90):
    """Generate fictitious events. Never claim these are native GitHub metrics."""
    rng = random.Random(42)
    now = int(time.time() * 1000)
    with connect() as conn:
        conn.execute(
            "DELETE FROM events WHERE enterprise=? AND org=? AND source='simulation'",
            (enterprise, org),
        )
        records = []
        for idx in range(count):
            kind = rng.choices(["blocked", "bypass"], weights=[94, 6])[0]
            records.append((
                f"sim:{enterprise}:{org}:{idx}",
                enterprise,
                org,
                rng.choice(["payments-api", "identity-service", "cloud-infrastructure"]),
                now - rng.randrange(days * 86400000),
                kind,
                rng.choice(["used_in_tests", "false_positive", "fix_later"])
                    if kind == "bypass" else None,
                rng.choice(["AWS", "GitHub token", "Custom pattern", "Azure"]),
                "simulation",
            ))
        conn.executemany("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?)", records)
    return count

def _audit_events(enterprise, start_ms):
    if not valid_org(enterprise):
        raise AuditCollectionError("Use a GitHub enterprise slug, not a URL or display name.")
    since = datetime.fromtimestamp(start_ms / 1000, timezone.utc).strftime("%Y-%m-%d")
    return github_rows(
        f"/enterprises/{enterprise}/audit-log",
        "-f", f"phrase=action:{AUDIT_ACTION} created:>={since}",
    )


def github_rows(endpoint, *fields):
    raw = subprocess.check_output([
        "gh", "api", "--method", "GET", "--paginate", "--slurp",
        endpoint, *fields, "-F", "per_page=100",
    ], text=True, stderr=subprocess.PIPE)
    pages = json.loads(raw)
    if not isinstance(pages, list) or any(not isinstance(page, list) for page in pages):
        raise ValueError("Unexpected paginated GitHub response")
    return (event for page in pages for event in page)


def _record_refresh(conn, enterprise, status, window_start, now_ms):
    # A partial refresh committed its valid events, so it still counts as the latest success.
    succeeded = now_ms if status != "failed" else None
    conn.execute(
        """INSERT INTO enterprise_audit_refreshes VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(enterprise) DO UPDATE SET
               status=excluded.status, attempted_at=excluded.attempted_at,
               window_start=excluded.window_start,
               succeeded_at=COALESCE(excluded.succeeded_at, succeeded_at),
               succeeded_window_start=COALESCE(excluded.succeeded_window_start, succeeded_window_start)""",
        (enterprise, status, now_ms, window_start, succeeded,
         window_start if succeeded else None),
    )


def _fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def _audit_identity(event):
    if event.get("_document_id"):
        return ["document", event["_document_id"]]
    # A reason may appear on a later delivery; it is metadata, not identity.
    return ["payload", _fingerprint({k: v for k, v in event.items()
                                     if k not in {"reason", "push_protection_bypass_reason"}})]


def _metadata(event, field):
    value = event.get(field)
    if not isinstance(value, str) or not value.strip():
        return None
    secret = event.get("secret")
    if isinstance(secret, str) and secret and secret in value:
        return None
    return value.strip()


def _timestamp_ms(event):
    timestamp = event.get("@timestamp") or event.get("created_at")
    if (isinstance(timestamp, str) and timestamp.isascii() and timestamp.isdecimal()
            and len(timestamp) <= 19):
        timestamp = int(timestamp)
    if type(timestamp) not in (int, float) or not 0 < timestamp <= 9_223_372_036_854:
        return None
    return int(timestamp * 1000) if timestamp < 1e11 else int(timestamp)


def _repository(event, org):
    repo = _metadata(event, "repo") or _metadata(event, "repository")
    if repo is None:
        return None
    return repo if "/" in repo else f"{org}/{repo}"


def collect(enterprise, now_ms=None):
    """Collect push protection bypass events from the enterprise audit log.

    Only `secret_scanning_push_protection.bypass` events attributed to an
    organization inside the requested UTC window are stored.
    """
    now_ms = int(time.time() * 1000) if now_ms is None else now_ms
    window_start = now_ms - AUDIT_WINDOW_DAYS * DAY_MS
    try:
        events = _audit_events(enterprise, window_start)
    except (AuditCollectionError, OSError, subprocess.CalledProcessError, ValueError) as exc:
        with connect() as conn:
            _record_refresh(conn, enterprise, "failed", window_start, now_ms)
        if isinstance(exc, AuditCollectionError):
            raise
        raise AuditCollectionError(github_failure(exc)) from None

    status, imported = "successful", 0
    scope = _fingerprint([AUDIT_SOURCE, enterprise])
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        for event in events:
            if not isinstance(event, dict):
                status = "partial"
                continue
            if event.get("action") != AUDIT_ACTION:
                continue
            timestamp = _timestamp_ms(event)
            document_id = event.get("_document_id")
            org = event.get("org")
            if (timestamp is None or (document_id is not None and not isinstance(document_id, str))
                    or not isinstance(org, str) or not valid_org(org)):
                status = "partial"
                continue
            if not window_start <= timestamp <= now_ms:
                continue
            event_id = f"audit:{scope}:{_fingerprint(_audit_identity(event))}"
            reason = (_metadata(event, "push_protection_bypass_reason")
                      or _metadata(event, "reason"))
            imported += conn.execute(
                """INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(id) DO NOTHING""",
                (event_id, enterprise, org, _repository(event, org), timestamp,
                 "bypass", reason, _metadata(event, "secret_type"), AUDIT_SOURCE),
            ).rowcount
            if reason is not None:
                conn.execute(
                    "UPDATE events SET reason=? WHERE id=? AND (reason IS NULL OR trim(reason)='')",
                    (reason, event_id),
                )
        _record_refresh(conn, enterprise, status, window_start, now_ms)
    return imported


def audit_refresh(enterprise):
    """Latest enterprise audit refresh, or None when this enterprise was never refreshed."""
    with connect() as conn:
        row = conn.execute(
            """SELECT status, attempted_at, window_start, succeeded_at, succeeded_window_start
               FROM enterprise_audit_refreshes WHERE enterprise=?""",
            (enterprise,),
        ).fetchone()
    if row is None:
        return None
    keys = ("status", "attempted_at", "window_start", "succeeded_at", "succeeded_window_start")
    return dict(zip(keys, row))
