"""Local persistence, deterministic simulation, and GitHub audit collection."""
import hashlib
import json
import os
import random
import re
import sqlite3
import subprocess
import time
from pathlib import Path

DB = Path(os.getenv("DB_PATH", "data/security.db"))


class AuditCollectionError(Exception):
    """An organization audit refresh failed, with safe guidance for the operator."""


def _audit_failure(exc):
    if isinstance(exc, FileNotFoundError):
        return "GitHub CLI (gh) was not found. Install it where the dashboard runs."
    if isinstance(exc, ValueError):
        return "GitHub CLI returned an unexpected audit response. Check `gh --version` and retry."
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
                return f"GitHub rate limited audit requests (HTTP {status}). Wait before retrying."
            if status == "401":
                return "GitHub rejected authentication (HTTP 401). Check the dashboard's GitHub credential."
            if status == "403":
                return "GitHub refused access (HTTP 403). Check audit-log permissions, SSO, and organization policy."
            if status == "404":
                return "GitHub could not find or expose the audit log (HTTP 404). Check the organization login and access."
            if status.startswith("5"):
                return f"GitHub returned a server error (HTTP {status}). Retry later."
            return f"GitHub rejected the audit request (HTTP {status}). Check GitHub CLI and audit API configuration."
        if stderr.startswith(("To get started with GitHub CLI", "gh: To use GitHub CLI")):
            return "GitHub CLI needs authentication. Set GH_TOKEN in Docker or sign in where the dashboard runs."
    return "Could not complete the audit request. Run the GitHub CLI audit check where the dashboard runs."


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

def _audit_events(org):
    if not valid_org(org):
        raise AuditCollectionError("Use a GitHub organization login, not a URL or display name.")
    return github_rows(
        f"/orgs/{org}/audit-log",
        "-f", "phrase=action:secret_scanning_push_protection.bypass",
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


def _record_refresh(conn, enterprise, org, status):
    conn.execute(
        """INSERT INTO audit_refreshes VALUES (?, ?, ?, ?)
           ON CONFLICT(enterprise, org) DO UPDATE SET
               status=excluded.status, refreshed_at=excluded.refreshed_at""",
        (enterprise, org, status, int(time.time() * 1000)),
    )


def _fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def _audit_identity(event):
    if event.get("_document_id"):
        identifier = event["_document_id"]
        return ["document", identifier], [identifier]

    # A reason may appear on a later delivery; it is metadata, not identity.
    payload = {k: v for k, v in event.items()
               if k not in {"reason", "push_protection_bypass_reason"}}
    legacy = [event, payload, {**payload, "reason": None}, {**payload, "reason": ""}]
    if "reason" in event:
        legacy.append({**payload, "reason": event["reason"]})
    return ["payload", _fingerprint(payload)], [_fingerprint(item) for item in legacy]


def _metadata(event, field):
    value = event.get(field)
    if not isinstance(value, str) or not value.strip():
        return None
    secret = event.get("secret")
    if isinstance(secret, str) and secret and secret in value:
        return None
    return value.strip()


def collect(enterprise, org):
    """Collect bypass audit events and record the latest organization refresh."""
    try:
        events = _audit_events(org)
    except (AuditCollectionError, OSError, subprocess.CalledProcessError, ValueError) as exc:
        with connect() as conn:
            _record_refresh(conn, enterprise, org, "failed")
        if isinstance(exc, AuditCollectionError):
            raise
        raise AuditCollectionError(_audit_failure(exc)) from None

    status, imported = "successful", 0
    scope = _fingerprint([enterprise, org])
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        for event in events:
            if not isinstance(event, dict):
                status = "partial"
                continue
            timestamp = event.get("@timestamp") or event.get("created_at")
            if (isinstance(timestamp, str) and timestamp.isascii() and timestamp.isdecimal()
                    and len(timestamp) <= 19):
                timestamp = int(timestamp)
            if type(timestamp) not in (int, float) or not 0 < timestamp <= 9_223_372_036_854:
                status = "partial"
                continue
            timestamp = int(timestamp * 1000) if timestamp < 1e11 else int(timestamp)
            document_id = event.get("_document_id")
            if document_id is not None and not isinstance(document_id, str):
                status = "partial"
                continue
            identifier, legacy = _audit_identity(event)
            event_id = f"audit:{scope}:{_fingerprint(identifier)}"
            legacy_ids = [f"audit:{org}:{value}" for value in legacy]
            placeholders = ",".join("?" for _ in legacy_ids)
            old = conn.execute(
                f"""SELECT id FROM events WHERE enterprise=? AND org=? AND source='audit'
                    AND id IN ({placeholders}) LIMIT 1""",
                (enterprise, org, *legacy_ids),
            ).fetchone()
            reason = (_metadata(event, "push_protection_bypass_reason")
                      or _metadata(event, "reason"))
            if old:
                event_id = old[0]
            else:
                imported += conn.execute(
                    """INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(id) DO NOTHING""",
                    (event_id, enterprise, org, _metadata(event, "repo"), timestamp,
                     "bypass", reason, _metadata(event, "secret_type"), "audit"),
                ).rowcount
            if reason is not None:
                conn.execute(
                    "UPDATE events SET reason=? WHERE id=? AND (reason IS NULL OR trim(reason)='')",
                    (reason, event_id),
                )
        _record_refresh(conn, enterprise, org, status)
    return imported
