"""Read-only secret scanning alert snapshots; persist only allowlisted metadata."""
import re
import subprocess
import time
from datetime import datetime

from core import github_failure, connect, github_rows, valid_org

SCOPES = ("enterprise", "organization", "repository")
FIELDS = ("repo", "number", "html_url", "state", "resolution", "secret_type", "validity",
          "created_at", "resolved_at", "bypassed", "bypassed_at")


class AlertCollectionError(Exception):
    """A secret scanning alert snapshot failed, with safe guidance for the operator."""


def alert_endpoint(scope, name):
    """Documented endpoint for the chosen scope; scopes are never substituted for each other."""
    if scope == "enterprise" and valid_org(name):
        return f"/enterprises/{name}/secret-scanning/alerts"
    if scope == "organization" and valid_org(name):
        return f"/orgs/{name}/secret-scanning/alerts"
    if scope == "repository":
        owner, _, repo = name.partition("/")
        if valid_org(owner) and re.fullmatch(r"[A-Za-z0-9._-]{1,100}", repo) and repo not in {".", ".."}:
            return f"/repos/{owner}/{repo}/secret-scanning/alerts"
    raise AlertCollectionError(f"Enter a GitHub {scope} {'owner/name' if scope == 'repository' else 'slug'}.")


def _text(row, field):
    value = row.get(field)
    return value if isinstance(value, str) and value else None


def _timestamp(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return value if parsed.tzinfo is not None else None


def normalize_alert(row, repo_context=None):
    """Return allowlisted alert metadata, or None when identity fields are missing."""
    repository = row.get("repository")
    repo = repository.get("full_name") if isinstance(repository, dict) else None
    repo = repo if isinstance(repo, str) and "/" in repo else repo_context
    number = row.get("number")
    if not repo or type(number) is not int:
        return None
    html_url = _text(row, "html_url")
    bypassed = row.get("push_protection_bypassed")
    return {
        "repo": repo,
        "number": number,
        "html_url": html_url if html_url and html_url.startswith("https://") else None,
        "state": _text(row, "state"),
        "resolution": _text(row, "resolution"),
        "secret_type": _text(row, "secret_type"),
        "validity": _text(row, "validity"),
        "created_at": _timestamp(row.get("created_at")),
        "resolved_at": _timestamp(row.get("resolved_at")),
        # Preserve unknown separately from false: older alerts may omit the flag.
        "bypassed": 1 if bypassed is True else 0 if bypassed is False else None,
        "bypassed_at": _timestamp(row.get("push_protection_bypassed_at")),
    }


def schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS secret_alerts (
        enterprise TEXT NOT NULL, scope TEXT NOT NULL, scope_name TEXT NOT NULL,
        repo_key TEXT NOT NULL, repo TEXT NOT NULL, number INTEGER NOT NULL,
        html_url TEXT, state TEXT, resolution TEXT, secret_type TEXT, validity TEXT,
        created_at TEXT, resolved_at TEXT, bypassed INTEGER, bypassed_at TEXT,
        snapshot_at INTEGER NOT NULL,
        PRIMARY KEY (enterprise, scope, scope_name, repo_key, number)
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS alert_snapshots (
        enterprise TEXT NOT NULL, scope TEXT NOT NULL, scope_name TEXT NOT NULL,
        status TEXT NOT NULL, attempted_at INTEGER NOT NULL, succeeded_at INTEGER,
        PRIMARY KEY (enterprise, scope, scope_name)
    )""")


def _record(db, enterprise, scope, name, status, now_ms):
    db.execute(
        """INSERT INTO alert_snapshots VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(enterprise, scope, scope_name) DO UPDATE SET
               status=excluded.status, attempted_at=excluded.attempted_at,
               succeeded_at=COALESCE(excluded.succeeded_at, succeeded_at)""",
        (enterprise, scope, name.casefold(), status, now_ms,
         now_ms if status != "failed" else None),
    )


def collect_alerts(enterprise, scope, name, now_ms=None):
    """Replace one scope's snapshot with all open and resolved alerts visible to the caller."""
    now_ms = int(time.time() * 1000) if now_ms is None else now_ms
    try:
        endpoint = alert_endpoint(scope, name)
        rows = list(github_rows(endpoint, "-F", "hide_secret=true"))
    except (AlertCollectionError, OSError, subprocess.CalledProcessError, ValueError) as exc:
        with connect() as db:
            schema(db)
            _record(db, enterprise, scope, name, "failed", now_ms)
        if isinstance(exc, AlertCollectionError):
            raise
        raise AlertCollectionError(github_failure(
            exc, subject="secret scanning alert",
            access="secret scanning alert read access (repo or security_events scope) and SSO authorization",
            target=f"the {scope} name",
        )) from None

    status, records = "successful", {}
    context = name if scope == "repository" else None
    for raw in rows:
        alert = normalize_alert(raw, context) if isinstance(raw, dict) else None
        if alert is None:
            status = "partial"
            continue
        records[alert["repo"].casefold(), alert["number"]] = alert
    with connect() as db:
        schema(db)
        db.execute("DELETE FROM secret_alerts WHERE enterprise=? AND scope=? AND scope_name=?",
                   (enterprise, scope, name.casefold()))
        db.executemany(
            f"INSERT INTO secret_alerts VALUES (?, ?, ?, ?, {', '.join('?' for _ in FIELDS)}, ?)",
            [(enterprise, scope, name.casefold(), key, *(alert[f] for f in FIELDS), now_ms)
             for (key, _), alert in records.items()],
        )
        _record(db, enterprise, scope, name, status, now_ms)
    return len(records)


def snapshot_status(enterprise, scope=None, name=None):
    """Snapshot status rows for an enterprise label, optionally for one scope."""
    query = "SELECT scope, scope_name, status, attempted_at, succeeded_at FROM alert_snapshots WHERE enterprise=?"
    params = [enterprise]
    if scope is not None:
        query += " AND scope=? AND scope_name=?"
        params += [scope, name.casefold()]
    with connect() as db:
        schema(db)
        keys = ("scope", "scope_name", "status", "attempted_at", "succeeded_at")
        return [dict(zip(keys, row)) for row in db.execute(query, params)]


def load_alerts(enterprise, scope=None, name=None):
    """Stored alerts, one per repository and alert number, preferring the newest snapshot."""
    query = f"SELECT {', '.join(FIELDS)}, snapshot_at FROM secret_alerts WHERE enterprise=?"
    params = [enterprise]
    if scope is not None:
        query += " AND scope=? AND scope_name=?"
        params += [scope, name.casefold()]
    alerts = {}
    with connect() as db:
        schema(db)
        for row in db.execute(query + " ORDER BY snapshot_at", params):
            alert = dict(zip((*FIELDS, "snapshot_at"), row))
            alerts[alert["repo"].casefold(), alert["number"]] = alert
    return list(alerts.values())
