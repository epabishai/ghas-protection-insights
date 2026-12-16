"""Read-only, metadata-only snapshots for the Secret Scanning dashboard."""
from datetime import datetime
from subprocess import CalledProcessError

from core import github_rows, valid_org

DAY_MS = 86_400_000


class MetadataCollectionError(Exception):
    """GitHub metadata was unavailable or could not be interpreted."""


def _timestamp(value):
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise ValueError("Expected a timestamp with a UTC offset")
    return int(result.timestamp() * 1000)


def _alert(row):
    return {
        "repo": row["repository"]["full_name"],
        "number": row["number"],
        "ts": _timestamp(row["push_protection_bypassed_at"]),
        "secret_type": row.get("secret_type"),
        "state": row.get("state"),
        "validity": row.get("validity"),
        "delegated": bool(row.get("push_protection_bypass_request_html_url")),
    }


def _request(row):
    created = _timestamp(row["created_at"])
    decisions = [
        _timestamp(response["created_at"])
        for response in row.get("responses") or ()
        if response["status"] in {"approved", "denied"}
    ]
    return {
        "repo": row["repository"]["full_name"],
        "number": row["number"],
        "ts": created,
        "status": row["status"],
        "response_minutes": min(
            ((decision - created) / 60_000 for decision in decisions if decision >= created),
            default=None,
        ),
    }


def collect_metadata(org, feed, days, now_ms):
    """Return one row per repository and alert/request number in the selected window."""
    if not valid_org(org):
        raise MetadataCollectionError("Expected a GitHub organization name.")
    if feed == "alerts":
        endpoint = "secret-scanning/alerts"
        filters = ("-F", "is_bypassed=true", "-F", "hide_secret=true")
        normalize = _alert
    elif feed == "requests" and days in (7, 30):
        endpoint = "bypass-requests/secret-scanning"
        period = "week" if days == 7 else "month"
        filters = ("-f", f"time_period={period}", "-f", "request_status=all")
        normalize = _request
    else:
        raise MetadataCollectionError("This feed does not support the selected reporting period.")

    start = now_ms - days * DAY_MS
    records = {}
    try:
        for raw in github_rows(f"/orgs/{org}/{endpoint}", *filters):
            if feed == "alerts" and raw.get("push_protection_bypassed") is not True:
                continue
            row = normalize(raw)
            if not isinstance(row["repo"], str) or not row["repo"] or type(row["number"]) is not int:
                raise ValueError("Missing repository or number")
            if start <= row["ts"] <= now_ms:
                records[row["repo"].casefold(), row["number"]] = row
    except CalledProcessError as exc:
        raise MetadataCollectionError("Check GitHub authentication and access to this API.") from exc
    except OSError as exc:
        raise MetadataCollectionError("Could not run GitHub CLI.") from exc
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError) as exc:
        raise MetadataCollectionError("GitHub returned incomplete or unexpected metadata.") from exc
    return list(records.values())
