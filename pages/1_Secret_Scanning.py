"""Push protection overview: bypassed alerts, bypass activity, and detection availability."""
import time
from datetime import datetime

import streamlit as st

from core import AUDIT_SOURCE, DAY_MS, simulate, valid_org
from dashboard import (
    audit_status, filter_repositories, in_orgs, load_events, refresh_audit, repo_matches,
    reporting_scope, show_activity, utc,
)
from inventory import AlertCollectionError, collect_alerts, load_alerts, snapshot_status
from push_protection import MetadataCollectionError, collect_requests

DOCS = "https://docs.github.com/en/enterprise-cloud@latest/code-security"
HOW_TO = f"{DOCS}/how-tos/view-and-interpret-data/analyze-organization-data/viewing-metrics-for-secret-scanning-push-protection"
METRICS = f"{DOCS}/concepts/secret-security/push-protection-metrics"
UNAVAILABLE = "Unavailable"


def _ms(value):
    return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp() * 1000)


st.title("Secret Scanning")
enterprise, orgs, days = reporting_scope("secret_scanning")
simulation = st.sidebar.radio("Data source", ["Live GitHub APIs", "Simulation"]) == "Simulation"
if not enterprise or not orgs:
    st.warning("Enter a GitHub enterprise slug and at least one organization.")
    st.stop()

now_ms = int(time.time() * 1000)
start_ms = now_ms - days * DAY_MS
requests_by_scope = st.session_state.setdefault("secret_scanning_requests", {})
scope = (enterprise, tuple(orgs), days)
if simulation:
    if st.sidebar.button("Generate simulation"):
        for org in orgs:
            simulate(enterprise, org)
elif st.sidebar.button("Refresh GitHub data"):
    refresh_audit(enterprise)
    try:
        imported = collect_alerts(enterprise, "enterprise", enterprise)
        st.sidebar.info(f"Stored {imported:,} secret scanning alerts for the enterprise.")
    except AlertCollectionError as exc:
        st.sidebar.error(f"Secret scanning alert collection failed: {exc}")
    if days in (7, 30):
        for org in orgs:
            try:
                requests_by_scope[scope, org] = (collect_requests(org, days, now_ms), None)
            except MetadataCollectionError as exc:
                requests_by_scope[scope, org] = (None, str(exc))

data = load_events(enterprise, orgs, days, "simulation" if simulation else AUDIT_SOURCE)
alerts = [] if simulation else [
    alert for alert in load_alerts(enterprise, "enterprise", enterprise)
    if in_orgs(alert["repo"], orgs) and alert["bypassed"] == 1
]
requests, request_errors = [], {}
if not simulation and days in (7, 30):
    for org in orgs:
        rows, error = requests_by_scope.get((scope, org), (None, "Not yet refreshed."))
        if rows is None:
            request_errors[org] = error
        else:
            requests.extend(rows)

data, selected = filter_repositories(
    data, enterprise, orgs, days, view="secret_scanning",
    extra_repos=[row["repo"] for row in alerts + requests],
)
alerts = [alert for alert in alerts if repo_matches(alert["repo"], "", selected)]
requests = [row for row in requests if repo_matches(row["repo"], "", selected)]

st.caption(f"Last {days} days (UTC) · {enterprise} · {', '.join(orgs)} · "
           f"{', '.join(selected) if selected else 'All repositories in scope'}")
st.header("Push protection")

if simulation:
    st.warning("SIMULATION — synthetic data only; not measured GitHub outcomes.")
    blocked = int(data["kind"].eq("blocked").sum())
    bypassed = int(data["kind"].eq("bypass").sum())
    total = blocked + bypassed
    outcomes, request_card, response_card = st.columns(3)
    with outcomes:
        st.metric("Bypassed secrets", f"{bypassed:,} of {total:,}", border=True)
        if total:
            st.progress(bypassed / total, text=f"{blocked:,} secrets blocked successfully")
        else:
            st.caption("Generate simulation to populate the selected scope.")
    request_card.metric("Bypass requests", "0 requests", border=True)
    response_card.metric("Mean time to response", "N/A", border=True)
    st.subheader("Blocks")
    st.caption("Total intercepted = successfully blocked secrets + bypassed secrets.")
    for col, label, count in zip(
        st.columns(3), ("Bypassed secrets", "Secrets blocked", "Total intercepted"), (bypassed, blocked, total),
    ):
        col.metric(label, f"{count:,}")
    if not data.empty:
        show_activity(data, audit=False)
    st.stop()

# --- All push-protection detections -------------------------------------------------
st.subheader("All push-protection detections")
count_card, list_card = st.columns(2)
count_card.metric("Detections (count)", UNAVAILABLE, border=True)
list_card.metric("Detections (list)", UNAVAILABLE, border=True)
st.markdown(
    "The Secret Scanning Alerts API and the Enterprise Audit Log API do not provide a complete "
    "record of push protection detections: pushes that were blocked and never bypassed are not "
    "returned. GitHub is the authoritative source for **successfully blocked pushes** and "
    "**push protection bypasses**. On your GitHub organization page, follow "
    "**Security and quality → Insights → Secret scanning**."
)
for org in orgs:
    if valid_org(org):
        st.link_button(f"Open {org} on GitHub", f"https://github.com/{org}")
st.markdown(f"[View GitHub's instructions]({HOW_TO}) · [What GitHub measures]({METRICS})")
st.caption("This dashboard does not infer a detection total, prevention rate, or bypass percentage "
           "from alerts, audit events, or requests. Visibility depends on your GitHub permissions; "
           "set date and repository filters again in GitHub.")

# --- Bypassed alerts (Secret Scanning Alerts API) -----------------------------------
st.subheader("Bypassed alerts")
st.caption("Source: Secret Scanning Alerts API (enterprise scope). Open and resolved alerts whose "
           "secret was pushed through push protection; one record per repository and alert number.")
snapshot = next(iter(snapshot_status(enterprise, "enterprise", enterprise)), None)
dated = [a for a in alerts if a["bypassed_at"] and start_ms <= _ms(a["bypassed_at"]) <= now_ms]
undated = [a for a in alerts if not a["bypassed_at"]]
if snapshot is None or snapshot["succeeded_at"] is None:
    st.metric("Bypassed alerts", UNAVAILABLE, border=True)
    st.info("No successful enterprise alert snapshot. Refresh GitHub data; this is not a zero count.")
else:
    open_card, resolved_card = st.columns(2)
    open_card.metric("Bypassed alerts", f"{len(dated):,}", border=True,
                     help="Bypass dated within the reporting period (push_protection_bypassed_at).")
    resolved_card.metric("Still open", f"{sum(a['state'] == 'open' for a in dated):,}", border=True)
    status = "" if snapshot["status"] == "successful" else f" Latest attempt: {snapshot['status']}."
    st.caption(f"Alert snapshot from {utc(snapshot['succeeded_at'])}; current state, not state on past dates.{status}")
    if undated:
        st.caption(f"{len(undated):,} bypassed alerts have no bypass date and are excluded from this count; "
                   "they remain in Exposure Inventory.")
    if dated:
        st.dataframe([
            {"Repository": a["repo"], "Alert": a["number"], "Link": a["html_url"],
             "Secret type": a["secret_type"], "State": a["state"], "Resolution": a["resolution"],
             "Bypassed at (UTC)": a["bypassed_at"]}
            for a in sorted(dated, key=lambda a: a["bypassed_at"], reverse=True)
        ], hide_index=True, column_config={"Link": st.column_config.LinkColumn("Link")})
    else:
        st.info("No bypassed alerts are dated within these filters in the latest snapshot.")
st.page_link("pages/2_Exposure_Inventory.py", label="Exposure Inventory: open, resolved and bypassed alerts")

# --- Bypass activity (Enterprise Audit Log API) -------------------------------------
st.subheader("Bypass activity")
st.caption("Source: Enterprise Audit Log API, `secret_scanning_push_protection.bypass` events. "
           "Counts are bypass events, not unique secrets or alerts.")
level, message, refresh = audit_status(enterprise)
getattr(st, level)(message)
if refresh is not None:
    st.caption(f"Latest attempt {utc(refresh['attempted_at'])} · last success "
               f"{utc(refresh['succeeded_at'])} · requested window from {utc(refresh['window_start'], '%Y-%m-%d')}. "
               "The audit log retains events for 180 days.")
if data.empty:
    if level == "success":
        st.info("No stored bypass audit events match these filters after a successful refresh. "
                "This does not prove there were no bypasses.")
    else:
        st.info("No stored bypass audit events match these filters. Collection is incomplete or "
                "unavailable; this is not a zero count.")
else:
    st.metric("Bypass audit events", f"{len(data):,}", border=True)
    events = show_activity(data, audit=True)
    st.dataframe(
        events.sort_values("ts", ascending=False).assign(
            **{"Time (UTC)": lambda d: d["ts"].map(utc)},
        )[["Time (UTC)", "org", "repo", "reason", "secret_type"]].rename(columns={
            "org": "Organization", "repo": "Repository", "reason": "Reason", "secret_type": "Secret type",
        }),
        hide_index=True,
    )

# --- Delegated bypass requests ------------------------------------------------------
st.subheader("Delegated bypass requests")
request_card, response_card = st.columns(2)
requests_available = days in (7, 30) and not request_errors
response_times = [row["response_minutes"] for row in requests if row["response_minutes"] is not None]
request_count = f"{len(requests):,} {'request' if len(requests) == 1 else 'requests'}"
request_card.metric("Bypass requests", request_count if requests_available else "N/A", border=True)
response_card.metric(
    "Mean time to response",
    f"{sum(response_times) / len(response_times):,.1f} minutes"
    if requests_available and response_times else "N/A",
    border=True,
    help="Average time to the first recorded approval or denial for requests created in the period.",
)
if days == 90:
    st.caption("Bypass requests are available for the 7- and 30-day periods only.")
if request_errors:
    details = "; ".join(f"{org}: {error}" for org, error in request_errors.items())
    st.caption(f"Bypass request coverage incomplete — {details}")
st.caption("Requests are not bypasses: an approved request is not counted as a bypass event.")
