"""Push protection overview with simulated outcomes and read-only GitHub data."""
import time
from datetime import datetime, timezone

import streamlit as st

from core import simulate, valid_org
from dashboard import (
    audit_coverage, filter_repositories, load_events, refresh_audit, reporting_scope, show_activity,
)
from push_protection import MetadataCollectionError, collect_metadata

DOCS = "https://docs.github.com/en/enterprise-cloud@latest/code-security"
HOW_TO = f"{DOCS}/how-tos/view-and-interpret-data/analyze-organization-data/viewing-metrics-for-secret-scanning-push-protection"
METRICS = f"{DOCS}/concepts/secret-security/push-protection-metrics"

st.title("Secret Scanning")
enterprise, orgs, days = reporting_scope("secret_scanning")
simulation = st.sidebar.radio("Data source", ["Live GitHub APIs", "Simulation"]) == "Simulation"
if not enterprise or not orgs:
    st.warning("Enter a local enterprise label and at least one organization.")
    st.stop()

now_ms = int(time.time() * 1000)
feeds = {"alerts": "Bypassed alerts", "requests": "Bypass requests"}
snapshots = st.session_state.setdefault("secret_scanning_metadata", {})
refresh_times = st.session_state.setdefault("secret_scanning_refresh_times", {})
scope = (enterprise, tuple(orgs), days)
if simulation:
    if st.sidebar.button("Generate simulation"):
        for org in orgs:
            simulate(enterprise, org)
else:
    if st.sidebar.button("Refresh GitHub data"):
        refresh_audit(enterprise, orgs)
        for org in orgs:
            for feed in feeds:
                if feed == "requests" and days == 90:
                    continue
                key = (scope, org, feed)
                try:
                    snapshots[key] = (collect_metadata(org, feed, days, now_ms), None)
                except MetadataCollectionError as exc:
                    snapshots[key] = (None, str(exc))
        refresh_times[scope] = now_ms

data = load_events(enterprise, orgs, days, "simulation" if simulation else "audit")
available, errors = {}, {}
for feed in feeds:
    available[feed], errors[feed] = [], {}
    if not simulation and not (feed == "requests" and days == 90):
        for org in orgs:
            rows, error = snapshots.get((scope, org, feed), (None, "Not yet refreshed."))
            if rows is None:
                errors[feed][org] = error
            else:
                available[feed].extend(rows)

_, selected = filter_repositories(
    data, enterprise, orgs, days, view="secret_scanning",
    extra_repos=(row["repo"] for rows in available.values() for row in rows),
)
if selected:
    wanted = {repo.casefold() for repo in selected}

    def matches(repo, org=""):
        if not isinstance(repo, str):
            return False
        full = repo if "/" in repo else f"{org}/{repo}"
        return full.casefold() in wanted or repo.rsplit("/", 1)[-1].casefold() in wanted

    data = data.loc[[matches(repo, org) for repo, org in zip(data["repo"], data["org"])]]
    for feed in feeds:
        available[feed] = [row for row in available[feed] if matches(row["repo"])]

st.caption(f"Last {days} days (UTC) · {', '.join(orgs)} · "
           f"{', '.join(selected) if selected else 'All repositories in scope'}")
if not simulation and scope in refresh_times:
    refreshed = datetime.fromtimestamp(refresh_times[scope] / 1000, timezone.utc)
    st.caption(f"API snapshot attempted {refreshed:%Y-%m-%d %H:%M UTC}.")
st.header("Push protection")
outcomes, request_card, response_card = st.columns(3)
if simulation:
    st.warning("SIMULATION — synthetic data only; not measured GitHub outcomes.")
    blocked = int(data["kind"].eq("blocked").sum())
    bypassed = int(data["kind"].eq("bypass").sum())
    total = blocked + bypassed
    with outcomes:
        st.metric("Bypassed secrets", f"{bypassed:,} of {total:,}", border=True)
        if total:
            st.progress(bypassed / total, text=f"{blocked:,} secrets blocked successfully")
        else:
            st.caption("Generate simulation to populate the selected scope.")
    request_card.metric("Bypass requests", "0 requests", border=True)
    response_card.metric("Mean time to response", "N/A", border=True)
else:
    bypassed, blocked, total = None, None, None
    alerts = available["alerts"]
    requests = available["requests"]
    requests_available = days != 90 and not errors["requests"]
    response_times = [row["response_minutes"] for row in requests
                      if row["response_minutes"] is not None]
    outcomes.metric("Bypassed alerts", "N/A" if errors["alerts"] else f"{len(alerts):,}", border=True,
                    help="One record per repository and alert number, not a native secret count.")
    request_count = f"{len(requests):,} {'request' if len(requests) == 1 else 'requests'}"
    request_card.metric("Bypass requests", request_count if requests_available else "N/A", border=True)
    response_card.metric(
        "Mean time to response",
        f"{sum(response_times) / len(response_times):,.1f} minutes"
        if requests_available and response_times else "N/A",
        border=True,
        help="Average time to the first recorded approval or denial for requests created in the period.",
    )

st.subheader("Blocks")
if simulation:
    st.caption("Total intercepted = successfully blocked secrets + bypassed secrets.")
else:
    st.caption("The documented GitHub APIs used here do not report successfully blocked secrets. "
               "Audit events, alerts, and requests overlap and are not added together.")
for col, label, count in zip(
    st.columns(3), ("Bypassed secrets", "Secrets blocked", "Total intercepted"), (bypassed, blocked, total),
):
    col.metric(label, "N/A" if count is None else f"{count:,}")

if simulation:
    if not data.empty:
        show_activity(data, audit=False)
    st.stop()

if days == 90:
    st.caption("Bypass requests are available for the 7- and 30-day periods only.")
for feed, label in feeds.items():
    if errors[feed]:
        details = "; ".join(f"{org}: {error}" for org, error in errors[feed].items())
        st.caption(f"{label} coverage incomplete — {details}")
    if available[feed]:
        with st.expander(f"{label} · API metadata"):
            st.dataframe([
                {**row, "ts": datetime.fromtimestamp(row["ts"] / 1000, timezone.utc).isoformat()}
                for row in available[feed]
            ], hide_index=True)

st.header("Native GitHub push protection metrics")
st.markdown(
    "GitHub is the authoritative source for **successfully blocked pushes** and "
    "**push protection bypasses**. On your GitHub organization page, follow "
    "**Security and quality → Insights → Secret scanning**."
)
for org in orgs:
    if valid_org(org):
        st.link_button(f"Open {org} on GitHub", f"https://github.com/{org}")
st.markdown(f"[View GitHub's instructions]({HOW_TO}) · [What GitHub measures]({METRICS})")
st.caption("Visibility depends on your GitHub permissions. Set date and repository filters again in GitHub.")

st.page_link("pages/2_Exposure_Inventory.py", label="Exposure Inventory: alerts with bypass")

st.header("Local audit collection coverage")
st.caption(
    "The enterprise label is local only; it does not verify GitHub membership. "
    "Refresh status is organization-wide and does not verify events across the entire selected period, "
    "repository enablement, licensing, or adoption."
)
coverage = audit_coverage(enterprise, orgs)
statuses = {status for status, _ in coverage.values()}
if statuses == {"successful"}:
    st.success("Audit collection: successful latest refresh for every configured organization.")
elif statuses & {"successful", "partial"}:
    st.warning("Audit collection: partial. Some data could not be collected; stored results may be incomplete.")
elif statuses == {"not yet collected"}:
    st.info("Audit collection: unavailable. This scope has not yet been refreshed.")
else:
    st.warning("Audit collection: unavailable. No configured organization has a successful latest refresh.")

st.dataframe([
    {
        "Organization": org,
        "Latest refresh": status.capitalize(),
        "Attempted at (UTC)": datetime.fromtimestamp(ts / 1000, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        if ts is not None else "—",
    }
    for org, (status, ts) in coverage.items()
], hide_index=True)

st.header("Local bypass audit events")
st.caption("Counts reflect records stored locally, not unique secrets or a prevention rate.")
if data.empty:
    if statuses == {"successful"}:
        st.info("No stored bypass audit events match these filters after a successful refresh. This does not prove there were no bypasses.")
    else:
        st.info("No stored bypass audit events match these filters. Collection is incomplete or unavailable; this is not a zero count.")
else:
    if statuses != {"successful"}:
        st.caption("Showing available stored events, which may include earlier refreshes.")
    st.metric("Stored bypass audit events", f"{len(data):,}")
    show_activity(data, audit=True)
