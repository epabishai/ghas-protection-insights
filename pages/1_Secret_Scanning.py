"""Native GitHub metrics links and local bypass audit collection coverage."""
from datetime import datetime, timezone

import streamlit as st

from core import valid_org
from dashboard import (
    audit_coverage, filter_repositories, load_events, refresh_audit, reporting_scope, show_activity,
)

DOCS = "https://docs.github.com/en/enterprise-cloud@latest/code-security"
HOW_TO = f"{DOCS}/how-tos/view-and-interpret-data/analyze-organization-data/viewing-metrics-for-secret-scanning-push-protection"
METRICS = f"{DOCS}/concepts/secret-security/push-protection-metrics"

st.title("Secret Scanning")
enterprise, orgs, days = reporting_scope("secret_scanning")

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
st.caption(
    "An alert snapshot counts alerts, not bypass audit events or native GitHub totals. "
    "Simulated outcomes on the dashboard are synthetic and are not included here."
)

st.header("Local audit collection coverage")
if not enterprise or not orgs:
    st.warning("Enter a local enterprise label and at least one organization to view audit coverage.")
    st.stop()

if st.sidebar.button("Collect bypass events"):
    refresh_audit(enterprise, orgs)
data, selected = filter_repositories(
    load_events(enterprise, orgs, days, "audit"), enterprise, orgs, days, view="secret_scanning",
)

st.text(f"Configured organizations ({len(orgs)}): {', '.join(orgs)}")
st.text(f"Reporting period: last {days} days (UTC)")
st.text(f"Repositories: {', '.join(selected) if selected else 'All in local scope'}")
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
