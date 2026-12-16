"""Secret scanning alert inventory: open, resolved, and bypassed alerts (current state)."""
import json
import os
from datetime import datetime, timezone

import streamlit as st

from inventory import AlertCollectionError, collect_alerts, load_alerts, snapshot_status

SCOPE_LABELS = {"Enterprise": "enterprise", "Organization": "organization", "Repository": "repository"}
BYPASS_LABELS = {1: "Bypassed", 0: "Not bypassed", None: "Unknown"}

st.title("Secret exposure inventory")
st.caption("Secret Scanning Alerts API snapshot of current alert state; separate from audit bypass events.")
shared = st.session_state.get("reporting_scope", {})
enterprise = st.sidebar.text_input(
    "Enterprise", shared.get("enterprise") or os.getenv("GITHUB_ENTERPRISE", "demo-enterprise"),
).strip()
scope = SCOPE_LABELS[st.sidebar.radio("Alert scope", list(SCOPE_LABELS))]
if scope == "enterprise":
    name = enterprise
elif scope == "organization":
    default_org = (shared.get("org_value") or os.getenv("GITHUB_ORGS", "demo-org")).split(",")[0].strip()
    name = st.sidebar.text_input("Organization", default_org).strip()
else:
    name = st.sidebar.text_input("Repository (owner/name)").strip()
if not enterprise or not name:
    st.warning("Enter the enterprise and the scope to collect.")
    st.stop()

if st.sidebar.button("Refresh live alerts"):
    try:
        st.sidebar.success(f"Stored {collect_alerts(enterprise, scope, name):,} alerts.")
    except AlertCollectionError as exc:
        st.sidebar.error(f"Alert collection failed: {exc}")

snapshot = next(iter(snapshot_status(enterprise, scope, name)), None)
alerts = load_alerts(enterprise, scope, name)
if snapshot is None or snapshot["succeeded_at"] is None:
    st.info("No successful alert snapshot for this scope. Refresh to retrieve one; "
            "absence is not proof of zero exposures.")
    st.stop()
if snapshot["status"] != "successful":
    st.warning(f"Latest refresh {snapshot['status']}; showing the most recent stored snapshot.")

open_card, resolved_card, active_card, bypass_card = st.columns(4)
open_card.metric("Open alerts", f"{sum(a['state'] == 'open' for a in alerts):,}", border=True)
resolved_card.metric("Resolved alerts", f"{sum(a['state'] == 'resolved' for a in alerts):,}", border=True)
active_card.metric("Open, active validity",
                   f"{sum(a['state'] == 'open' and a['validity'] == 'active' for a in alerts):,}", border=True)
bypass_card.metric("Alerts with a push protection bypass", f"{sum(a['bypassed'] == 1 for a in alerts):,}",
                   border=True, help="Overlaps the open and resolved counts; it is not a third state.")
unknown = sum(a["bypassed"] is None for a in alerts)
if unknown:
    st.caption(f"{unknown:,} alerts do not report whether push protection was bypassed.")
st.caption("Default secret patterns only; generic patterns and repositories you cannot access are not returned. "
           "Counts reflect current state as of the snapshot "
           f"({datetime.fromtimestamp(snapshot['succeeded_at'] / 1000, timezone.utc):%Y-%m-%d %H:%M UTC}), "
           "not state on past dates.")

states = st.multiselect("State", ["open", "resolved"], default=["open", "resolved"])
bypass = st.selectbox("Push protection bypass", ["All", *BYPASS_LABELS.values()])
rows = [
    a for a in alerts
    if a["state"] in states and (bypass == "All" or BYPASS_LABELS[a["bypassed"]] == bypass)
]
st.dataframe([
    {"Repository": a["repo"], "Alert": a["number"], "Link": a["html_url"], "Secret type": a["secret_type"],
     "State": a["state"], "Resolution": a["resolution"], "Validity": a["validity"],
     "Bypass": BYPASS_LABELS[a["bypassed"]], "Created at": a["created_at"],
     "Resolved at": a["resolved_at"], "Bypassed at": a["bypassed_at"]}
    for a in rows
], hide_index=True, column_config={"Link": st.column_config.LinkColumn("Link")})
st.download_button("Export alert metadata", json.dumps(rows), "alerts.json", "application/json")
