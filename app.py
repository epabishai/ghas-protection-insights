"""Streamlit executive dashboard for GitHub Secret Protection."""
import streamlit as st

from core import AUDIT_SOURCE, simulate
from dashboard import (
    audit_status, filter_repositories, load_events, refresh_audit, reporting_scope, show_activity,
)

st.set_page_config(page_title="GHAS Protection Insights", page_icon="🛡️", layout="wide")
st.title("🛡️ GHAS Protection Insights")
st.caption("Executive security intelligence | GitHub Secret Protection")
st.page_link("pages/1_Secret_Scanning.py", label="Secret Scanning: push protection overview")

enterprise, orgs, days = reporting_scope("dashboard")
source_label = st.sidebar.radio("Data source", ["Simulation", "Live GitHub audit"])
source = "simulation" if source_label == "Simulation" else AUDIT_SOURCE

if not enterprise or not orgs:
    st.warning("Enter an enterprise and at least one organization.")
    st.stop()

if st.sidebar.button("Generate simulation", disabled=source != "simulation"):
    for org in orgs:
        simulate(enterprise, org)
    st.sidebar.success("Synthetic events generated.")

if st.sidebar.button("Collect bypass events", disabled=source == "simulation"):
    refresh_audit(enterprise)

if source != "simulation":
    level, message, _ = audit_status(enterprise)
    getattr(st, level)(message)

data, _ = filter_repositories(
    load_events(enterprise, orgs, days, source), enterprise, orgs, days, view="dashboard",
)
if data.empty:
    st.info("No events for the current scope. Generate simulation or collect live bypass events.")
    st.stop()

if source == "simulation":
    st.warning("SIMULATION — synthetic data only; not measured GitHub outcomes.")
else:
    st.info(
        "LIVE AUDIT — enterprise audit log bypass event counts only. All push-protection "
        "detections, successfully blocked secrets, and prevention rate are unavailable from "
        "these APIs; see Secret Scanning for GitHub's native metrics."
    )

blocked = int((data["kind"] == "blocked").sum())
bypassed = int((data["kind"] == "bypass").sum())
total = blocked + bypassed
simulated = source == "simulation"
kpis = [
    ("Secrets intercepted", f"{total:,}" if simulated else "Unavailable"),
    ("Secrets blocked", f"{blocked:,}" if simulated else "Unavailable"),
    ("Simulated bypasses" if simulated else "Bypass audit events", f"{bypassed:,}"),
    ("Prevention rate",
     f"{100 * blocked / total:.1f}%" if simulated and total else "Unavailable" if not simulated else "N/A"),
]
for column, (label, value) in zip(st.columns(4), kpis):
    column.metric(label, value)

data = show_activity(data, audit=not simulated)
st.subheader("Security event explorer")
st.dataframe(data, use_container_width=True)
st.download_button("Export CSV", data.to_csv(index=False), "ghas-events.csv", "text/csv")
st.download_button(
    "Export JSON", data.drop(columns="date").to_json(orient="records"),
    "ghas-events.json", "application/json",
)
