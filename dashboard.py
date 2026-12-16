"""Shared reporting scope and event displays for the Streamlit dashboards."""
import os
import time

import pandas as pd
import plotly.express as px
import streamlit as st

from core import AuditCollectionError, collect, connect, valid_org


def reporting_scope(view):
    saved = st.session_state.get("reporting_scope", {})
    periods = [7, 30, 90]
    values = {
        "enterprise": saved.get("enterprise", os.getenv("GITHUB_ENTERPRISE", "demo-enterprise")),
        "org_value": saved.get("org_value", os.getenv("GITHUB_ORGS", "demo-org")),
        "days": saved.get("days") if saved.get("days") in periods else 30,
    }
    # Adopt the shared scope when another page changed it last.
    adopt = saved.get("view") != view
    for field, value in values.items():
        key = f"{view}_reporting_{field}"
        if adopt or key not in st.session_state:
            st.session_state[key] = value
    if st.session_state[f"{view}_reporting_days"] not in periods:
        st.session_state[f"{view}_reporting_days"] = values["days"]
    enterprise = st.sidebar.text_input(
        "Enterprise", key=f"{view}_reporting_enterprise",
    ).strip()
    org_value = st.sidebar.text_input(
        "Organizations (comma-separated)", key=f"{view}_reporting_org_value",
    )
    orgs = list(dict.fromkeys(v.strip() for v in org_value.split(",") if v.strip()))
    # A non-None index keeps the selectbox required (not clearable).
    days = st.sidebar.selectbox(
        "Reporting period", periods, index=0, key=f"{view}_reporting_days",
    )
    st.session_state["reporting_scope"] = {
        "enterprise": enterprise, "org_value": org_value, "days": days, "view": view,
    }
    return enterprise, orgs, days


def load_events(enterprise, orgs, days, source):
    with connect() as db:
        data = pd.read_sql_query(
            """SELECT * FROM events
               WHERE enterprise=? AND source=? AND ts>=?""",
            db,
            params=(enterprise, source, int(time.time() * 1000) - days * 86400000),
        )
    return data[data["org"].isin(orgs)]


def filter_repositories(data, enterprise, orgs, days, *, view, extra_repos=()):
    scope = (enterprise, tuple(orgs), days)
    saved_scope, saved_repos, writer = st.session_state.get("reporting_repos", (None, [], None))
    previous = saved_repos if saved_scope == scope else []
    options = sorted(set(data["repo"].dropna()) | set(previous) | set(extra_repos))
    key = f"{view}_repo_filter"
    # Older Streamlit releases reset multiselects when their options change.
    if (writer != view or key not in st.session_state
            or st.session_state.get(f"{view}_repo_options") != (scope, options)):
        st.session_state[key] = previous
    st.session_state[f"{view}_repo_options"] = (scope, options)
    selected = st.sidebar.multiselect("Repositories", options, key=key)
    st.session_state["reporting_repos"] = (scope, selected, view)
    return (data[data["repo"].isin(selected)] if selected else data), selected


def refresh_audit(enterprise, orgs):
    imported, failures = 0, []
    for index, org in enumerate(orgs, start=1):
        try:
            imported += collect(enterprise, org)
        except AuditCollectionError as exc:
            label = f"`{org}`" if valid_org(org) else f"Organization #{index}"
            failures.append(f"- {label}: {exc}")
    if failures:
        st.sidebar.error(
            f"GitHub collection failed for {len(failures)} of {len(orgs)} organizations.\n\n"
            + "\n".join(failures)
        )
    if len(failures) < len(orgs):
        st.sidebar.info(f"Imported {imported:,} new bypass audit events.")


def audit_coverage(enterprise, orgs):
    with connect() as db:
        refreshes = {
            org: (status, timestamp)
            for org, status, timestamp in db.execute(
                "SELECT org, status, refreshed_at FROM audit_refreshes WHERE enterprise=?",
                (enterprise,),
            )
        }
    return {org: refreshes.get(org, ("not yet collected", None)) for org in orgs}


def show_activity(data, *, audit):
    chart_data = data.assign(date=pd.to_datetime(data["ts"], unit="ms", utc=True).dt.date)
    trend = chart_data.groupby(["date", "kind"]).size().reset_index(name="count")
    title = "Bypass audit events by day (UTC)" if audit else "Simulated secret protection activity"
    st.plotly_chart(
        px.bar(trend, x="date", y="count", color="kind", title=title),
        use_container_width=True,
    )
    bypass_data = chart_data[chart_data["kind"] == "bypass"]
    left, right = st.columns(2)
    with left:
        repos = bypass_data["repo"].fillna("unknown")
        if audit:
            repos = repos.where(
                repos.str.contains("/", regex=False) | repos.eq("unknown"),
                bypass_data["org"] + "/" + repos,
            )
        by_repo = repos.value_counts().rename_axis("repo").reset_index(name="count")
        st.plotly_chart(
            px.bar(by_repo, x="repo", y="count", title="Bypass activity by repository"),
            use_container_width=True,
        )
    with right:
        reasons = (
            bypass_data["reason"].replace(r"^\s*$", None, regex=True).fillna("unknown")
            .value_counts().rename_axis("reason").reset_index(name="count")
        )
        st.plotly_chart(
            px.pie(reasons, names="reason", values="count", title="Bypass reasons"),
            use_container_width=True,
        )
    return chart_data
