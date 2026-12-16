"""Shared reporting scope and event displays for the Streamlit dashboards."""
import os
import time
from datetime import datetime, timezone

import pandas as pd
import plotly.express as px
import streamlit as st

from core import AuditCollectionError, audit_refresh, collect, connect, valid_org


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
    wanted = {org.casefold() for org in orgs}
    return data[data["org"].str.casefold().isin(wanted)]


def repo_matches(repo, org, selected):
    """Match fully qualified names case-insensitively; owner-less (simulated) names match as-is."""
    if not selected:
        return True
    if not isinstance(repo, str):
        return False
    wanted = {value.casefold() for value in selected}
    full = repo if "/" in repo else f"{org}/{repo}"
    return full.casefold() in wanted or ("/" not in repo and repo.casefold() in wanted)


def in_orgs(repo, orgs):
    return isinstance(repo, str) and repo.split("/", 1)[0].casefold() in {o.casefold() for o in orgs}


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
    if not selected:
        return data, selected
    keep = [repo_matches(repo, org, selected) for repo, org in zip(data["repo"], data["org"])]
    return data.loc[keep], selected


def refresh_audit(enterprise):
    """Refresh enterprise bypass events. There is no organization audit-log fallback."""
    try:
        imported = collect(enterprise)
    except AuditCollectionError as exc:
        label = f"`{enterprise}`" if valid_org(enterprise) else "the configured enterprise"
        st.sidebar.error(f"Enterprise audit log collection failed for {label}: {exc}")
        return
    st.sidebar.info(f"Imported {imported:,} new bypass audit events.")


def audit_status(enterprise):
    """Return (level, message, refresh) describing enterprise audit coverage."""
    refresh = audit_refresh(enterprise)
    if refresh is None:
        return "info", "Enterprise audit log: unavailable. This enterprise has not yet been refreshed.", None
    if refresh["status"] == "successful":
        return "success", "Enterprise audit log: successful latest refresh.", refresh
    if refresh["status"] == "partial":
        return ("warning", "Enterprise audit log: partial. Some events could not be interpreted; "
                "stored results may be incomplete.", refresh)
    if refresh["succeeded_at"] is not None:
        return ("warning", "Enterprise audit log: unavailable. The latest refresh failed; showing events "
                "stored by an earlier refresh, which may be stale.", refresh)
    return ("warning", "Enterprise audit log: unavailable. No refresh has succeeded; check enterprise "
            "owner access and the read:audit_log scope.", refresh)


def utc(ms, fmt="%Y-%m-%d %H:%M UTC"):
    return "—" if ms is None else datetime.fromtimestamp(ms / 1000, timezone.utc).strftime(fmt)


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
