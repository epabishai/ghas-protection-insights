# GHAS Protection Insights

A portable, SQLite-backed Streamlit dashboard for GitHub Secret Protection telemetry and executive reporting. Supports multiple organization names and isolated simulated/live views.

## Quick start

### Local Python
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py --server.address=127.0.0.1
```
Visit http://localhost:8501, select **Simulation**, then **Generate simulation**.

### Docker
```bash
cp .env.example .env
docker compose up --build
```
Visit http://localhost:8501.

## Configuration
Set `GITHUB_ENTERPRISE` to your GitHub enterprise slug and comma-separated `GITHUB_ORGS` in `.env` or environment variables. For live mode, set `GH_TOKEN` for Docker or authenticate `gh auth login` locally. The two live APIs have independent permissions:

- **Enterprise Audit Log API** (bypass activity): an enterprise owner and a personal access token (classic) with `read:audit_log`. There is no organization audit-log fallback; if access is missing, bypass activity shows as unavailable.
- **Secret Scanning Alerts API** (alert inventory and bypassed alerts): an enterprise member with `repo` or `security_events`. Alerts are returned only for organizations where you are an owner or security manager, and only for default secret patterns.

### Troubleshoot bypass collection in Docker

Run these checks from the same Compose project as the running dashboard. Replace `ENTERPRISE` with the enterprise slug shown in the sidebar, not its display name or URL.

```bash
docker compose exec -T dashboard gh --version
docker compose exec -T dashboard sh -c 'test -n "$GH_TOKEN"'
docker compose exec -T dashboard gh api --hostname github.com --method GET --silent /enterprises/ENTERPRISE/audit-log -F per_page=1
```

The token check is silent: exit `0` means a nonempty value reaches the container. Host `gh auth login` does not authenticate the container. If you update `GH_TOKEN`, run `docker compose up -d --force-recreate dashboard` from the same project to apply it without removing the data volume. Do not print or share the token.

An HTTP `401` points to authentication. For `403`, check enterprise owner access, the `read:audit_log` scope, SAML SSO authorization and any reported rate limit; `404` can mean a wrong enterprise slug or missing visibility. See the [enterprise audit-log API](https://docs.github.com/en/enterprise-cloud@latest/rest/enterprise-admin/audit-log#get-the-audit-log-for-an-enterprise).

If the endpoint probe succeeds, repeat it with `-f 'phrase=action:secret_scanning_push_protection.bypass'`, then retry **Collect bypass events**. The probe suppresses the response body. If collection reports an unsupported `--slurp` flag, update `gh` in the dashboard image. A successful collection with no new events is not an error and does not prove that no bypasses occurred.

## What is measured?
- **All push-protection detections:** **Secret Scanning** shows the count and list as **Unavailable**. Neither the Secret Scanning Alerts API nor the Enterprise Audit Log API returns a complete record of detections; pushes that were blocked and never bypassed are not included. Use a configured organization's GitHub link, then go to **Security and quality → Insights → Secret scanning** for GitHub's successfully blocked pushes and bypass totals. [Visibility depends on your GitHub permissions](https://docs.github.com/en/enterprise-cloud@latest/code-security/concepts/secret-security/push-protection-metrics), and local date and repository filters are not sent to GitHub. See [GitHub's navigation instructions](https://docs.github.com/en/enterprise-cloud@latest/code-security/how-tos/view-and-interpret-data/analyze-organization-data/viewing-metrics-for-secret-scanning-push-protection). The dashboard never infers a detection total, prevention rate or bypass percentage in live mode.
- **Bypassed alerts:** **Secret Scanning** counts and lists open and resolved [secret scanning alerts](https://docs.github.com/en/enterprise-cloud@latest/rest/secret-scanning/secret-scanning#list-secret-scanning-alerts-for-an-enterprise) with `push_protection_bypassed`, dated by `push_protection_bypassed_at` within the reporting period. Bypassed alerts without a bypass date are excluded from that count and disclosed. **Refresh GitHub data** stores an enterprise-scope alert snapshot.
- **Exposure Inventory:** Shows the current state of alerts from an enterprise, organization or repository snapshot: open, resolved, open with active validity, and an overlapping **Alerts with a push protection bypass** count, with state and bypass filters. Counts describe the latest snapshot, not state on past dates. A failed refresh keeps the previous snapshot.
- **Bypass activity:** Trends, repositories, reasons and the event list come from [`secret_scanning_push_protection.bypass`](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/audit-log-events-for-your-enterprise#secret_scanning_push_protection) events in the enterprise audit log, requested for the last 90 days and bounded locally in UTC. Counts are events, not alerts or unique secrets. Events without an organization are skipped and mark the refresh partial. The page shows the latest attempt, last success and requested window. The audit log retains events for [180 days](https://docs.github.com/en/enterprise-cloud@latest/admin/concepts/security-and-compliance/audit-log-for-an-enterprise). Events are stored as metadata in `data/security.db`; raw secrets are not stored. Events collected by earlier versions from organization audit logs remain stored but are not displayed.
- **Delegated bypass requests:** In the 7- and 30-day views, **Refresh GitHub data** also collects [delegated bypass requests](https://docs.github.com/en/enterprise-cloud@latest/rest/secret-scanning/delegated-bypass#list-bypass-requests-for-secret-scanning-for-an-org) per organization as a session snapshot. Requests need delegated bypass enabled with reviewer access. The response time averages the time from request creation to the first recorded approval or denial. An approved request is not a bypass event.
- **Different units:** Bypassed alerts, audit events and bypass requests can refer to the same activity. They are never added together.
- **Simulation:** In **Secret Scanning**, select **Simulation** and **Generate simulation** to show bypassed secrets, successfully blocked secrets, and their sum in the overview. The executive dashboard also shows simulated prevention percentages. These are not measured GitHub outcomes.

## Caveats and next steps
This is a demo, not a production SIEM. No user login, encrypted data-at-rest, SIEM forwarding, automated polling, or local ingestion of GitHub's native push protection metrics. Apply retention and access controls before handling production metadata.
