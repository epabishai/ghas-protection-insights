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
Set `GITHUB_ENTERPRISE` and comma-separated `GITHUB_ORGS` in `.env` or environment variables. For live mode, set `GH_TOKEN` for Docker or authenticate `gh auth login` locally. Tokens require appropriate organization audit log permissions. The enterprise name labels the data; membership is not independently verified.

## What is measured?
- **Native GitHub metrics:** Open **Secret Scanning** from the dashboard. Use a configured organization's GitHub link, then go to **Security and quality → Insights → Secret scanning** for authoritative successfully blocked pushes and bypass totals. [Visibility depends on your GitHub permissions](https://docs.github.com/en/enterprise-cloud@latest/code-security/concepts/secret-security/push-protection-metrics), and local date and repository filters are not sent to GitHub. See [GitHub's navigation instructions](https://docs.github.com/en/enterprise-cloud@latest/code-security/how-tos/view-and-interpret-data/analyze-organization-data/viewing-metrics-for-secret-scanning-push-protection).
- **Local GitHub audit:** **Secret Scanning** shows configured organizations, the selected reporting period and repositories, and each organization's latest audit refresh status. The period and repository filters apply to stored records, not to refresh coverage. Successful, partial, failed and not-yet-refreshed scopes describe audit collection, not repository enablement, licensing or adoption. A successful refresh with no matching records does not prove there were no bypasses.
- **Bypass events, not secrets:** Local trends, repositories and reasons come from [`secret_scanning_push_protection.bypass`](https://docs.github.com/en/enterprise-cloud@latest/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/audit-log-events-for-your-organization#secret_scanning_push_protection) audit events. Missing reasons are shown as unknown, and repeat imports can fill a missing reason without counting the event again. Events are stored as metadata in `data/security.db`; raw secrets are not stored.
- **Live GitHub APIs:** In **Secret Scanning**, select **Refresh GitHub data** to collect audit events, [bypassed alert metadata](https://docs.github.com/en/enterprise-cloud@latest/rest/secret-scanning/secret-scanning#list-secret-scanning-alerts-for-an-organization), and [delegated bypass requests](https://docs.github.com/en/enterprise-cloud@latest/rest/secret-scanning/delegated-bypass#list-bypass-requests-for-secret-scanning-for-an-org). The latter two are session snapshots; refresh again after changing the reporting period. The alert feed needs secret scanning alert read access and requests need delegated bypass enabled with reviewer access. Requests are available locally for the 7- and 30-day views. The response time averages the time from request creation to the first recorded approval or denial.
- **Different units:** Bypassed alerts, audit events, and bypass requests can refer to the same activity. They are never added together. The APIs used in this demo do not provide the native successful-block count, so live **Secrets blocked** and **Total intercepted** show **N/A**, not zero. The separate **Exposure Inventory** page still shows an alert snapshot.
- **Simulation:** In **Secret Scanning**, select **Simulation** and **Generate simulation** to show bypassed secrets, successfully blocked secrets, and their sum in the overview. The executive dashboard also shows simulated prevention percentages. These are not measured GitHub outcomes.

## Caveats and next steps
This is a demo, not a production SIEM. No user login, encrypted data-at-rest, SIEM forwarding, automated polling, or local ingestion of GitHub's native push protection metrics. Apply retention and access controls before handling production metadata.
