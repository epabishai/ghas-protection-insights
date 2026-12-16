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
- **Exposure Inventory:** A separate alert snapshot shows alerts with bypass, not bypass audit events or native totals. Do not add these counts together.
- **Simulation:** Synthetic blocked and bypassed outcomes and prevention percentages appear only on the dashboard in simulation mode; they are not measured GitHub outcomes.

## Caveats and next steps
This is a demo, not a production SIEM. No user login, encrypted data-at-rest, SIEM forwarding, complete alert inventory, delegated bypass API, automated polling, or local ingestion of GitHub's native push protection metrics. Apply retention and access controls before handling production metadata.
