# Validation and SIEM handoff

After installing `requirements.txt`, run `python -m unittest discover -s tests`. The Streamlit smoke tests exercise the dashboard, Secret Scanning and Exposure Inventory with a temporary database and mocked GitHub audit responses. They do not use GitHub credentials. They cover native links with no local data, filters, a successful empty refresh, a failed refresh and partial multi-organization results. Collector tests also cover repeat imports. Without Streamlit installed, the collector tests and a mocked-renderer smoke test of the Secret Scanning page still run.

For a manual check, run Docker Compose and generate simulation in **Secret Scanning**. Confirm that bypassed plus successfully blocked equals total intercepted after changing the repository filter. In an authorized org, switch to **Live GitHub APIs**, select the 30-day period, and refresh. Compare each feed to its own GitHub source: audit events, bypassed alerts, and requests are different units. Confirm that unavailable feeds do not show zero, and that live blocked and intercepted totals remain unavailable. For native metrics, follow an organization link to **Security and quality → Insights → Secret scanning** and reapply the date and repository filters there.

Export JSON or CSV for import into the target SIEM. Keep synthetic data in a separate test index. Alert snapshots must not be summed across imports. Do not upload raw credentials or production metadata to a demo SIEM.

CI builds the container and probes Streamlit health; this is not a browser UI or live enterprise API test.
