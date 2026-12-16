# Validation and SIEM handoff

After installing `requirements.txt`, run `python -m unittest discover -s tests`. The Streamlit smoke tests exercise the dashboard, Secret Scanning and Exposure Inventory with a temporary database and mocked GitHub audit responses. They do not use GitHub credentials. They cover native links with no local data, filters, a successful empty refresh, a failed refresh and partial multi-organization results. Collector tests also cover repeat imports. Without Streamlit installed, the collector tests and a mocked-renderer smoke test of the Secret Scanning page still run.

For a manual check, run Docker Compose and generate simulation. Confirm that the dashboard shows prevention metrics only for synthetic data. From **Secret Scanning**, follow an organization link to **Security and quality → Insights → Secret scanning**. GitHub permissions determine visibility; select the date and repository filters again in GitHub. Only in an authorized org, refresh audit events and Exposure Inventory using their respective permissions. Check each source against its own scope and unit: native totals, local audit events, and alert snapshots need not match.

Export JSON or CSV for import into the target SIEM. Keep synthetic data in a separate test index. Alert snapshots must not be summed across imports. Do not upload raw credentials or production metadata to a demo SIEM.

CI builds the container and probes Streamlit health; this is not a browser UI or live enterprise API test.
