# vmray-sekoia

VMRay integration for Sekoia.io: a Sekoia automation module and the playbooks that use it. A playbook gets a file into the run's storage (fetched from SentinelOne), VMRay detonates it, the full VMRay report is posted on the alert as a comment with screenshots, and the indicators found are pushed to a Sekoia IOC collection.

## Layout

| Path | Contents |
|---|---|
| [`VMRay1/`](VMRay1/) | The automation module. [`VMRay1/CONFIGURE.md`](VMRay1/CONFIGURE.md) covers setup; [`VMRay1/README.md`](VMRay1/README.md) covers the actions, the playbooks, the comment layout, known limitations and development. |
| [`VMRay1/CHANGELOG.md`](VMRay1/CHANGELOG.md) | Release history. |
| [`Test/`](Test/) | A second, separate integration, "Test", with one action, Download File, that saves a file (for example a zip) from a URL in the playbook run's storage so every VMRay action can be tried on it. [`Test/CONFIGURE.md`](Test/CONFIGURE.md) covers setup. |
| [`playbooks/templates/`](playbooks/templates/) | The playbooks that use the module, listed in `playbooks.json`. |

## Playbooks

| File | What it is |
|---|---|
| `playbooks/templates/test_download_and_scan_archive.json` | "Test: Download and scan an archive (all VMRay actions)" — Manual trigger. The Test integration downloads a nested zip with several child files and every VMRay action runs on it. |
| `playbooks/templates/vmray_report_on_demand.json` | "VMRay: Report on demand (Hash + URL)" — Manual trigger. Reads the file hashes and the http(s) URL of the alert's first event: the hashes are looked up in VMRay (no quota) and the URL is submitted (Get Submission Result waits for it), then each report is posted on the alert with its screenshots and the IOCs are pushed. Both in one playbook. |
| `playbooks/templates/vmray_scan_url.json` | "VMRay: Scan URL" — Manual trigger. Scans a URL (the EICAR test file by default); needs no EDR. |
| `playbooks/templates/vmray_sentinelone_manual_tmp.json` | "VMRay: Manual - Scan SentinelOne file (TMP test)" — Manual trigger; same steps, run by an analyst on an alert. For testing. |
| `playbooks/templates/vmray_sentinelone_demo.json` | "VMRay: Alert Created - Scan SentinelOne file" — Alert Created trigger. SentinelOne fetches the threat's file from the endpoint, VMRay analyses it (Get Submission Result waits for the analysis), and the report and the suspicious child samples are posted on the alert. Carries this tenant's trigger and SentinelOne account IDs. |

Select your VMRay account on the VMRay nodes and set a real `ioc_collection_id` after importing either one.
