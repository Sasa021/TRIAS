# TRIAS

TRIAS is a static HTML, CSS, and JavaScript security operations demo. It is a portfolio piece that puts a dashboard, a sample SOC queue, a governance risk and compliance workspace, and a six phase incident response checklist in one browser. Notes, risks, alerts, and checklist state stay in that browser. There is no build step and no backend.

**Live demo:** https://sasa021.github.io/TRIAS/

Open the login page, choose Register, and create your own analyst account to look around.

## How to run locally

From the repository root, start a local web server:

```bash
python3 -m http.server 8080
```

Open http://127.0.0.1:8080/index.html

Use a local server rather than a `file://` address. Passphrase hashing uses the Web Crypto API, which browsers only expose in a secure context such as `http://localhost` or `http://127.0.0.1`.

## Accounts

Demo only, no real authentication. Data stays in your browser.

There is no shared demo login. Open the login page, choose Register, and create your own analyst account. It is stored in `localStorage` under the `pele_accounts` key in your browser only. The passphrase is kept as a SHA-256 hash with a per account salt, not the passphrase itself. Accounts saved by older builds that still have a plaintext `pwd` field are hashed the next time the login page loads. Reset passphrase lets you set a new passphrase for an account stored in the same browser.

A session flag in `sessionStorage` (`trias_session`) is set after sign in. `dashboard.html`, `soc.html`, `ir.html`, and `grc.html` send you back to `index.html` when that flag is missing. Log out clears the flag and leaves notes and other saved demo data in place.

Remember device stores the analyst ID in `pele_remembered`. It does not store the passphrase and it does not skip the login check.

SSO and the 2FA key screen are simulations. They do not contact an identity provider and they do not check a real authenticator.

## Screenshots

| Login | Dashboard |
| --- | --- |
| ![TRIAS login page](docs/screenshots/login.png) | ![TRIAS dashboard](docs/screenshots/dashboard.png) |

| SOC Analysis | GRC Compliance | Incident Response |
| --- | --- | --- |
| ![SOC analysis page](docs/screenshots/soc.png) | ![GRC compliance page](docs/screenshots/grc.png) | ![Incident response page](docs/screenshots/ir.png) |

## Pages

| Page | What it shows |
| --- | --- |
| `index.html` | Login, account request, simulated SSO, simulated 2FA, passphrase reset |
| `dashboard.html` | Alert summary, GRC summary, the shared incident response checklist, and Demo Settings with a Reset demo data button. The Statistics and Settings sidebar items jump to the charts and to Demo Settings |
| `soc.html` | Sample SIEM style alert queue in three tabs (Alert Queue, Triage, MITRE Coverage), an Import Sentinel export control, a SOC Sections group in the sidebar, and a notes board. Deep links: `#queue`, `#triage`, `#mitre` and `#alert-<id>` |
| `grc.html` | Risk register, controls, audits, incident log, and a notes board |
| `ir.html` | Six phase incident response checklist, escalations from SOC, and a notes board |

`soc.html` is a demo queue. It does not connect to Microsoft Sentinel, Defender, or Entra ID. Those names are labels on sample alerts, unless you import an export file you downloaded yourself (see below).

## Import a Sentinel export

The SOC page can load real incidents from a Microsoft Sentinel export. Run the KQL query in [docs/sentinel-import.md](docs/sentinel-import.md), export the result as CSV, then choose **Import Sentinel export** on the SOC page. The file is read in your browser with FileReader and is saved only in that browser's local storage. It is never uploaded, and the repository must never contain a real export. Git ignores a local `sentinel-exports/` folder for your own files. **Reset demo data** on the SOC page brings the sample queue back.

A simulated sample file with fictional data is in [docs/sentinel-sample/](docs/sentinel-sample/). To check the parser against it, run `node tests/sentinel-import.test.js`.

## What the demo stores

| Key | Used for |
| --- | --- |
| `pele_accounts` | Analyst accounts (salt and SHA-256 hash) |
| `pele_remembered` | Analyst ID when Remember device is checked |
| `trias_session` | Session flag in `sessionStorage` |
| `pele_ir_checklist` | Shared six phase checklist for the dashboard and `ir.html` |
| `pele_ir_notes` | Incident response notes |
| `trias_grc_data` | GRC risks, controls, audits, and incidents |
| `trias_grc_dashboard` | Compliance summary read by the dashboard |
| `trias_grc_notes` | GRC notes |
| `trias_soc_data` | SOC alert queue, including triage notes, verdicts, and linked risk ids. Imported Sentinel alerts are stored here too, with ids that start with `SEN-` |
| `trias_soc_notes` | SOC notes board |
| `trias_soc_dashboard` | Open alerts, critical and high open, mean time to triage, true positive rate, and the five newest open alerts |
| `trias_soc_escalations` | Alerts escalated from SOC to incident response, with a response status (open, investigating or resolved) |

All pages read and write these keys through one shared layer, `assets/trias-store.js`. It gives every page `get`, `set` and `subscribe` helpers over the existing keys, so saved data and key names are unchanged. A change reaches other open tabs through the `storage` event and a `BroadcastChannel`, and reaches other code in the same tab through `subscribe`. A write that does not change the stored value is skipped, which stops update loops. Missing, cleared or corrupted values fall back to defaults instead of breaking a page. There is no polling for data. The only timers left refresh the relative times ("5m ago") on the notes boards.

Checklist checks use the same phase and item indexes on the dashboard and the incident response page, and a tick on one shows on the other straight away. The dashboard reads `trias_grc_data` for the risk list and framework bars, `trias_grc_dashboard` for the compliance figure, and `trias_soc_dashboard` for the alert count, mean time to triage, and alert queue. Until that last key exists, those dashboard fields stay on the built in sample figures. The sidebar shows the number of open SOC alerts and unresolved escalations on every page.

Escalating an alert sets its status to Escalated, appends a record to `trias_soc_escalations`, and adds an incident to `trias_grc_data.incidents` when that object is already saved. The incident uses the existing GRC shape (`id`, `title`, `sev`, `type`, `reg`, `owner`, `status`, `ts`) plus `socAlertId`. If the GRC object is not saved yet, `grc.html` copies the escalation into the incident log the next time that page loads. `ir.html` lists the same escalations under Escalated from SOC, with a link back to the alert and a status selector. The status is shared by the escalation record, the linked GRC incident and the SOC alert, so a change in IR or GRC shows in the Triage tab and the queue of the SOC page without a refresh. Deleting a linked incident in GRC keeps the escalation but stops GRC from creating the incident again. An alert can also store a `riskId` chosen from `trias_grc_data.risks`. Reset demo data on the SOC page restores the sample queue and removes those SOC escalations from IR and GRC. It does not remove other GRC incidents. Reset demo data under Demo Settings on the dashboard clears every SOC, GRC and incident response key listed above, so each page starts again from its sample data. Analyst accounts, the remembered analyst ID and the session are kept.

## What this demo does not do

- It does not connect to a SIEM, a ticketing system, or an identity provider.
- It does not ingest live alerts or telemetry. Importing an export file is a manual, one off load, not a live feed.
- It does not perform real authentication, SSO, or two factor verification.
- The threat chart and alert volume chart on the dashboard stay sample figures.
- The alert count, mean time to triage, and alert queue on the dashboard are sample figures until `soc.html` has been opened in this browser. After that they follow `trias_soc_dashboard`.
- SOC, IR, and GRC records stay in this browser. Live sync works between tabs and windows of the same browser profile on one device. It does not sync between different browsers, devices or users. Escalating an alert does not open a ticket anywhere else.

The screens mention ISO 27001, NIST, POPIA, and CIS Controls as labels on sample compliance content. TRIAS does not assess or certify against those standards.

The layout adapts to tablets and phones: below 900 pixels wide the sidebar moves above the content and the columns stack.

## Roadmap

- Real telemetry loaded from Sentinel exports: the importer, query and docs are built and tested on simulated data. Loading a real export from the lab workspace is the remaining step

## License

TRIAS is covered by the Mozilla Public License, version 2.0. The full license text is in the `LICENSE` file. You can obtain a copy of the MPL 2.0 at https://mozilla.org/MPL/2.0/.

## Author

Mosa Mofokeng, cybersecurity analyst, Cape Town. I hold the ISC2 Certified in Cybersecurity (CC) certification and a NEMISA Certificate of Completion for the Microsoft SC-200 Security Operations Analyst Associate course, and I am constantly in pursuit of skills, knowledge, and opportunities. LinkedIn: [linkedin.com/in/mosa-m-159919264](https://www.linkedin.com/in/mosa-m-159919264)
