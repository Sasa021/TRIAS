# TRIAS

TRIAS is a static HTML, CSS, and JavaScript security operations demo. It is a portfolio piece that puts a dashboard, a governance risk and compliance workspace, and a six phase incident response checklist in one browser. Notes, risks, and checklist state stay in that browser. There is no build step and no backend.

## How to run locally

From the repository root, start a local web server:

```bash
python3 -m http.server 8080
```

Open http://127.0.0.1:8080/index.html

Use a local server rather than a `file://` address. Passphrase hashing uses the Web Crypto API, which browsers only expose in a secure context such as `http://localhost` or `http://127.0.0.1`.

## Demo account

Demo only, no real authentication. Data stays in your browser.

- Analyst ID: `analyst@trias.io`
- Passphrase: `Trias@2026!`

The login page shows the same notice. On first visit the demo account is stored in `localStorage` under the existing `pele_accounts` key. The passphrase is a SHA-256 hash with a per account salt, not the passphrase itself. Accounts saved by older builds that still have a plaintext `pwd` field are hashed the next time the login page loads.

A session flag in `sessionStorage` (`trias_session`) is set after sign in. `dashboard.html`, `ir.html`, and `grc.html` send you back to `index.html` when that flag is missing. Log out clears the flag and leaves notes and other saved demo data in place.

Remember device stores the analyst ID in `pele_remembered`. It does not store the passphrase and it does not skip the login check.

SSO and the 2FA key screen are simulations. They do not contact an identity provider and they do not check a real authenticator.

## Pages

| Page | What it shows |
| --- | --- |
| `index.html` | Login, account request, simulated SSO, simulated 2FA, passphrase reset |
| `dashboard.html` | Sample alert queue, GRC summary, and the shared incident response checklist |
| `grc.html` | Risk register, controls, audits, incident log, and a notes board |
| `ir.html` | Six phase incident response checklist and a notes board |

There is no SOC analysis page in this repository. The sidebar item labelled SOC Analysis opens a short coming soon note on the dashboard.

## What the demo stores

| Key | Used for |
| --- | --- |
| `pele_accounts` | Analyst accounts (salt and SHA-256 hash) |
| `pele_remembered` | Analyst ID when Remember device is checked |
| `pele_seeded` | Marks that the demo account has been created |
| `trias_session` | Session flag in `sessionStorage` |
| `pele_ir_checklist` | Shared six phase checklist for the dashboard and `ir.html` |
| `pele_ir_notes` | Incident response notes |
| `trias_grc_data` | GRC risks, controls, audits, and incidents |
| `trias_grc_dashboard` | Compliance summary read by the dashboard |
| `trias_grc_notes` | GRC notes |

Checklist checks use the same phase and item indexes on the dashboard and the incident response page. The dashboard also reads `trias_grc_data` for the risk list and framework bars, reads `trias_grc_dashboard` for the compliance figure, polls every few seconds, and listens for `storage` events from another tab.

## What this demo does not do

- It does not connect to a SIEM, a ticketing system, or an identity provider.
- It does not ingest live alerts or telemetry.
- It does not perform real authentication, SSO, or two factor verification.
- The alert queue, threat chart, and alert volume chart on the dashboard are sample figures.

The screens mention ISO 27001, NIST, POPIA, and CIS Controls as labels on sample compliance content. TRIAS does not assess or certify against those standards.

## Roadmap

- A SOC analysis page
- Real telemetry loaded from Sentinel exports

## License

TRIAS is covered by the Mozilla Public License, version 2.0. The full license text is in the `LICENSE` file. You can obtain a copy of the MPL 2.0 at https://mozilla.org/MPL/2.0/.

## Author

Mosa Mofokeng, cybersecurity analyst, Cape Town. Microsoft Certified Security Operations Analyst (SC-200). LinkedIn: linkedin.com/in/mosa-m-159919264
