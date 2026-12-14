# Import a Sentinel export into TRIAS

TRIAS can load real incidents from Microsoft Sentinel into the SOC page. You export a file from Sentinel yourself, then choose it on the SOC page. This page explains exactly what to export and how the import behaves.

## Privacy first

- The import runs entirely in your browser. The file is read with the browser's FileReader, and nothing is uploaded anywhere.
- Imported alerts are saved in your browser's local storage under the existing SOC key (`trias_soc_data`). They are not sent to any server and no other browser or device sees them.
- This repository and the live site are public. **Never commit a real export.** Keep real files in a folder called `sentinel-exports/` on your own machine. Git ignores that folder, and also ignores any CSV or JSON file with `sentinel-export` in its name, apart from the simulated sample.
- The only file in the repo is a simulated sample with fictional data: [sentinel-sample/sample-sentinel-export.csv](sentinel-sample/sample-sentinel-export.csv).

## What to export

Export the result of a KQL query from the Logs blade of your Sentinel workspace as a CSV file. This is the supported path, because you control the exact columns.

1. In the Azure portal, open your Microsoft Sentinel workspace and choose **Logs**. (In the Defender portal, open Investigation and response, then Hunting, and use the Sentinel Logs page. Menu names can differ a little between portal versions.)
2. Paste the query below and run it. Check that rows come back and the column names match the list further down.
3. Use the **Export** menu above the results and choose the CSV option that includes all columns.
4. Save the file in your `sentinel-exports/` folder, for example `sentinel-exports/incidents-2026-12.csv`.

The importer also accepts a JSON file: either a list of objects with the same column names, or the table format the Log Analytics API returns. CSV is simpler and is what to use.

The Incidents blade has its own Export button. Its column names vary by portal version and it does not include MITRE tactics or entities, so use it only if it contains the five required columns. The importer matches headers by name, ignores case and spaces, and tells you which required columns are missing.

## The KQL query

```kusto
// TRIAS import query. One row per incident, latest state of each incident.
// Change lookback to widen or narrow the window. Keep the export under 2000 rows.
let lookback = 30d;
let alertDetail = SecurityAlert
    | where TimeGenerated > ago(lookback + 14d)
    | summarize arg_max(TimeGenerated, *) by SystemAlertId
    | project SystemAlertId, ProductName, CompromisedEntity, Tactics, Techniques;
SecurityIncident
| where CreatedTime > ago(lookback)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| extend AlertIds = iff(isempty(AlertIds), dynamic([""]), AlertIds)
| mv-expand AlertId = AlertIds to typeof(string)
| join kind=leftouter alertDetail on $left.AlertId == $right.SystemAlertId
| summarize
    Title = take_any(Title),
    Severity = take_any(Severity),
    Status = take_any(Status),
    Classification = take_any(Classification),
    CreatedTime = take_any(CreatedTime),
    FirstModifiedTime = take_any(FirstModifiedTime),
    ProviderName = take_any(ProviderName),
    ProductNames = strcat_array(make_set(ProductName), ";"),
    CompromisedEntity = strcat_array(make_set(CompromisedEntity, 5), ";"),
    Tactics = strcat_array(make_set(Tactics), ","),
    Techniques = strcat_array(make_set(Techniques), ",")
    by IncidentNumber
| project IncidentNumber, Title, Severity, Status, Classification, CreatedTime, FirstModifiedTime, ProviderName, ProductNames, CompromisedEntity, Tactics, Techniques
| order by CreatedTime desc
```

The query needs the SecurityIncident and SecurityAlert tables, which exist once Sentinel incident creation is on for your workspace. If a column name is rejected, your workspace schema differs slightly. Remove that column from the `summarize` and `project` lines. Only the five required columns matter, and the importer fills the rest with blanks.

## Columns the importer expects

| Column | Required | What it becomes in TRIAS |
| --- | --- | --- |
| `IncidentNumber` | Yes | Alert id `SEN-<number>`. Importing the same incident again updates it instead of duplicating it |
| `Title` | Yes | Alert title |
| `Severity` | Yes | Severity. High, Medium, Low and Informational map directly. Anything else is set to Medium and counted in the import summary |
| `Status` | Yes | Status, see the table below |
| `CreatedTime` | Yes | Alert time. Accepts ISO 8601 such as `2026-12-01T08:15:00.1234567Z` |
| `Classification` | No | Decides the closed status and the verdict for closed incidents |
| `FirstModifiedTime` | No | Used as the first triage time, so mean time to triage works. Ignored for New incidents |
| `ProviderName` | No | Source label. When it is Azure Sentinel, the first product in `ProductNames` is used instead |
| `ProductNames` | No | Source label, for example Microsoft Defender for Endpoint |
| `CompromisedEntity` | No | Affected host or user. The first entry is used when there are several |
| `Tactics` | No | MITRE tactics. Sentinel spellings such as `InitialAccess` are matched to the 14 tactics on the MITRE Coverage tab. The first is the main tactic, and every tactic is counted in coverage |
| `Techniques` | No | MITRE technique ids such as `T1110` or `T1059.001`. The first one is shown. A name is added when the technique is in TRIAS's technique list |

Column order does not matter, and extra columns are ignored.

### Status mapping

| Sentinel | TRIAS |
| --- | --- |
| New | New |
| Active | Investigating |
| Closed with TruePositive | Closed: True positive |
| Closed with BenignPositive | Closed: True positive |
| Closed with FalsePositive | Closed: False positive |
| Closed with Undetermined or blank | Closed: False positive, and the import summary tells you how many |

TRIAS has no separate status for undetermined closures, so those count against the true positive rate until you classify them in Sentinel. Incident owners are not imported, so no real names or email addresses enter the TRIAS queue.

## How to import

1. Sign in to TRIAS and open the SOC page.
2. Choose **Import Sentinel export** in the Alert queue header and pick your file.
3. TRIAS checks the file and shows a summary, or lists the missing required columns by name. Nothing is saved yet.
4. Choose **Import N alerts** to save them.

What the import does to the queue:

- Sample alerts are replaced, except sample alerts you already escalated, which stay so the IR and GRC pages still link to them.
- Alerts you added by hand stay.
- Re importing the same incident refreshes its title, severity, status and times from the file. The analyst, triage notes, verdict, linked risk and an Escalated status you set in TRIAS are kept.
- Rows without a title, incident number or valid date are skipped, and the summary says how many.
- Files over 4 MB or 2000 rows are refused. Shorten `lookback` in the query.
- The dashboard cards and the sidebar open alert count update from the imported queue, because the import saves through the same shared store as the rest of the SOC page.

## Back to sample data

Choose **Reset demo data** on the SOC page to restore the sample queue. It also removes the imported alerts and any SOC escalations. **Reset demo data** under Demo Settings on the dashboard clears all TRIAS demo data in the browser.

## Check the parser

```bash
node tests/sentinel-import.test.js
```

The check loads the simulated sample, confirms every field maps to the TRIAS alert model, confirms missing columns are reported by name, and covers the CSV and JSON edge cases. It needs only Node and reads no real data.
