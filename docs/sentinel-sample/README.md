# Simulated Sentinel export

`sample-sentinel-export.csv` is **SIMULATED**. Every row is fictional. It contains no real incident, no real user, no real host and no real address.

- Users and hosts use the reserved `.example` domain.
- IP addresses come from the documentation ranges 203.0.113.0/24 and 198.51.100.0/24.
- The columns match the KQL query in [../sentinel-import.md](../sentinel-import.md), so the file shows exactly what a real export looks like.

Use it to try the importer on the SOC page, or to run the parser check:

```bash
node tests/sentinel-import.test.js
```

Do not put a real export in this folder. Real exports belong in `sentinel-exports/` on your own machine, which Git ignores.
