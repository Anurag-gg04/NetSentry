# NetSentry 2.0

**Framework-free network-flow monitoring, heuristic detection and SOC investigation.**

NetSentry analyzes previously collected CSV or JSON network-flow records with Java 17 and the JDK HTTP server. It provides a terminal CLI and a browser dashboard, with no Spring, ORM, frontend framework, Node backend, database, live capture or automatic response actions.

> NetSentry is a defensive analysis tool for traffic you are authorized to inspect. An alert describes a suspicious pattern in the supplied flow data. It does not prove compromise, command-and-control activity or data exfiltration.

Upgrade and verification handoff: [`UPGRADE_SUMMARY.md`](UPGRADE_SUMMARY.md).

## Project layout

- Git repository root: this directory.
- Maven project root: [`NetSentry/`](NetSentry/).
- Java sources and tests: `NetSentry/src/main/java` and `NetSentry/src/test/java`.
- Configuration: `NetSentry/config/rules.json` and packaged `src/main/resources/config/rules.json`.
- Bundled synthetic data: `NetSentry/samples/` and `src/main/resources/samples/`, including `beacon-volume-demo.csv` for the two new rules.
- Technical docs: [`NetSentry/docs/`](NetSentry/docs/).

## Quick start

Prerequisites: JDK 17 or newer and Maven 3.9 or newer. The first Maven build needs access to the configured Maven repositories or a populated local dependency cache.

```powershell
cd .\NetSentry
mvn clean verify
java -jar .\target\netsentry.jar web
```

Open `http://127.0.0.1:8080`. The default listener binds to loopback. Press `Ctrl+C` to stop it.

For a different port:

```powershell
java -jar .\target\netsentry.jar web --port 8081
```

The root Dockerfile builds the nested Maven project and runs it on port 8080. Container mode sets `NETSENTRY_HOST=0.0.0.0` and stores state in `/data/netsentry`; configure a long API token before exposing it.

## Capabilities

### Ingestion and analysis

- CSV and JSON flow ingestion with timestamp, canonical IPv4/IPv6 literal, port, protocol and numeric-field validation.
- A 10 MiB file limit and 500,000-row limit.
- Row-level rejection reporting for malformed records.
- A shared `DetectionEngine` for CLI, dashboard uploads and bundled samples.
- Traffic trend, byte totals, unique endpoint counts, host summaries and alert evidence.

### Detection rules

The five original rules remain: Port Scan, Connection Burst, Repeated Failed Connections, Traffic Spike and Host Sweep. Two additional configurable heuristics are included:

- **Periodic Beaconing Pattern:** evaluates inter-arrival timing for a stable source/destination endpoint tuple and reports the interval mean and coefficient of variation.
- **High-Volume Transfer Anomaly:** sums observed bytes for a source/destination pair over a sliding time window and compares the total with an absolute byte threshold.

Each rule can be enabled or disabled and has validated settings and a configurable `CRITICAL`, `HIGH`, `MEDIUM` or `LOW` severity. Dashboard changes are persisted and apply to the next analysis without restarting. The default configuration is in `config/rules.json`; runtime changes are saved outside the project directory.

### SOC investigation

- Alert filtering, evidence and correlation groups.
- Host Intelligence computed from **all accepted flow rows**, including hosts that did not trigger alerts.
- Persistent incidents with assignment, notes, status transitions, resolution details and a timeline.
- Full saved analysis reports and a separate compact history index.
- Comparison of two saved runs, including counts, rule distribution, severity distribution, unique endpoints and duration where available.
- JSON report and alert CSV exports.

## Detection defaults

| Rule | Default configuration | Default severity |
|---|---|---|
| Port Scan | 10 distinct destination ports / 60 seconds | HIGH |
| Connection Burst | 30 flow records / source / 60 seconds | MEDIUM |
| Repeated Failed Connections | 8 failed records / source-destination / 120 seconds | HIGH |
| Traffic Spike | 20 records per 60-second bucket and 2.0× median of other observed buckets | MEDIUM |
| Host Sweep | 12 distinct destination IPs / source / 60 seconds | MEDIUM |
| Periodic Beaconing | At least 5 valid intervals; 5–3,600 second interval bounds; coefficient of variation ≤ 0.15 | MEDIUM |
| High-Volume Transfer | At least 2 records and 100 MiB per source/destination pair in 300 seconds | HIGH |

The `beacon-volume-demo.csv` dataset is deliberately synthetic and should trigger periodic-pattern and high-volume findings using the defaults. The allowlist excludes matching source IPs from detection. The absolute transfer threshold intentionally has no synthetic baseline. A configured severity is a classification label, not a probability or proof of malicious intent.

## CLI commands

Run these commands from the Maven project root after building:

```powershell
java -jar .\target\netsentry.jar help
java -jar .\target\netsentry.jar version
java -jar .\target\netsentry.jar validate --input .\samples\mixed.csv
java -jar .\target\netsentry.jar analyze --input .\samples\port-scan.csv --format json --output .\reports\port-scan.json
java -jar .\target\netsentry.jar analyze --input .\samples\normal.csv --format csv --output .\reports\normal-alerts.csv
java -jar .\target\netsentry.jar analyze --input .\samples\beacon-volume-demo.csv --format json --output .\reports\beacon-volume-demo.json
java -jar .\target\netsentry.jar rules
java -jar .\target\netsentry.jar evaluate --input .\samples\mixed.csv --labels .\samples\mixed-ground-truth.csv
java -jar .\target\netsentry.jar benchmark --sizes 10000,100000
java -jar .\target\netsentry.jar history list
java -jar .\target\netsentry.jar history show <analysis-id>
java -jar .\target\netsentry.jar history compare <previous-id> <current-id>
java -jar .\target\netsentry.jar history export <analysis-id> --output .\reports\history-entry.json
```

`validate` exits with code 2 if rows are rejected. Benchmark figures are measured locally on the active JVM and are not universal performance claims. Evaluation metrics apply only to the supplied labels and dataset.

## Flow input format

CSV column names are case-insensitive. Required fields are `timestamp`, `srcIp`, `dstIp` and `dstPort`. Optional fields are `srcPort`, `protocol`, `packets`, `bytes` and `connectionStatus`. Timestamps must be ISO-8601 with a timezone; ports are 0–65535; packet and byte counts must be non-negative integers; protocol is `TCP`, `UDP`, `ICMP` or `UNKNOWN`; status is `SUCCESS`, `FAILED` or `UNKNOWN`.

```csv
timestamp,srcIp,dstIp,srcPort,dstPort,protocol,packets,bytes,connectionStatus
2026-11-28T10:00:00Z,10.0.0.12,192.0.2.20,51515,443,TCP,4,1800,SUCCESS
```

JSON accepts either an array of flow objects or `{ "records": [ ... ] }`. Missing `packets` and `bytes` default to zero. NetSentry does not infer DNS, process, user, payload, geolocation or endpoint ownership fields that are not in the input.

## State and configuration

By default, writable state is stored under `~/.netsentry`:

- `rules.json` — saved runtime rule configuration.
- `history/` — compact analysis metadata.
- `reports/` — complete saved analysis reports.
- `incidents/` — incident cases and timelines.

Override the root with the `NETSENTRY_DATA_DIR` environment variable or JVM property `-Dnetsentry.dataDir=...`. Use `NETSENTRY_CONFIG` or `-Dnetsentry.config=...` to select a custom rule file. History is retained until explicitly deleted; there is no automatic pruning that could remove investigation records.

## API and server security

The dashboard and API share the same JDK `HttpServer` process. The default host is `127.0.0.1`. `NETSENTRY_HOST` selects another bind address; the legacy `HOST` variable remains a fallback for hosting environments. Set the port with `--port` or `PORT`.

A non-loopback listener disables all API data and write routes unless `NETSENTRY_API_TOKEN` is set to at least 24 characters. When configured, every `/api/*` route except `/api/health` requires `Authorization: Bearer <token>`. The browser prompts for the token and keeps it in tab-scoped session storage. CORS is restricted to localhost origins and is not used as authentication. Store the token in deployment secrets; never commit it.

The API enforces HTTP methods, JSON content types on JSON requests, request-size limits, safe error responses, static-path checks and security headers. This is a single-token demonstration service, not a multi-user identity platform or a claim of production-grade security.

See [`NetSentry/docs/api.md`](NetSentry/docs/api.md) for the actual endpoint contract.

## Build, tests and CI

```powershell
cd .\NetSentry
mvn clean test
mvn verify
mvn clean package
```

The GitHub Actions workflow lives at `.github/workflows/ci.yml` and runs Java 17 Maven verification from the nested Maven root, then checks the shaded JAR artifact. The Maven test suite uses JUnit 5. See [`NetSentry/docs/qa-verification.md`](NetSentry/docs/qa-verification.md) for checks actually executed, [`NetSentry/docs/kpi-five-minute-demo.md`](NetSentry/docs/kpi-five-minute-demo.md) for the presentation flow, and [`NetSentry/BUILD_VERIFICATION.md`](NetSentry/BUILD_VERIFICATION.md) for the release gate.

## Limitations

- Analysis is offline over supplied flow records; there is no live packet capture, active scanning, firewall blocking or automatic response.
- Beaconing is a timing heuristic and may match legitimate polling, health checks or monitoring.
- High-volume transfer is an absolute threshold and may match approved backups or replication.
- Host summaries reflect only the supplied flow dataset; an IP is not an asset identity.
- Periodic or transfer alerts do not prove command-and-control or exfiltration.
- PCAP/PCAPNG ingestion and replay are not included in this release.

## KPI Partners demonstration

A useful five-minute sequence is: (1) explain the flow-analysis problem, (2) show the parser → engine → rules → deduplication architecture, (3) analyze `port-scan.csv` and a periodic/volume example, (4) investigate host/alert/incident evidence, and (5) show persistent history, report comparison and automated tests. Present only functions verified on the build you are demonstrating.
