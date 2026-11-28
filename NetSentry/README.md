# NetSentry 2.0 — Maven application

Framework-free network-flow monitoring and heuristic analysis built with Java 17, core JDK APIs, Jackson, JUnit 5 and a vanilla HTML/CSS/JavaScript dashboard.

> Alerts are investigation leads only. They are not proof of compromise, command-and-control or data exfiltration. Use only flow data you are authorized to inspect.

## Build and run

Prerequisites: JDK 17+ and Maven 3.9+.

```powershell
mvn clean verify
java -jar .\target\netsentry.jar web
```

Open `http://127.0.0.1:8080`. The server defaults to loopback. Run `java -jar .\target\netsentry.jar help` for supported commands.

## Functionality

- CSV/JSON ingestion with validation, 10 MiB and 500,000-row input limits.
- Seven configurable rules: Port Scan, Connection Burst, Repeated Failed Connections, Traffic Spike, Host Sweep, Periodic Beaconing Pattern and High-Volume Transfer Anomaly.
- Evidence-rich alerts, alert deduplication and source/time-based correlation.
- Host Intelligence from all accepted flow rows, with connection counts, bytes, timestamps, protocol and port distributions and linked alert IDs.
- Incident Desk with assignment, notes, allowed status transitions, resolution details and a persistent event timeline.
- Atomic JSON persistence for full reports, history indexes, incident cases and runtime rules.
- Historical report retrieval and two-run comparison.
- API-backed dashboard, alert filtering, configuration save/reset, CSV/JSON download and responsive layout.
- CLI validation, analysis, evaluation, benchmark and history commands.

## Rule defaults

| Rule | Default | Severity |
|---|---|---|
| Port Scan | 10 unique destination ports in 60 seconds | HIGH |
| Connection Burst | 30 records per source in 60 seconds | MEDIUM |
| Repeated Failed Connections | 8 failures per source/destination in 120 seconds | HIGH |
| Traffic Spike | 20 records and 2× the median of other observed 60-second buckets | MEDIUM |
| Host Sweep | 12 unique destination IPs per source in 60 seconds | MEDIUM |
| Periodic Beaconing | 5 valid intervals; 5–3,600 seconds; coefficient of variation ≤ 0.15 | MEDIUM |
| High-Volume Transfer | 100 MiB per source/destination pair in 300 seconds; at least 2 records | HIGH |

Thresholds and severity are configurable in the Detection Rules dashboard and saved at the data root. Updated settings apply to the next analysis.

## CLI

```powershell
java -jar .\target\netsentry.jar version
java -jar .\target\netsentry.jar validate --input .\samples\mixed.csv
java -jar .\target\netsentry.jar analyze --input .\samples\port-scan.csv --format json --output .\reports\port-scan.json
java -jar .\target\netsentry.jar evaluate --input .\samples\mixed.csv --labels .\samples\mixed-ground-truth.csv
java -jar .\target\netsentry.jar benchmark --sizes 10000,100000
java -jar .\target\netsentry.jar history list
java -jar .\target\netsentry.jar history compare <previous-id> <current-id>
java -jar .\target\netsentry.jar history export <analysis-id> --output .\reports\saved-report.json
```

Evaluation applies to the labelled source hosts in the supplied dataset. Benchmark results depend on the active JVM and machine. Do not present either as universal accuracy or performance.

## Storage

State defaults to `~/.netsentry`: runtime configuration in `rules.json`, history indexes in `history/`, full reports in `reports/` and cases in `incidents/`. Override with `NETSENTRY_DATA_DIR` or `-Dnetsentry.dataDir=...`. `NETSENTRY_CONFIG` or `-Dnetsentry.config=...` selects an alternative rules file. History is retained until explicitly deleted; no automatic retention cleanup is performed.

## Security and deployment

`NETSENTRY_HOST` controls the bind host and defaults to `127.0.0.1`. `PORT` or `web --port` controls the listener. The legacy `HOST` environment variable is a fallback for hosting compatibility. If a non-loopback interface is requested, configure `NETSENTRY_API_TOKEN` with at least 24 characters. All API routes except health then require `Authorization: Bearer <token>`. The dashboard asks for the token and stores it only in tab-scoped session storage. Keep it in deployment secrets.

The nested `Dockerfile` builds with tests enabled, uses Java 17 at runtime, sets `NETSENTRY_HOST=0.0.0.0`, and mounts `/data/netsentry` for state persistence. Docker deployment must provide `NETSENTRY_API_TOKEN` before exposing the service.

## Tests and CI

```powershell
mvn clean test
mvn verify
mvn clean package
```

JUnit 5 tests cover ingestion, rules, configuration, history, incident workflow, exports, evaluation and API integration. GitHub Actions is configured in the repository root at `.github/workflows/ci.yml`.

## Documentation

- [`docs/architecture.md`](docs/architecture.md) — application flow, components and persistence.
- [`docs/detection-rules.md`](docs/detection-rules.md) — algorithms, evidence and defaults.
- [`docs/api.md`](docs/api.md) — HTTP methods, routes, security and request examples.
- [`docs/kpi-five-minute-demo.md`](docs/kpi-five-minute-demo.md) — five-minute technical walkthrough and interviewer Q&A.
- [`BUILD_VERIFICATION.md`](BUILD_VERIFICATION.md) — checks actually run in the current packaging environment.

## Boundaries

NetSentry does not capture packets, scan networks, block traffic, modify firewalls or take automatic response actions. It does not infer DNS, payload, user, process or geolocation information absent from the supplied records. PCAP/PCAPNG ingestion and flow replay are not implemented.
