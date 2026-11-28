# NetSentry 2.0 architecture

## Design goals

NetSentry uses Java 17 core/JDK APIs and keeps the dashboard framework-free. Maven is the build system; Jackson is used for JSON serialization; the JDK `HttpServer` serves both the API and static dashboard. There is no application framework, ORM, database or Node.js backend.

## High-level data flow

```mermaid
flowchart TD
  A[CSV or JSON flow file] --> B[FlowParser]
  C[CLI] --> B
  D[Browser dashboard] <--> E[JDK HttpServer API]
  E --> B
  B --> F[ParseResult and FlowRecord]
  F --> G[DetectionEngine]
  G --> H[Five original detection rules]
  G --> I[Periodic Beaconing]
  G --> J[High-Volume Transfer]
  H --> K[AlertDeduplicator]
  I --> K
  J --> K
  K --> L[AlertCorrelationService]
  F --> M[HostIntelligenceService]
  K --> M
  M --> N[AnalysisResult]
  N --> O[AnalysisHistoryService]
  N --> P[ReportService]
  N --> E
  E <--> Q[IncidentService]
  E <--> R[ConfigLoader and RulesConfig]
```

## Main modules

| Module | Responsibility |
|---|---|
| `cli/Main.java` | CLI command parsing, analysis, validation, evaluation, benchmark and history operations. |
| `api/ApiServer.java` | JDK HTTP server, request routing, payload limits, input validation, static-resource handling, CORS/security headers and bearer-token protection. |
| `config/ConfigLoader.java` | Loads project defaults or persisted/custom rules and atomically saves runtime configuration. |
| `config/RulesConfig.java` | Validates rule settings, severity, thresholds and source allowlist. |
| `ingestion/FlowParser.java` | Parses CSV/JSON and validates supported network-flow fields. |
| `model/FlowRecord.java` | Normalized timestamped flow record. |
| `detection/DetectionEngine.java` | Sorts accepted records, runs enabled detection rules, deduplicates alerts and calculates analysis statistics. |
| `detection/*Rule.java` | Implements each individual detection algorithm. |
| `detection/AlertDeduplicator.java` | Collapses repeated same-rule/source/destination alerts inside a configured time bucket. |
| `detection/AlertCorrelationService.java` | Groups sufficiently related alerts by source and time window. |
| `detection/HostIntelligenceService.java` | Aggregates every accepted flow record into endpoint summaries and links related alerts. |
| `history/AnalysisHistoryService.java` | Writes compact indexes and complete report JSON using temporary files and atomic replacement where supported. |
| `history/AnalysisComparisonService.java` | Compares two saved summaries and leaves percentage change undefined when the previous value is zero. |
| `incidents/IncidentService.java` | Persists cases, status/assignment/note/resolution changes and event timeline. |
| `reporting/ReportService.java` | Produces JSON and correctly escaped alert CSV output. |
| `evaluation/*` | Reads labelled source hosts and computes confusion-matrix metrics. |
| `src/main/resources/web/` | Vanilla HTML/CSS/JS dashboard and native Canvas charts. |

## Analysis sequence

1. `FlowParser` accepts CSV or JSON bytes/file, enforces a 10 MiB limit and a 500,000-row maximum, normalizes timestamps and validates the fields present in the supported flow schema.
2. Invalid rows increment the rejected count; valid rows become `FlowRecord` values. Input records are not retained as historical raw data.
3. `DetectionEngine` validates the active `RulesConfig`, sorts accepted records by timestamp and runs enabled rules. The source allowlist applies across the detection rules.
4. The original five algorithms and two new heuristics create alerts with observed values, configured thresholds, endpoints and available protocol/port evidence.
5. `AlertDeduplicator` groups by rule name, source, destination and time bucket. For each key it retains the alert with the highest observed metric.
6. The engine builds severity/rule counts, byte totals, unique endpoint counts, minute-based traffic trend and host summaries from **all accepted records**.
7. API/CLI output and saved report history use the same `AnalysisResult` data model.

## Configuration and runtime changes

`ConfigLoader` resolves an explicit JVM property or `NETSENTRY_CONFIG`, then the persisted data-root `rules.json`, then project configuration/classpath defaults. Dashboard `PUT /api/rules` validates the complete configuration, atomically writes the file and swaps the in-memory reference. The next analysis uses the updated rules; no server restart is required. `POST /api/rules/reset` persists safe defaults.

## Persistence model

The default writable root is `~/.netsentry`. `NETSENTRY_DATA_DIR` or `-Dnetsentry.dataDir=...` changes it.

- `history/{uuid}.json`: compact index metadata used for listing/comparison.
- `reports/{uuid}.json`: complete serialized `AnalysisResult`, including alerts, host summaries, traffic trend, rule/severity counts and configuration used.
- `incidents/{uuid}.json`: case details, alert reference, analyst-entered notes, assignment, status, resolution detail and event timeline.
- `rules.json`: saved rule settings.

Writes use a temporary file in the target directory followed by an atomic move where the filesystem supports it, with a replace move fallback. If writing the history index fails after writing the report, the new report file is removed. There is no automatic deletion policy; reports remain until explicitly deleted.

## HTTP/API and security boundaries

The server binds to `127.0.0.1` by default. `NETSENTRY_HOST` overrides it; legacy `HOST` is retained as a hosting fallback. A non-loopback bind requires `NETSENTRY_API_TOKEN` (minimum 24 characters) before API data/write operations are enabled. If configured, bearer-token validation is applied to API routes other than health using constant-time byte comparison. The same protection applies on loopback when the token is configured.

The JDK server uses a bounded worker pool, per-request body limits, static path checks, method checks, content-type validation for JSON endpoints, safe error messages and security headers. CORS is not authentication. This is a single-token demonstration control, not a multi-user authentication system or formal production security certification.

## Engineering trade-offs and limitations

- File-based JSON persistence avoids introducing a database while keeping reports/cases inspectable and portable.
- Full reports preserve computed evidence, but raw flow records are not stored. Re-running detection against original data requires the user to retain the input file.
- Beaconing uses timestamp interval regularity; legitimate scheduled polling may match.
- Transfer detection uses a configured absolute byte threshold and endpoint pair; legitimate backups or replication may match.
- Host Intelligence describes observed flow endpoints, not verified assets or ownership.
- Correlations are investigation aids and are not incident causality claims.
- No live packet capture, active scanning, blocking, auto-response, PCAP conversion or replay is provided.


## Address normalization

Input and allowlist IP literals are validated and normalized before detection so equivalent IPv6 spellings compare consistently. IPv4 addresses with ambiguous leading-zero octets are rejected. Hostnames and scoped IPv6 literals are not accepted as flow IP fields.
