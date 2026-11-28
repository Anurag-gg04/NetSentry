# NetSentry 2.0 — QA and verification record

This report records checks executed against the latest available uploaded source snapshot (`NetSentry(10).zip`) used for this upgrade. The Windows path `D:\NetSentry` was not directly mounted in the execution environment, so unuploaded local-only changes were not inspected or modified. It separates checks run successfully from test/build work that could not be executed in the provided environment.

## Environment and limits

| Tool | Observed environment | Result |
|---|---|---|
| Java runtime | OpenJDK 21.0.12 | Available; runtime checks executed on Java 21 |
| Java compiler | `javac` from OpenJDK 21 | All production sources compiled with `--release 17` |
| Maven | Not installed | `mvn clean test`, `mvn verify` and `mvn clean package` could not run |
| Node.js | v22.16.0 | All dashboard JavaScript files passed `node --check` |
| Docker | Not installed | Image build, container health and volume/restart checks could not run |
| Browser automation | Not available | No real browser console, interaction or visual/responsive test was run |

The bytecode compatibility target was set to Java 17 using `javac --release 17`, but a Java 17 runtime itself was not available here. A fresh Maven shaded JAR was not created. The existing uploaded JAR was used only as a classpath source for the Jackson dependency during direct compilation; the stale archive `target/` output is excluded from the deliverable.

## Executed checks

- Source archive: original ZIP passed `unzip -t` before extraction.
- Java production sources: full source tree compiled with `javac --release 17`; result **PASS**.
- Maven project descriptor and both runtime rules JSON files: parsed successfully; result **PASS**.
- Dashboard JavaScript: all eight files passed `node --check`; result **PASS**.
- Dashboard static checks: HTML parsed, no duplicate static IDs, all eight script references and the stylesheet exist; result **PASS**. A static CSS brace-balance check passed. Dynamic IDs are created by the view templates when a host, alert or incident detail is opened; they are not expected in the initial HTML.
- CLI `version` and `help`: executed successfully. Version output identifies 2.0.0 and the Java 17 bytecode target; the active runtime was Java 21.
- CLI validation: `samples/mixed.csv` reported **29 total / 29 accepted / 0 rejected**.
- CLI regression analysis: `port-scan.csv` **12 accepted / 2 alerts**; `connection-burst.csv` **36 / 1**; `failed-connections.csv` **10 / 1**; `traffic-spike.csv` **40 / 1**; `host-sweep.csv` **15 / 1**; `normal.csv` **24 / 0**; `beacon-volume-demo.csv` **6 / 2** (periodic beaconing + high-volume transfer). All sample rows were accepted.
- CLI history: list, comparison of two saved analyses and full JSON report export executed successfully.
- CLI labelled evaluation: 11 labelled source hosts; TP=2, FP=0, FN=0, TN=9 for the supplied synthetic dataset/configuration. Precision/recall/F1/accuracy were 1.0 for this dataset only; this is not a general real-world accuracy claim.
- CLI benchmark: synthetic local measurements for 1,000 and 5,000 records executed; benchmark values are machine/JVM-specific and are not represented as a before/after performance gain.
- API runtime: server started with loopback binding. Health, dashboard HTML, eight JavaScript assets, stylesheet, rules, analysis, hosts, history, full report and export routes were exercised.
- New detections: synthetic periodic/high-volume flow data produced a periodic-pattern alert and a high-volume-transfer alert with evidence. The bundled `beacon-volume-demo.csv` reproduced both using default settings. A single-observed-bucket sample produced no Traffic Spike alert, avoiding an invented zero-traffic baseline. IPv4/IPv6 canonicalization and rejection of hostnames, scoped IPv6, ambiguous IPv4 leading zeroes and invalid octets passed a direct Java smoke test.
- Runtime configuration: API rule update succeeded and applied to a subsequent analysis without restarting. Invalid explicit configuration was manually checked to use safe defaults without overwriting the invalid file; valid configuration save/reload also passed. Equivalent JUnit regression tests are included but not executed.
- HTTP validation: an unsupported `application/xml` upload returned HTTP 415; an unsupported method returned HTTP 405.
- Incident workflow: create, assign, add investigation note, resolve with mandatory resolution details, and retrieve timeline executed successfully.
- Persistence/restart: after stopping and restarting the application with the same data directory, the complete analysis report and resolved incident/timeline were restored.
- External binding: binding to `0.0.0.0` without a token left protected API endpoints disabled; with a 32-character test token, an absent bearer token received HTTP 401 and the correct bearer token received HTTP 200.

## Automated JUnit tests present but not executed

There are **13 JUnit test classes** and **50 `@Test`-annotated test methods** in the source tree. Coverage includes ingestion, IPv4/IPv6 validation and normalization, all original detection rules, added detection rules, host intelligence, configuration validation and allowlist normalization, alert correlation, evaluation metrics, report exports, full-report history/recovery, incident lifecycle and API integration.

The JUnit suite was **not executed** because Maven is not installed. No JUnit pass/fail count is claimed. Do not treat direct Java compilation or manual API smoke tests as a substitute for the Maven test lifecycle.

## Exact release verification commands

Run these from the nested Maven project directory on a machine with JDK 17+ and Maven 3.9+:

```powershell
cd D:\NetSentry\NetSentry
mvn clean test
mvn verify
mvn clean package
java -jar .\target\netsentry.jar version
java -jar .\target\netsentry.jar web
```

Run the repeatable two-new-rule sample from the same directory:

```powershell
java -jar .\target\netsentry.jar analyze --input .\samples\beacon-volume-demo.csv --format json --output .\reports\beacon-volume-demo.json
```

Build and run the root Dockerfile from the Git repository root only after Maven/JUnit verification is green:

```powershell
cd D:\NetSentry
docker build -t netsentry:2.0 .
docker run --rm -p 8080:8080 `
  -e NETSENTRY_API_TOKEN="replace-with-a-long-random-secret" `
  -v netsentry-data:/data/netsentry `
  netsentry:2.0
```

Restart a container with the same named volume to verify saved reports and incidents remain available. Do not expose the container without a long API token.

## Remaining verification gaps and known limitations

- Maven/JUnit test execution and fresh shaded-JAR packaging remain unverified in this environment.
- Docker image build, container startup, health checks and named-volume persistence remain unverified.
- GitHub Actions is configured but has not run; no push or CI event was triggered.
- Browser automation is unavailable. JavaScript syntax, HTML parsing, static asset delivery and API behavior were checked, but browser clicks, console messages and responsive layout were not visually verified.
- Java 17 runtime execution was not possible; Java 17 compilation compatibility was verified on JDK 21 with `--release 17`.
- Legacy summary-only history records cannot recover alert details that were never persisted; their missing metrics are presented as unknown.
- The flow parser supports the documented project CSV/JSON format; it is not a general purpose streaming parser for arbitrary multi-line CSV dialects. The JDK `HttpServer` request-body read has a size cap and bounded worker pool but no independently configurable per-exchange socket read deadline; place it behind a reverse proxy with suitable read/idle timeouts for untrusted network exposure.
- No automatic retention cleanup is enabled; investigation history remains until explicitly deleted.
- Findings are heuristic indicators. Beaconing may be legitimate monitoring/polling; high byte totals may be approved backups or replication. Neither confirms command-and-control or exfiltration.
- No live packet capture, active scanning, firewall blocking, PCAP/PCAPNG conversion or flow replay is included.

**Release status:** source compilation, exercised CLI/API flows, detection smoke tests, and persistence/restart checks passed. A fully released build is **not yet Maven/JUnit- or Docker-verified**; run the release commands above before presenting the artifact as CI/Docker validated.
