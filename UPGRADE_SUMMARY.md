# NetSentry 2.0 — upgrade handoff

This source snapshot upgrades the existing framework-free Java project. The upgrade preserves the nested Maven layout and keeps Java 17 as the compilation/runtime target. No application framework, ORM, frontend framework, Node backend, or Python component was introduced.

## What changed

- Retained the five original flow-analysis rules and added configurable periodic-beaconing and high-volume-transfer heuristics.
- Improved evidence, severity/rule summaries, endpoint counts, flow-derived Host Intelligence and alert correlation.
- Added configuration validation, safe defaults, canonical IP allowlist handling, atomic settings persistence and live rule updates.
- Added full analysis report persistence, history comparison, atomic file writes, restart recovery and retention without silent deletion.
- Improved the incident lifecycle with assignment, notes, resolution details and a persisted event timeline.
- Hardened the JDK HTTP server with loopback-by-default binding, optional bearer-token protection for non-loopback exposure, method/content-type/request-size checks, safe errors, bounded workers and security headers.
- Updated the vanilla HTML/CSS/JavaScript SOC dashboard to use API-backed metrics and controls.
- Added regression test cases, a bundled sample for both new rules, architecture/API/detection/QA documentation and a five-minute KPI Partners demo guide.
- Added Java 17 Maven CI and Docker build definitions with tests enabled. These hosted/container workflows still require execution in an environment with Maven/Docker.

## Verification actually run

- All production Java sources compiled with `javac --release 17` on OpenJDK 21.
- All eight dashboard JavaScript files passed `node --check`.
- CLI help/version, validation, seven supplied sample analyses, history list/comparison/export, labelled evaluation and synthetic benchmark commands executed.
- Manual API smoke tests covered health, dashboard assets, live rule updates, analysis, alerts, host summaries, report exports, incident lifecycle, restart recovery and configuration recovery.
- External binding without a token disabled protected APIs; a configured test bearer token was required and accepted.
- Single-bucket traffic-spike suppression and IPv4/IPv6 normalization smoke checks passed.

## Verification still required on the target machine

- Maven/JUnit execution and fresh shaded JAR packaging (`mvn clean verify`). The source contains 13 JUnit test classes and 50 `@Test` methods; these were not run because Maven is unavailable in the upgrade environment.
- Docker image build, runtime, health check and persistent-volume restart.
- Real browser interaction, console/network inspection and visual responsive testing.
- Execution on a Java 17 runtime (the available runtime was Java 21; compilation was constrained to Java 17 APIs/bytecode).
- GitHub Actions run (no push was performed).

See `NetSentry/docs/qa-verification.md` for the detailed evidence and remaining limitations, and `NetSentry/docs/kpi-five-minute-demo.md` for the project presentation outline.

## Source snapshot and Git note

The Windows path `D:\NetSentry` was not mounted into the execution environment. The upgrade was made against the latest available uploaded source snapshot, `NetSentry(10).zip`, rather than unuploaded local-only changes. The generated source ZIP intentionally excludes `.git`; Git branch, commit and push operations were not performed. Merge the upgraded files into the authoritative local working tree after reviewing any machine-local changes.
