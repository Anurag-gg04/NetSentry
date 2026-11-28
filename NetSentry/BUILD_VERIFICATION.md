# Build and verification status

See [`docs/qa-verification.md`](docs/qa-verification.md) for the detailed environment, commands and observed results.

The source was compiled with `javac --release 17`, CLI and live API scenarios were exercised, dashboard JavaScript passed `node --check`, new detections and incident lifecycle were manually verified, and full report/incident persistence was verified across an application restart.

**The Maven/JUnit suite and Docker image were not executed in the packaging environment because Maven and Docker were unavailable.** The expanded JUnit tests are included in `src/test`, but no test pass count or clean Maven package is claimed. Run `mvn clean verify` from this directory before treating the release as fully CI-verified.
