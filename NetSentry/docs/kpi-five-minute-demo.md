# KPI Partners — five-minute NetSentry technical walkthrough

Use this script only with a build that has passed the local Maven verification commands in `docs/qa-verification.md`. The sample datasets are synthetic. Do not describe heuristic alerts as confirmed attacks.

## Demo sequence

| Time | Screen / action | Talking point |
|---|---|---|
| 0:00–0:30 | Open the dashboard | “NetSentry is a framework-free Java network-flow analysis and investigation tool. It accepts previously collected CSV/JSON flow records and surfaces suspicious patterns for an analyst to validate.” |
| 0:30–1:15 | Show architecture diagram and data flow | Explain `FlowParser → ParseResult → FlowRecord → DetectionEngine → rules → deduplication/correlation → AnalysisResult`, then API, CLI, dashboard and disk persistence. The backend uses Java 17/JDK APIs and the frontend is vanilla HTML/CSS/JavaScript. |
| 1:15–2:15 | Analyze `port-scan.csv`, then `beacon-volume-demo.csv` | Explain distinct destination-port counting in a sliding window, source burst counts, failed-connection grouping, traffic buckets, destination-host counts, timestamp interval regularity, and aggregate bytes per source/destination window. Show the actual evidence fields and thresholds. |
| 2:15–3:15 | Inspect Alerts, Correlations, Host Intelligence and Incident Desk | Show why an alert matched, endpoint/port/protocol evidence, host activity computed from all accepted flows, and a case timeline with assignment, notes and resolution details. |
| 3:15–4:15 | Open Detection Rules and Analysis History | Change a threshold, save it, run the next analysis, and compare two saved runs. Explain atomic JSON persistence and restart recovery. Show CSV/JSON exports and the health/API endpoint if time permits. |
| 4:15–5:00 | Close with engineering choices and limitations | Explain why no heavy framework or database was added, why the service defaults to loopback, why external API access requires a token, and why the findings are not proof of malicious activity. Mention that CI/Docker validation should be completed on the target machine. |

## Natural spoken introduction

“Hello, I’m presenting NetSentry, a Java-based network-flow monitoring and analysis platform. The problem I focused on is that flow data can contain patterns such as port probing, repeated failures, traffic bursts, periodic communication or unusually high transfer volume, but analysts need more than a raw list of connections. NetSentry parses and validates flow records, runs configurable detection rules, preserves evidence, and provides a dashboard and incident workflow so the results can be investigated. It is a defensive offline analysis tool; it does not capture packets or take automatic blocking actions.”

## Algorithm explanations

- **Port scan:** group flows by source/destination host pair and count distinct destination ports in a timestamp window.
- **Connection burst:** count records from one source in a sliding window.
- **Repeated failed connections:** count rows marked `FAILED` per source/destination pair in a window.
- **Traffic spike:** compare an observed time bucket with the median of other non-empty buckets and require the configured minimum count and multiplier.
- **Host sweep:** count distinct destination IPs contacted by a source in a window.
- **Periodic communication:** group by source/destination IP, ports and protocol; calculate inter-arrival intervals and coefficient of variation. Consistent timing is a lead for investigation, not proof of command-and-control.
- **High-volume transfer:** sum actual byte fields per source/destination pair in a sliding time window and compare with an absolute threshold. The rule has no relative baseline model and does not prove exfiltration.

## Likely interviewer questions

**Why Java 17 and no Spring?** The project requirement was to keep a small framework-free application. Core Java provides the parsing, collections, concurrency, file I/O and JDK HTTP server primitives needed here; Maven manages the existing Jackson and JUnit dependencies.

**How do you avoid duplicate alerts?** A deduplication key combines rule, source, destination and a configured time bucket; when the same key occurs, the higher observed metric is retained.

**How is configuration changed safely?** The API converts a complete JSON configuration to typed settings, validates ranges/severity/allowlisted IPs, writes the configuration atomically, then swaps the active config reference for subsequent analyses.

**How are reports retained?** A compact history index and full report are stored separately as JSON under the configured data directory. Writes use temporary files and atomic moves where supported. Legacy compact-only records are explicitly treated as summary-only.

**How is the public server protected?** Loopback is the default. For non-loopback binding, protected endpoints remain disabled unless a 24-character-or-longer API token is configured. A configured token is required as a bearer token for API routes other than health. CORS is not treated as authentication.

**What is the accuracy?** There is no universal accuracy claim. The supplied labelled dataset can be evaluated, but its result applies only to those labels, those flows and that configuration. Real environments need representative labelled data and tuning.

**What would you improve next?** Run the full JUnit/Docker/CI release pipeline on a JDK 17 machine, then validate thresholds against representative labelled flow data and add a proper retention/backup policy before production use.

## Honest demonstration boundaries

The current release does not do live packet capture, active network scanning, PCAP/PCAPNG import, flow replay, firewall blocking, automatic incident response, DNS enrichment, endpoint/process attribution, or multi-user identity management. Do not imply those capabilities exist.
