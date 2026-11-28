# Detection rules

NetSentry runs seven configurable heuristics over validated flow records. Every alert reflects the supplied data and configured thresholds; none establishes malicious intent by itself. Source IPs in the allowlist are excluded from detection.

## Original rules

### Port Scan Detection

For each source/destination IP pair, records are ordered by timestamp. A sliding time window tracks distinct destination ports. The rule alerts when the number of unique ports reaches `portScan.threshold`.

Default: **10 distinct destination ports in 60 seconds**, severity `HIGH`.

### Connection Burst Detection

Records are grouped by source IP. A sliding window tracks the largest number of flow rows from that source. Destination is not assigned when the source connects to several targets.

Default: **30 records in 60 seconds**, severity `MEDIUM`.

### Repeated Failed Connections

Only records whose `connectionStatus` is `FAILED` are counted. They are grouped by source and destination, then counted in a sliding time window.

Default: **8 failed rows in 120 seconds**, severity `HIGH`.

### Traffic Spike Detection

Records are grouped into epoch-aligned buckets using `trafficSpike.bucketSeconds`. Each observed non-empty bucket is compared with the median of the other observed buckets; absent time intervals are not synthesized as zero-flow buckets. Both `trafficSpike.threshold` and `baselineMultiplier` must be satisfied.

Default: **at least 20 records and 2.0× the other-bucket median in 60-second buckets**, severity `MEDIUM`.

### Host Sweep Detection

For each source IP, a sliding time window tracks distinct destination IPs. Repeated connections to the same destination do not increase the distinct-host count.

Default: **12 distinct destination IPs in 60 seconds**, severity `MEDIUM`.

## Added rules

### Periodic Beaconing Pattern

The detector groups records by source IP, destination IP, source port, destination port and protocol. For each tuple it calculates timestamp intervals between consecutive observations that fall within the configured minimum and maximum interval bounds. It requires a minimum number of valid intervals, calculates their mean and coefficient of variation (standard deviation divided by mean), and alerts when the coefficient is no greater than the configured regularity limit.

Default: at least **5 valid intervals**, each between **5 and 3,600 seconds**, with coefficient of variation **≤ 0.15**; severity `MEDIUM`.

Alert language: **suspicious periodic communication pattern**. A stable polling interval may belong to monitoring, health checks, backups or other legitimate automation. This is not proof of command-and-control activity.

### High-Volume Transfer Anomaly

The detector groups byte-bearing records by source/destination IP pair, orders them by timestamp, and finds the largest aggregate byte total in a sliding time window. It requires a configured minimum record count and an absolute byte threshold. It does not calculate a relative baseline because the project has no independently defined historical baseline model for this rule.

Default: **100 MiB**, at least **2 records**, within **300 seconds**; severity `HIGH`.

Alert language: **unusually high-volume network transfer**. A legitimate backup, replication or data-movement job may cross the threshold. This is not proof of exfiltration.

## Evidence fields

Where present in the accepted flow records, alert evidence includes source/destination IP, source/destination port, protocol, time window, observed metric, configured threshold and matched record/interval count. Fields that do not exist in the flow input—such as DNS names, process IDs, user identities, payloads or geolocation—are not invented.

## Deduplication and severity

Deduplication keys are rule name, source IP, destination IP and configured time bucket. If multiple alerts share a key, the one with the largest observed metric is retained. A configured severity is only a prioritization label (`CRITICAL`, `HIGH`, `MEDIUM` or `LOW`); it is not a confidence score or probability.

## Complexity notes

The engine orders accepted records once. The original rules and the two added rules group records into per-key lists and then apply window-based scans; expected processing is dominated by sorting and the number of groups/records. The traffic-spike rule orders observed bucket counts for its median comparison. Runtime depends on record distribution and JVM/host characteristics; use the CLI benchmark on the target environment rather than relying on a universal throughput claim.
