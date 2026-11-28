package com.netsentry.detection;

import com.netsentry.config.BeaconingSettings;
import com.netsentry.model.Alert;
import com.netsentry.model.FlowRecord;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Identifies unusually regular inter-arrival timing for the same network endpoint tuple. */
public final class BeaconingRule {
    public String name() { return "Periodic Beaconing Detection"; }

    public List<Alert> detect(List<FlowRecord> records, BeaconingSettings settings, java.util.Set<String> allowlist) {
        if (records == null || records.isEmpty() || !settings.enabled) return List.of();
        Map<Key, List<FlowRecord>> groups = new LinkedHashMap<>();
        for (FlowRecord flow : RuleSupport.sorted(records)) {
            if (flow == null || flow.eventTime == null || flow.srcIp == null || flow.dstIp == null) continue;
            if (allowlist.contains(flow.srcIp.toLowerCase(java.util.Locale.ROOT))) continue;
            Key key = new Key(flow.srcIp, flow.dstIp, flow.srcPort, flow.dstPort, flow.protocol);
            groups.computeIfAbsent(key, ignored -> new ArrayList<>()).add(flow);
        }
        List<Alert> alerts = new ArrayList<>();
        for (Map.Entry<Key, List<FlowRecord>> entry : groups.entrySet()) {
            List<FlowRecord> flows = entry.getValue();
            if (flows.size() < settings.minimumObservations + 1) continue;
            List<Double> intervals = new ArrayList<>();
            java.util.Set<Integer> matchedIndices = new java.util.LinkedHashSet<>();
            Instant first = null, last = null;
            for (int i = 1; i < flows.size(); i++) {
                Duration interval = Duration.between(flows.get(i - 1).eventTime, flows.get(i).eventTime);
                double seconds = interval.getSeconds() + interval.getNano() / 1_000_000_000.0;
                if (seconds < settings.minimumIntervalSeconds || seconds > settings.maximumIntervalSeconds) continue;
                intervals.add(seconds);
                matchedIndices.add(i - 1);
                matchedIndices.add(i);
                if (first == null) first = flows.get(i - 1).eventTime;
                last = flows.get(i).eventTime;
            }
            if (intervals.size() < settings.minimumObservations) continue;
            double mean = intervals.stream().mapToDouble(Double::doubleValue).average().orElse(0);
            if (mean <= 0) continue;
            double variance = intervals.stream().mapToDouble(v -> (v - mean) * (v - mean)).average().orElse(0);
            double coefficient = Math.sqrt(variance) / mean;
            if (coefficient > settings.regularityThreshold) continue;
            Key key = entry.getKey();
            Alert alert = RuleSupport.alert(name(), settings.severity, key.src, key.dst, first, last,
                    coefficient, settings.regularityThreshold, "interval coefficient of variation",
                    String.format(java.util.Locale.ROOT,
                            "Observed %d valid inter-arrival intervals with a mean period of %.2f seconds and coefficient of variation %.4f (configured maximum %.4f). This is a suspicious periodic communication pattern, not proof of command-and-control activity.",
                            intervals.size(), mean, coefficient, settings.regularityThreshold),
                    List.of("Validate whether the endpoint pair is an expected polling or monitoring relationship.",
                            "Review destination ownership and related endpoint or DNS telemetry where available.",
                            "Correlate with other detections before escalation."));
            alert.srcPort = key.srcPort;
            alert.dstPort = key.dstPort;
            alert.protocol = key.protocol;
            alert.matchedRecords = matchedIndices.size();
            alerts.add(alert);
        }
        return alerts;
    }

    private record Key(String src, String dst, Integer srcPort, Integer dstPort, String protocol) { }
}
