package com.netsentry.detection;

import com.netsentry.config.HighVolumeSettings;
import com.netsentry.model.Alert;
import com.netsentry.model.FlowRecord;
import java.time.Duration;
import java.time.Instant;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Detects absolute byte-volume thresholds for a source/destination pair in a sliding window. */
public final class HighVolumeTransferRule {
    public String name() { return "High-Volume Transfer Anomaly"; }

    public List<Alert> detect(List<FlowRecord> records, HighVolumeSettings settings, java.util.Set<String> allowlist) {
        if (records == null || records.isEmpty() || !settings.enabled) return List.of();
        Map<Key, List<FlowRecord>> groups = new LinkedHashMap<>();
        for (FlowRecord flow : RuleSupport.sorted(records)) {
            if (flow == null || flow.eventTime == null || flow.srcIp == null || flow.dstIp == null || flow.bytes == null || flow.bytes <= 0) continue;
            if (allowlist.contains(flow.srcIp.toLowerCase(java.util.Locale.ROOT))) continue;
            groups.computeIfAbsent(new Key(flow.srcIp, flow.dstIp), ignored -> new ArrayList<>()).add(flow);
        }
        List<Alert> alerts = new ArrayList<>();
        for (Map.Entry<Key, List<FlowRecord>> entry : groups.entrySet()) {
            List<FlowRecord> flows = entry.getValue();
            int left = 0, bestLeft = 0, bestRight = -1;
            BigInteger total = BigInteger.ZERO, bestBytes = BigInteger.ZERO;
            Duration window = Duration.ofSeconds(settings.windowSeconds);
            for (int right = 0; right < flows.size(); right++) {
                total = total.add(BigInteger.valueOf(flows.get(right).bytes));
                while (left <= right && Duration.between(flows.get(left).eventTime, flows.get(right).eventTime).compareTo(window) > 0) {
                    total = total.subtract(BigInteger.valueOf(flows.get(left++).bytes));
                }
                int count = right - left + 1;
                if (count >= settings.minimumRecords && total.compareTo(bestBytes) > 0) {
                    bestBytes = total;
                    bestLeft = left;
                    bestRight = right;
                }
            }
            if (bestBytes.compareTo(BigInteger.valueOf(settings.thresholdBytes)) < 0 || bestRight < bestLeft) continue;
            FlowRecord first = flows.get(bestLeft), last = flows.get(bestRight);
            String exactBytes = bestBytes.toString();
            Alert alert = RuleSupport.alert(name(), settings.severity, entry.getKey().src, entry.getKey().dst,
                    first.eventTime, last.eventTime, bestBytes.doubleValue(), settings.thresholdBytes, "bytes transferred",
                    "Observed " + exactBytes + " bytes across " + (bestRight - bestLeft + 1) + " flow records within " + settings.windowSeconds + " seconds; configured absolute threshold is " + settings.thresholdBytes + " bytes. This is an unusually high-volume network transfer signal, not proof of data exfiltration.",
                    List.of("Confirm whether the transfer matches an approved backup, replication, or data movement job.",
                            "Review direction, destination ownership, and business context.",
                            "Correlate with endpoint and application logs before treating the transfer as exfiltration."));
            alert.srcPort = commonPort(flows, bestLeft, bestRight, true);
            alert.dstPort = commonPort(flows, bestLeft, bestRight, false);
            alert.protocol = commonProtocol(flows, bestLeft, bestRight);
            alert.matchedRecords = bestRight - bestLeft + 1;
            alerts.add(alert);
        }
        return alerts;
    }

    private static Integer commonPort(List<FlowRecord> flows, int left, int right, boolean source) {
        Integer value = source ? flows.get(left).srcPort : flows.get(left).dstPort;
        for (int i = left + 1; i <= right; i++) {
            Integer next = source ? flows.get(i).srcPort : flows.get(i).dstPort;
            if (!java.util.Objects.equals(value, next)) return null;
        }
        return value;
    }

    private static String commonProtocol(List<FlowRecord> flows, int left, int right) {
        String value = flows.get(left).protocol;
        for (int i = left + 1; i <= right; i++) if (!java.util.Objects.equals(value, flows.get(i).protocol)) return null;
        return value;
    }
    private record Key(String src, String dst) { }
}
