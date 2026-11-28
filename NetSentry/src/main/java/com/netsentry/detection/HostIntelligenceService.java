package com.netsentry.detection;

import com.netsentry.model.Alert;
import com.netsentry.model.FlowRecord;
import com.netsentry.model.HostSummary;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Builds host summaries from all accepted flow rows, not just alert endpoints. */
public final class HostIntelligenceService {
    public List<HostSummary> summarize(List<FlowRecord> records, List<Alert> alerts) {
        Map<String, HostSummary> hosts = new LinkedHashMap<>();
        if (records != null) for (FlowRecord flow : records) {
            if (flow == null) continue;
            if (flow.srcIp != null) add(hosts, flow.srcIp, flow, true);
            if (flow.dstIp != null) add(hosts, flow.dstIp, flow, false);
        }
        if (alerts != null) for (Alert alert : alerts) {
            if (alert == null) continue;
            if (alert.srcIp != null && hosts.containsKey(alert.srcIp)) {
                HostSummary h = hosts.get(alert.srcIp); h.alertCount++;
                if (alert.id != null) h.alertIds.add(alert.id);
            }
            if (alert.dstIp != null && !alert.dstIp.equals(alert.srcIp) && hosts.containsKey(alert.dstIp)) {
                HostSummary h = hosts.get(alert.dstIp); h.alertCount++;
                if (alert.id != null) h.alertIds.add(alert.id);
            }
        }
        List<HostSummary> result = new ArrayList<>(hosts.values());
        for (HostSummary host : result) {
            host.sourcePortCounts = top(host.sourcePortCounts, 10);
            host.destinationPortCounts = top(host.destinationPortCounts, 10);
            host.alertIds = List.copyOf(host.alertIds.stream().distinct().limit(50).toList());
        }
        result.sort(Comparator.comparingLong((HostSummary h) -> h.totalBytes).reversed().thenComparing(h -> h.ip));
        return List.copyOf(result);
    }

    private static void add(Map<String, HostSummary> hosts, String ip, FlowRecord flow, boolean source) {
        HostSummary host = hosts.computeIfAbsent(ip, HostSummary::new);
        host.totalFlows++;
        if (source) { host.sourceFlows++; host.bytesSent = saturatedAdd(host.bytesSent, value(flow.bytes)); }
        else { host.destinationFlows++; host.bytesReceived = saturatedAdd(host.bytesReceived, value(flow.bytes)); }
        host.totalBytes = saturatedAdd(host.totalBytes, value(flow.bytes));
        Instant time = flow.eventTime;
        if (time != null) {
            if (host.firstSeen == null || time.isBefore(Instant.parse(host.firstSeen))) host.firstSeen = time.toString();
            if (host.lastSeen == null || time.isAfter(Instant.parse(host.lastSeen))) host.lastSeen = time.toString();
        }
        host.protocolCounts.merge(flow.protocol == null ? "UNKNOWN" : flow.protocol, 1, Integer::sum);
        if (flow.dstPort != null) host.destinationPortCounts.merge(String.valueOf(flow.dstPort), 1, Integer::sum);
        if (flow.srcPort != null) host.sourcePortCounts.merge(String.valueOf(flow.srcPort), 1, Integer::sum);
    }
    private static long value(Long value) { return value == null || value < 0 ? 0 : value; }
    private static long saturatedAdd(long a, long b) { return b > 0 && a > Long.MAX_VALUE - b ? Long.MAX_VALUE : a + b; }
    private static Map<String, Integer> top(Map<String, Integer> values, int limit) {
        Map<String, Integer> sorted = new LinkedHashMap<>();
        values.entrySet().stream().sorted(Map.Entry.<String,Integer>comparingByValue().reversed().thenComparing(Map.Entry::getKey)).limit(limit).forEach(e -> sorted.put(e.getKey(), e.getValue()));
        return sorted;
    }
}
