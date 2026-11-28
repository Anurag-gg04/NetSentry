package com.netsentry.history;

import java.io.IOException;
import java.util.Map;
import java.util.TreeSet;

/** Compares only metrics captured in saved history; absent legacy fields remain unknown. */
public final class AnalysisComparisonService {
    public AnalysisComparison compare(AnalysisHistoryEntry previous, AnalysisHistoryEntry current) throws IOException {
        if (previous == null || current == null) throw new IllegalArgumentException("Two existing analysis IDs are required");
        AnalysisComparison result = new AnalysisComparison();
        result.previousId = previous.id; result.currentId = current.id;
        result.previousTimestamp = previous.timestamp; result.currentTimestamp = current.timestamp;
        put(result.metrics, "totalRecords", previous.totalRecords, current.totalRecords);
        put(result.metrics, "acceptedRecords", previous.acceptedRecords, current.acceptedRecords);
        put(result.metrics, "rejectedRecords", previous.rejectedRecords, current.rejectedRecords);
        put(result.metrics, "totalAlerts", previous.alertCount, current.alertCount);
        put(result.metrics, "uniqueSourceIps", previous.uniqueSourceIps, current.uniqueSourceIps);
        put(result.metrics, "uniqueDestinationIps", previous.uniqueDestinationIps, current.uniqueDestinationIps);
        put(result.metrics, "processingDurationMs", previous.durationMs, current.durationMs);
        TreeSet<String> severities = new TreeSet<>();
        if (previous.severityCounts != null) severities.addAll(previous.severityCounts.keySet());
        if (current.severityCounts != null) severities.addAll(current.severityCounts.keySet());
        for (String severity : severities)
            put(result.severityDistribution, severity, previous.severityCounts == null ? null : previous.severityCounts.get(severity), current.severityCounts == null ? null : current.severityCounts.get(severity));
        TreeSet<String> rules = new TreeSet<>();
        if (previous.ruleCounts != null) rules.addAll(previous.ruleCounts.keySet());
        if (current.ruleCounts != null) rules.addAll(current.ruleCounts.keySet());
        for (String rule : rules) put(result.ruleDistribution, rule,
                previous.ruleCounts == null ? null : previous.ruleCounts.get(rule),
                current.ruleCounts == null ? null : current.ruleCounts.get(rule));
        return result;
    }
    private static void put(Map<String, AnalysisComparison.Metric> map, String key, Number previous, Number current) {
        map.put(key, new AnalysisComparison.Metric(previous == null ? null : previous.longValue(), current == null ? null : current.longValue()));
    }
}
