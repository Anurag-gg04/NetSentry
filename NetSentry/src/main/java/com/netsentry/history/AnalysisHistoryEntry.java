package com.netsentry.history;

import com.netsentry.model.AnalysisResult;
import java.util.LinkedHashMap;
import java.util.Map;

/** Summary fields saved for a completed analysis; input rows are not retained. */
public class AnalysisHistoryEntry {
    public String id;
    public String timestamp;
    public String datasetName;
    public Long totalRecords;
    public Long acceptedRecords;
    public Long rejectedRecords;
    public Integer alertCount;
    public Long durationMs;
    /** Null when reading legacy metadata that did not persist severity distribution. */
    public Map<String, Integer> severityCounts;
    /** Null when reading legacy metadata that did not persist rule distribution. */
    public Map<String, Integer> ruleCounts;
    public Long uniqueSourceIps;
    public Long uniqueDestinationIps;

    public AnalysisHistoryEntry() {
    }

    public static AnalysisHistoryEntry from(AnalysisResult result) {
        AnalysisHistoryEntry entry = new AnalysisHistoryEntry();
        entry.id = java.util.UUID.randomUUID().toString();
        entry.timestamp = result.analysisTimestamp;
        entry.datasetName = result.datasetName;
        entry.totalRecords = result.totalRecords;
        entry.acceptedRecords = result.acceptedRecords;
        entry.rejectedRecords = result.rejectedRecords;
        entry.alertCount = result.alertCount;
        entry.durationMs = result.durationMs;
        entry.severityCounts = result.severityCounts == null ? null : new LinkedHashMap<>(result.severityCounts);
        entry.ruleCounts = result.ruleCounts == null ? null : new LinkedHashMap<>(result.ruleCounts);
        entry.uniqueSourceIps = result.uniqueSourceIps;
        entry.uniqueDestinationIps = result.uniqueDestinationIps;
        return entry;
    }
}
