package com.netsentry.history;

import com.netsentry.model.AnalysisResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Path;
import static org.junit.jupiter.api.Assertions.*;

class AnalysisHistoryServiceTest {
    @TempDir Path temp;

    @Test void savesListsGetsExportsAndDeletesHistory() throws Exception {
        AnalysisHistoryService service = new AnalysisHistoryService(temp.resolve("history"));
        AnalysisResult result = new AnalysisResult();
        result.datasetName = "sample.csv";
        result.analysisTimestamp = "2026-10-28T10:00:00Z";
        result.totalRecords = 10;
        result.acceptedRecords = 9;
        result.rejectedRecords = 1;
        result.alertCount = 2;
        result.severityCounts.put("HIGH", 1);
        result.severityCounts.put("MEDIUM", 1);
        AnalysisHistoryEntry saved = service.save(result);
        assertEquals(saved.id, service.get(saved.id).id);
        assertEquals(1, service.list().size());
        Path exported = service.export(saved.id, temp.resolve("export.json"));
        assertTrue(java.nio.file.Files.readString(exported).contains("sample.csv"));
        assertTrue(service.delete(saved.id));
        assertNull(service.get(saved.id));
    }

    @Test void savesCompleteReportAndSupportsComparisonAfterServiceRecreation() throws Exception {
        Path historyPath = temp.resolve("history");
        AnalysisHistoryService writer = new AnalysisHistoryService(historyPath);
        AnalysisResult first = new AnalysisResult();
        first.datasetName = "first.csv"; first.analysisTimestamp = "2026-11-01T10:00:00Z";
        first.totalRecords = 10; first.acceptedRecords = 9; first.rejectedRecords = 1; first.alertCount = 2;
        first.severityCounts.put("HIGH", 1); first.ruleCounts.put("Port Scan Detection", 2);
        first.uniqueSourceIps = 2; first.uniqueDestinationIps = 3;
        first.alerts.add(new com.netsentry.model.Alert("Port Scan Detection", "HIGH", "198.51.100.1", "203.0.113.1", first.analysisTimestamp, first.analysisTimestamp, first.analysisTimestamp, 10, 8, "ports", "evidence", java.util.List.of()));
        AnalysisHistoryEntry savedFirst = writer.save(first);
        AnalysisResult second = new AnalysisResult();
        second.datasetName = "second.csv"; second.analysisTimestamp = "2026-11-01T11:00:00Z";
        second.totalRecords = 20; second.acceptedRecords = 19; second.rejectedRecords = 1; second.alertCount = 3;
        second.severityCounts.put("HIGH", 2); second.ruleCounts.put("Port Scan Detection", 1);
        second.uniqueSourceIps = 4; second.uniqueDestinationIps = 5;
        AnalysisHistoryEntry savedSecond = writer.save(second);

        AnalysisHistoryService restarted = new AnalysisHistoryService(historyPath);
        assertEquals(1, restarted.getReport(savedFirst.id).alerts.size());
        assertEquals("second.csv", restarted.latestReport().datasetName);
        AnalysisComparison comparison = new AnalysisComparisonService().compare(restarted.get(savedFirst.id), restarted.get(savedSecond.id));
        assertEquals(10L, comparison.metrics.get("totalRecords").difference);
        assertEquals(100.0, comparison.metrics.get("totalRecords").percentageChange, 0.001);
        assertNull(new AnalysisComparison.Metric(0L, 1L).percentageChange);
    }

    @Test void rejectsInvalidIds() {
        AnalysisHistoryService service = new AnalysisHistoryService(temp.resolve("history"));
        assertThrows(IllegalArgumentException.class, () -> service.get("../../secret"));
    }
}
