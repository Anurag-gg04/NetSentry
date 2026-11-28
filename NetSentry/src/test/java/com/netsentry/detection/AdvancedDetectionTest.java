package com.netsentry.detection;

import com.netsentry.config.BeaconingSettings;
import com.netsentry.config.HighVolumeSettings;
import com.netsentry.model.Alert;
import com.netsentry.model.FlowRecord;
import com.netsentry.model.HostSummary;
import org.junit.jupiter.api.Test;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import static org.junit.jupiter.api.Assertions.*;

class AdvancedDetectionTest {
    private FlowRecord flow(int seconds, long bytes) {
        FlowRecord flow = new FlowRecord();
        flow.eventTime = Instant.parse("2026-11-01T00:00:00Z").plusSeconds(seconds);
        flow.timestamp = flow.eventTime.toString();
        flow.srcIp = "198.51.100.10"; flow.dstIp = "203.0.113.20";
        flow.srcPort = 41000; flow.dstPort = 443; flow.protocol = "TCP";
        flow.bytes = bytes; flow.packets = 1L; flow.connectionStatus = "SUCCESS";
        return flow;
    }

    @Test void detectsRegularPeriodicCommunicationAndIncludesObservedEvidence() {
        List<FlowRecord> flows = new ArrayList<>();
        for (int i = 0; i < 7; i++) flows.add(flow(i * 30, 200));
        BeaconingSettings settings = new BeaconingSettings();
        settings.minimumObservations = 5;
        List<Alert> alerts = new BeaconingRule().detect(flows, settings, Set.of());
        assertEquals(1, alerts.size());
        assertEquals("Periodic Beaconing Detection", alerts.get(0).ruleName);
        assertEquals(0.0, alerts.get(0).observedMetric, 0.001);
        assertEquals("interval coefficient of variation", alerts.get(0).metricName);
        assertTrue(alerts.get(0).explanation.contains("mean period of 30.00 seconds"));
        assertEquals(7, alerts.get(0).matchedRecords);
        assertEquals(Integer.valueOf(443), alerts.get(0).dstPort);
        assertTrue(alerts.get(0).explanation.contains("not proof of command-and-control"));
    }

    @Test void beaconingRequiresEnoughRegularIntervalsAndHonoursAllowlist() {
        BeaconingSettings settings = new BeaconingSettings(); settings.minimumObservations = 5;
        assertTrue(new BeaconingRule().detect(List.of(flow(0, 1), flow(30, 1), flow(60, 1), flow(90, 1)), settings, Set.of()).isEmpty());
        List<FlowRecord> irregular = List.of(flow(0, 1), flow(10, 1), flow(20, 1), flow(45, 1), flow(80, 1), flow(130, 1), flow(200, 1));
        assertTrue(new BeaconingRule().detect(irregular, settings, Set.of()).isEmpty());
        List<FlowRecord> regular = new ArrayList<>(); for (int i = 0; i < 7; i++) regular.add(flow(i * 30, 1));
        assertTrue(new BeaconingRule().detect(regular, settings, Set.of("198.51.100.10")).isEmpty());
    }

    @Test void highVolumeRuleDetectsByteThresholdAndHonoursWindowAndMinimumRecords() {
        HighVolumeSettings settings = new HighVolumeSettings();
        settings.thresholdBytes = 1000; settings.windowSeconds = 60; settings.minimumRecords = 2;
        List<Alert> alerts = new HighVolumeTransferRule().detect(List.of(flow(0, 600), flow(30, 500)), settings, Set.of());
        assertEquals(1, alerts.size());
        assertEquals(1100.0, alerts.get(0).observedMetric, 0.001);
        assertEquals(2, alerts.get(0).matchedRecords);
        assertTrue(alerts.get(0).explanation.contains("not proof of data exfiltration"));
        assertTrue(new HighVolumeTransferRule().detect(List.of(flow(0, 600), flow(30, 399)), settings, Set.of()).isEmpty());
        assertTrue(new HighVolumeTransferRule().detect(List.of(flow(0, 600), flow(90, 600)), settings, Set.of()).isEmpty());
    }

    @Test void hostIntelligenceIncludesHostsWithoutAlertsAndFlowStatistics() {
        List<FlowRecord> flows = List.of(flow(0, 700), flow(10, 300));
        List<HostSummary> hosts = new HostIntelligenceService().summarize(flows, List.of());
        assertEquals(2, hosts.size());
        HostSummary source = hosts.stream().filter(h -> h.ip.equals("198.51.100.10")).findFirst().orElseThrow();
        assertEquals(2, source.sourceFlows);
        assertEquals(1000, source.bytesSent);
        assertEquals(2, source.totalFlows);
        assertEquals(2, source.protocolCounts.get("TCP"));
    }
}
