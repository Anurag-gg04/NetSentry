package com.netsentry.model;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Observed network activity summary for one address in an analyzed flow dataset. */
public class HostSummary {
    public String ip;
    public long sourceFlows, destinationFlows, totalFlows;
    public long bytesSent, bytesReceived, totalBytes;
    public String firstSeen, lastSeen;
    public int alertCount;
    public List<String> alertIds = new ArrayList<>();
    public Map<String, Integer> protocolCounts = new LinkedHashMap<>();
    public Map<String, Integer> sourcePortCounts = new LinkedHashMap<>();
    public Map<String, Integer> destinationPortCounts = new LinkedHashMap<>();
    public HostSummary() { }
    public HostSummary(String ip) { this.ip = ip; }
}
