package com.netsentry.history;

import java.util.LinkedHashMap;
import java.util.Map;

/** Side-by-side metrics for two saved analysis summaries. */
public class AnalysisComparison {
    public String previousId;
    public String currentId;
    public String previousTimestamp;
    public String currentTimestamp;
    public Map<String, Metric> metrics = new LinkedHashMap<>();
    public Map<String, Metric> severityDistribution = new LinkedHashMap<>();
    public Map<String, Metric> ruleDistribution = new LinkedHashMap<>();

    public static class Metric {
        public Long previous;
        public Long current;
        public Long difference;
        /** Null when percentage change is undefined because the previous value is zero. */
        public Double percentageChange;
        public Metric() { }
        public Metric(Long previous, Long current) {
            this.previous = previous; this.current = current;
            if (previous == null || current == null) return;
            this.difference = current - previous;
            this.percentageChange = previous == 0 ? null : ((double) difference / previous) * 100.0;
        }
    }
}
