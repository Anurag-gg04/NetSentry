package com.netsentry.config;

import java.util.Locale;
import java.util.Set;

/** Settings for timestamp-based periodic communication analysis. */
public class BeaconingSettings {
    public boolean enabled = true;
    /** Minimum number of valid inter-arrival intervals required. */
    public int minimumObservations = 5;
    public int minimumIntervalSeconds = 5;
    public int maximumIntervalSeconds = 3600;
    /** Maximum coefficient of variation (standard deviation / mean). */
    public double regularityThreshold = 0.15;
    public String severity = "MEDIUM";

    public void validate() {
        if (minimumObservations < 3 || minimumObservations > 10000)
            throw new IllegalArgumentException("periodicBeaconing.minimumObservations must be in 3..10000");
        if (minimumIntervalSeconds < 1 || maximumIntervalSeconds < minimumIntervalSeconds || maximumIntervalSeconds > 86400)
            throw new IllegalArgumentException("periodicBeaconing interval bounds must be within 1..86400 seconds");
        if (!Double.isFinite(regularityThreshold) || regularityThreshold < 0 || regularityThreshold > 1)
            throw new IllegalArgumentException("periodicBeaconing.regularityThreshold must be in 0..1");
        if (severity == null || !Set.of("CRITICAL", "HIGH", "MEDIUM", "LOW").contains(severity.toUpperCase(Locale.ROOT)))
            throw new IllegalArgumentException("periodicBeaconing.severity must be CRITICAL, HIGH, MEDIUM, or LOW");
        severity = severity.toUpperCase(Locale.ROOT);
    }
}
