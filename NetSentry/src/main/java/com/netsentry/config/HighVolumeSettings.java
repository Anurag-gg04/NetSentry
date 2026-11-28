package com.netsentry.config;

import java.util.Locale;
import java.util.Set;

/** Absolute, per-source/destination transfer threshold settings. */
public class HighVolumeSettings {
    public boolean enabled = true;
    public long thresholdBytes = 104857600L;
    public int windowSeconds = 300;
    public int minimumRecords = 2;
    public String severity = "HIGH";

    public void validate() {
        if (thresholdBytes < 1) throw new IllegalArgumentException("highVolumeTransfer.thresholdBytes must be positive");
        if (windowSeconds < 1 || windowSeconds > 86400)
            throw new IllegalArgumentException("highVolumeTransfer.windowSeconds must be in 1..86400");
        if (minimumRecords < 1 || minimumRecords > 100000)
            throw new IllegalArgumentException("highVolumeTransfer.minimumRecords must be in 1..100000");
        if (severity == null || !Set.of("CRITICAL", "HIGH", "MEDIUM", "LOW").contains(severity.toUpperCase(Locale.ROOT)))
            throw new IllegalArgumentException("highVolumeTransfer.severity must be CRITICAL, HIGH, MEDIUM, or LOW");
        severity = severity.toUpperCase(Locale.ROOT);
    }
}
