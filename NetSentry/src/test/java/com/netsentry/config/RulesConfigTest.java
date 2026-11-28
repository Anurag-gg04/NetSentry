package com.netsentry.config;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class RulesConfigTest {

    @Test void acceptsDefaultConfig() {
        assertDoesNotThrow(() -> new RulesConfig().validate());
    }

    @Test void rejectsInvalidHostSweepThreshold() {
        RulesConfig c=new RulesConfig();
        c.hostSweep.threshold=0;
        assertThrows(IllegalArgumentException.class, c::validate);
    }

    @Test void rejectsNegativeThreshold() {
        RulesConfig c=new RulesConfig();
        c.portScan.threshold=-1;
        assertThrows(IllegalArgumentException.class, c::validate);
    }

    @Test void rejectsUnknownSeverity() {
        RulesConfig c=new RulesConfig();
        c.failedConnections.severity="URGENT";
        assertThrows(IllegalArgumentException.class, c::validate);
        c.failedConnections.severity="CRITICAL";
        assertDoesNotThrow(c::validate);
    }

    @Test void rejectsMalformedAllowlistIp() {
        RulesConfig c=new RulesConfig();
        c.allowlist.add("999.1.1.1");
        assertThrows(IllegalArgumentException.class, c::validate);
    }

    @Test void validatesNewDetectionSettings() {
        RulesConfig config = new RulesConfig();
        config.periodicBeaconing.minimumObservations = 2;
        assertThrows(IllegalArgumentException.class, config::validate);
        config = new RulesConfig();
        config.highVolumeTransfer.thresholdBytes = 0;
        assertThrows(IllegalArgumentException.class, config::validate);
    }

    @Test void canonicalizesAndDeduplicatesAllowlistAddresses() {
        RulesConfig config = new RulesConfig();
        config.allowlist.add("0:0:0:0:0:0:0:1");
        config.validate();
        assertEquals(2, config.allowlist.size());
        assertEquals(com.netsentry.util.IpValidator.canonicalize("::1"), config.allowlist.get(1));
    }

    @Test void rejectsBadBaselineMultiplier() {
        RulesConfig c=new RulesConfig();
        c.trafficSpike.baselineMultiplier=1;
        assertThrows(IllegalArgumentException.class, c::validate);
    }
}
