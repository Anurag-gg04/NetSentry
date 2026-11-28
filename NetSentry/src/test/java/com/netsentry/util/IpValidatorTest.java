package com.netsentry.util;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;

class IpValidatorTest {

    @Test
    void canonicalizesIpv4AndRejectsAmbiguousLeadingZeroes() {
        assertEquals("192.0.2.1", IpValidator.canonicalize(" 192.0.2.1 "));
        assertFalse(IpValidator.isValid("192.000.2.1"));
        assertFalse(IpValidator.isValid("256.0.0.1"));
    }

    @Test
    void normalizesEquivalentIpv6Literals() {
        String compressed = IpValidator.canonicalize("::1");
        String expanded = IpValidator.canonicalize("0:0:0:0:0:0:0:1");
        assertNotNull(compressed);
        assertEquals(compressed, expanded);
    }

    @Test
    void rejectsHostnamesAndScopedIpv6Literals() {
        assertFalse(IpValidator.isValid("example.com"));
        assertFalse(IpValidator.isValid("fe80::1%3"));
        assertFalse(IpValidator.isValid("2001:db8:::1"));
    }
}
