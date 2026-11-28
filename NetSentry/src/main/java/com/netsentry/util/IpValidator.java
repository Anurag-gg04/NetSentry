package com.netsentry.util;

import java.net.InetAddress;
import java.util.Locale;

/** Validates and normalizes IP literals without accepting hostnames or DNS lookups. */
public final class IpValidator {
    private IpValidator() { }

    public static boolean isValid(String value) {
        return canonicalize(value) != null;
    }

    /**
     * Returns a stable literal representation for allowlist comparisons, or null for invalid input.
     * IPv4 octets with ambiguous leading zeroes are rejected. IPv6 is normalized by the JDK parser.
     */
    public static String canonicalize(String value) {
        if (value == null || value.isBlank() || value.length() > 45) return null;
        String ip = value.trim();
        if (ip.contains(":")) {
            if (!ip.matches("[0-9a-fA-F:.]+")) return null;
            try {
                byte[] address = InetAddress.getByName(ip).getAddress();
                if (address.length != 16) return null;
                return InetAddress.getByAddress(address).getHostAddress().toLowerCase(Locale.ROOT);
            } catch (Exception ignored) {
                return null;
            }
        }
        String[] parts = ip.split("\\.", -1);
        if (parts.length != 4) return null;
        int[] octets = new int[4];
        for (int i = 0; i < parts.length; i++) {
            String part = parts[i];
            if (part.isEmpty() || !part.matches("\\d{1,3}") || (part.length() > 1 && part.charAt(0) == '0')) return null;
            try {
                octets[i] = Integer.parseInt(part);
                if (octets[i] < 0 || octets[i] > 255) return null;
            } catch (NumberFormatException ex) {
                return null;
            }
        }
        return octets[0] + "." + octets[1] + "." + octets[2] + "." + octets[3];
    }
}
