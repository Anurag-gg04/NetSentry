package com.netsentry.config;

import java.nio.file.Path;

/** Resolves NetSentry's per-user writable data directory consistently. */
public final class DataDirectory {
    private DataDirectory() { }

    public static Path root() {
        String configured = System.getProperty("netsentry.dataDir");
        if (configured == null || configured.isBlank()) configured = System.getenv("NETSENTRY_DATA_DIR");
        if (configured == null || configured.isBlank()) configured = Path.of(System.getProperty("user.home"), ".netsentry").toString();
        return Path.of(configured).toAbsolutePath().normalize();
    }
}
