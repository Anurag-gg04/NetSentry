package com.netsentry.config;

import com.netsentry.util.Json;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

/** Loads validated settings and safely falls back without overwriting a bad user file. */
public final class ConfigLoader {
    private ConfigLoader() { }

    public static RulesConfig loadDefault() throws IOException {
        String explicit = System.getProperty("netsentry.config");
        if (explicit == null || explicit.isBlank()) explicit = System.getenv("NETSENTRY_CONFIG");

        Path candidate = null;
        if (explicit != null && !explicit.isBlank()) {
            try {
                candidate = Path.of(explicit);
            } catch (RuntimeException ex) {
                return defaults("configured path is invalid");
            }
            RulesConfig loaded = loadCandidate(candidate);
            return loaded == null ? defaults("configured file is missing or invalid") : loaded;
        }

        Path persisted = DataDirectory.root().resolve("rules.json");
        if (Files.exists(persisted)) {
            RulesConfig loaded = loadCandidate(persisted);
            return loaded == null ? defaults("saved runtime configuration is invalid") : loaded;
        }

        Path project = Path.of("config", "rules.json");
        if (Files.isRegularFile(project)) {
            RulesConfig loaded = loadCandidate(project);
            if (loaded != null) return loaded;
            return defaults("project configuration is invalid");
        }

        try (InputStream in = ConfigLoader.class.getResourceAsStream("/config/rules.json")) {
            if (in != null) {
                RulesConfig loaded = Json.mapper().readValue(in, RulesConfig.class);
                loaded.validate();
                return loaded;
            }
        } catch (Exception ex) {
            return defaults("packaged configuration is invalid");
        }
        return new RulesConfig();
    }

    private static RulesConfig loadCandidate(Path path) {
        if (!Files.isRegularFile(path)) return null;
        try {
            RulesConfig config = Json.mapper().readValue(Files.readAllBytes(path), RulesConfig.class);
            if (config == null) return null;
            config.validate();
            return config;
        } catch (Exception ex) {
            return null;
        }
    }

    private static RulesConfig defaults(String reason) {
        System.err.println("NetSentry: " + reason + "; safe default detection settings are active. The original file was left unchanged.");
        return new RulesConfig();
    }

    /** Persists runtime changes independently of the checked-in default configuration. */
    public static Path save(RulesConfig config) throws IOException {
        if (config == null) throw new IllegalArgumentException("Configuration is required");
        config.validate();
        String explicit = System.getProperty("netsentry.config");
        if (explicit == null || explicit.isBlank()) explicit = System.getenv("NETSENTRY_CONFIG");
        Path target;
        try {
            target = explicit == null || explicit.isBlank() ? DataDirectory.root().resolve("rules.json") : Path.of(explicit);
        } catch (RuntimeException ex) {
            throw new IOException("Configured rules path is invalid", ex);
        }
        target = target.toAbsolutePath().normalize();
        Path parent = target.getParent();
        if (parent == null) throw new IOException("Configuration path must have a parent directory");
        Files.createDirectories(parent);
        Path temp = Files.createTempFile(parent, "rules-", ".tmp");
        try {
            Files.writeString(temp, Json.mapper().writeValueAsString(config));
            try {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException ex) {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temp);
        }
        return target;
    }
}
