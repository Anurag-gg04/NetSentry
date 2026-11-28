package com.netsentry.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ConfigLoaderTest {
    @TempDir Path temp;

    @AfterEach
    void clearConfiguredPath() {
        System.clearProperty("netsentry.config");
    }

    @Test
    void invalidExplicitConfigurationUsesSafeDefaultsWithoutOverwritingFile() throws Exception {
        Path invalid = temp.resolve("rules.json");
        String original = "{not valid json";
        Files.writeString(invalid, original);
        System.setProperty("netsentry.config", invalid.toString());

        RulesConfig loaded = ConfigLoader.loadDefault();

        assertEquals(10, loaded.portScan.threshold);
        assertEquals("HIGH", loaded.portScan.severity);
        assertEquals(original, Files.readString(invalid));
    }

    @Test
    void validExplicitConfigurationLoadsAndPersistsAtomically() throws Exception {
        Path config = temp.resolve("rules.json");
        System.setProperty("netsentry.config", config.toString());
        RulesConfig settings = new RulesConfig();
        settings.portScan.threshold = 14;

        ConfigLoader.save(settings);
        RulesConfig loaded = ConfigLoader.loadDefault();

        assertEquals(14, loaded.portScan.threshold);
        try (var files = Files.list(temp)) {
            assertTrue(files.noneMatch(path -> path.getFileName().toString().endsWith(".tmp")));
        }
    }
}
