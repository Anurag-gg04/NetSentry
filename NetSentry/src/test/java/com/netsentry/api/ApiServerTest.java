package com.netsentry.api;

import com.netsentry.config.RulesConfig;
import com.netsentry.util.Json;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import static org.junit.jupiter.api.Assertions.*;

class ApiServerTest {
    @TempDir Path temp;

    @Test void healthEndpointIsLoopbackAndUnknownRouteReturns404() throws Exception {
        String oldHost = System.getProperty("netsentry.host");
        String oldData = System.getProperty("netsentry.dataDir");
        System.setProperty("netsentry.host", "127.0.0.1");
        System.setProperty("netsentry.dataDir", temp.resolve("data").toString());
        ApiServer api = new ApiServer(0, new RulesConfig());
        api.start();
        try {
            HttpClient client = HttpClient.newHttpClient();
            HttpResponse<String> health = client.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + api.actualPort() + "/api/health")).GET().build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, health.statusCode());
            assertTrue(health.body().contains("UP"));
            assertTrue(health.body().contains("127.0.0.1"));
            HttpResponse<String> missing = client.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + api.actualPort() + "/api/nope")).GET().build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(404, missing.statusCode());
            HttpResponse<String> wrongMethod = client.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + api.actualPort() + "/api/health")).POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(405, wrongMethod.statusCode());
        } finally {
            api.stop(); restoreProperty("netsentry.host", oldHost); restoreProperty("netsentry.dataDir", oldData);
        }
    }

    @Test void analyzesSamplesPersistsReportsAndValidatesRuntimeConfiguration() throws Exception {
        String oldHost = System.getProperty("netsentry.host");
        String oldData = System.getProperty("netsentry.dataDir");
        System.setProperty("netsentry.host", "127.0.0.1");
        System.setProperty("netsentry.dataDir", temp.resolve("data-workflow").toString());
        ApiServer api = new ApiServer(0, new RulesConfig());
        api.start();
        try {
            HttpClient client = HttpClient.newHttpClient();
            String base = "http://127.0.0.1:" + api.actualPort();
            HttpResponse<String> first = client.send(HttpRequest.newBuilder(URI.create(base + "/api/analyze/sample"))
                    .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString("{\"sample\":\"port-scan.csv\"}")).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, first.statusCode(), first.body());
            assertTrue(first.body().contains("Port Scan Detection"));
            assertTrue(first.body().contains("\"hosts\""));

            HttpResponse<String> hosts = client.send(HttpRequest.newBuilder(URI.create(base + "/api/hosts")).GET().build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, hosts.statusCode());
            assertTrue(hosts.body().contains("198.51.100."));
            HttpResponse<String> history = client.send(HttpRequest.newBuilder(URI.create(base + "/api/history")).GET().build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, history.statusCode());
            var items = Json.mapper().readTree(history.body());
            assertEquals(1, items.size());
            String firstId = items.get(0).get("id").asText();
            HttpResponse<String> report = client.send(HttpRequest.newBuilder(URI.create(base + "/api/history/" + firstId)).GET().build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, report.statusCode());
            assertTrue(report.body().contains("Port Scan Detection"));

            HttpResponse<String> second = client.send(HttpRequest.newBuilder(URI.create(base + "/api/analyze/sample"))
                    .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString("{\"sample\":\"normal.csv\"}")).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, second.statusCode(), second.body());
            items = Json.mapper().readTree(client.send(HttpRequest.newBuilder(URI.create(base + "/api/history")).GET().build(), HttpResponse.BodyHandlers.ofString()).body());
            String secondId = items.get(0).get("id").asText();
            HttpResponse<String> comparison = client.send(HttpRequest.newBuilder(URI.create(base + "/api/history/compare?previousId=" + firstId + "&currentId=" + secondId)).GET().build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, comparison.statusCode(), comparison.body());
            assertTrue(comparison.body().contains("totalRecords"));

            RulesConfig updated = Json.mapper().readValue(client.send(HttpRequest.newBuilder(URI.create(base + "/api/rules")).GET().build(), HttpResponse.BodyHandlers.ofString()).body(), RulesConfig.class);
            updated.portScan.threshold = 7;
            HttpResponse<String> saved = client.send(HttpRequest.newBuilder(URI.create(base + "/api/rules"))
                    .header("Content-Type", "application/json").PUT(HttpRequest.BodyPublishers.ofString(Json.mapper().writeValueAsString(updated))).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, saved.statusCode(), saved.body());
            assertEquals(7, apiRules(client, base).portScan.threshold);
            updated.portScan.threshold = 0;
            HttpResponse<String> invalid = client.send(HttpRequest.newBuilder(URI.create(base + "/api/rules"))
                    .header("Content-Type", "application/json").PUT(HttpRequest.BodyPublishers.ofString(Json.mapper().writeValueAsString(updated))).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(400, invalid.statusCode());
            assertEquals(7, apiRules(client, base).portScan.threshold);

            HttpResponse<String> advancedSample = client.send(HttpRequest.newBuilder(URI.create(base + "/api/analyze/sample"))
                    .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString("{\"sample\":\"beacon-volume-demo.csv\"}")).build(), HttpResponse.BodyHandlers.ofString());
            assertEquals(200, advancedSample.statusCode(), advancedSample.body());
            assertTrue(advancedSample.body().contains("Periodic Beaconing Detection"));
            assertTrue(advancedSample.body().contains("High-Volume Transfer Anomaly"));
        } finally {
            api.stop(); restoreProperty("netsentry.host", oldHost); restoreProperty("netsentry.dataDir", oldData);
        }
    }

    private RulesConfig apiRules(HttpClient client, String base) throws Exception {
        return Json.mapper().readValue(client.send(HttpRequest.newBuilder(URI.create(base + "/api/rules")).GET().build(), HttpResponse.BodyHandlers.ofString()).body(), RulesConfig.class);
    }

    private static void restoreProperty(String name, String value) {
        if (value == null) System.clearProperty(name); else System.setProperty(name, value);
    }
}
