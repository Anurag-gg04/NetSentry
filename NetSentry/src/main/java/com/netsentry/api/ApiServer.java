package com.netsentry.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.netsentry.config.ConfigLoader;
import com.netsentry.config.RulesConfig;
import com.netsentry.detection.AlertCorrelationService;
import com.netsentry.detection.DetectionEngine;
import com.netsentry.history.AnalysisComparisonService;
import com.netsentry.history.AnalysisHistoryEntry;
import com.netsentry.history.AnalysisHistoryService;
import com.netsentry.incidents.Incident;
import com.netsentry.incidents.IncidentService;
import com.netsentry.ingestion.FlowParser;
import com.netsentry.ingestion.ParseResult;
import com.netsentry.model.Alert;
import com.netsentry.model.AnalysisResult;
import com.netsentry.model.HostSummary;
import com.netsentry.reporting.ReportService;
import com.netsentry.util.Json;
import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/** Framework-free HTTP API and static dashboard server built on the JDK HttpServer. */
public final class ApiServer {
    public static final String VERSION = "2.0.0";
    private static final long MAX_BODY = FlowParser.MAX_FILE_BYTES;
    private final int port;
    private final AtomicReference<RulesConfig> config;
    private final FlowParser parser = new FlowParser();
    private final DetectionEngine engine = new DetectionEngine();
    private final AlertCorrelationService correlations = new AlertCorrelationService();
    private final AnalysisComparisonService comparisons = new AnalysisComparisonService();
    private final ReportService reports = new ReportService();
    private final AnalysisHistoryService history = new AnalysisHistoryService();
    private final IncidentService incidents = new IncidentService();
    private final AtomicReference<AnalysisResult> latest = new AtomicReference<>();
    private HttpServer server;
    private ThreadPoolExecutor executor;
    private Thread shutdownHook;
    private String bindHost;

    private static final List<Map<String, String>> SAMPLE_LIST = List.of(
            sample("normal.csv", "Normal mixed application traffic"),
            sample("port-scan.csv", "Synthetic scan across many destination ports"),
            sample("connection-burst.csv", "Synthetic high connection volume"),
            sample("failed-connections.csv", "Synthetic repeated failed connections"),
            sample("traffic-spike.csv", "Synthetic traffic spike against quiet baseline buckets"),
            sample("host-sweep.csv", "Synthetic source contacting many distinct destination hosts"),
            sample("beacon-volume-demo.csv", "Synthetic regular periodic flows with a high byte total"),
            sample("mixed.csv", "Normal and suspicious records together"),
            sample("normal.json", "Normal flow records in JSON format"),
            sample("malformed.csv", "Intentionally malformed records for validation testing"));

    public ApiServer(int port, RulesConfig initialConfig) {
        if (port < 0 || port > 65535) throw new IllegalArgumentException("Port must be in 0..65535");
        if (initialConfig == null) throw new IllegalArgumentException("Rules configuration is required");
        initialConfig.validate();
        this.port = port;
        this.config = new AtomicReference<>(initialConfig);
    }

    public synchronized void start() throws IOException {
        if (server != null) throw new IllegalStateException("NetSentry API server is already running");
        // Fail fast on weak configured secrets instead of returning request-time 500 errors.
        configuredToken();
        bindHost = configuredHost();
        server = HttpServer.create(new InetSocketAddress(bindHost, port), 64);
        server.createContext("/api/", this::handleApi);
        server.createContext("/", ApiServer::handleStatic);
        executor = new ThreadPoolExecutor(4, 16, 60, TimeUnit.SECONDS,
                new ArrayBlockingQueue<>(128), new ThreadPoolExecutor.CallerRunsPolicy());
        server.setExecutor(executor);
        try {
            AnalysisResult restored = history.latestReport();
            if (restored != null) latest.set(restored);
        } catch (IOException | IllegalArgumentException ex) {
            System.err.println("NetSentry: latest saved analysis could not be restored; history remains available.");
        }
        server.start();
        shutdownHook = new Thread(this::stop, "netsentry-shutdown");
        Runtime.getRuntime().addShutdownHook(shutdownHook);
        System.out.println("NetSentry " + VERSION + " dashboard on " + bindHost + ":" + server.getAddress().getPort());
        if (isExternalBinding()) System.out.println("NetSentry: non-loopback bind requested; configure NETSENTRY_API_TOKEN to enable authenticated write operations.");
        System.out.println("Press Ctrl+C to stop.");
    }

    public int actualPort() { return server == null ? port : server.getAddress().getPort(); }
    public String actualHost() { return bindHost == null ? configuredHost() : bindHost; }

    public synchronized void stop() {
        Thread hook = shutdownHook;
        shutdownHook = null;
        if (hook != null && Thread.currentThread() != hook) {
            try { Runtime.getRuntime().removeShutdownHook(hook); }
            catch (IllegalStateException ignored) { /* JVM shutdown is already in progress. */ }
        }
        if (server != null) {
            HttpServer active = server;
            server = null;
            active.stop(1);
        }
        if (executor != null) {
            ThreadPoolExecutor active = executor;
            executor = null;
            active.shutdown();
            try {
                if (!active.awaitTermination(5, TimeUnit.SECONDS)) active.shutdownNow();
            } catch (InterruptedException ex) {
                active.shutdownNow();
                Thread.currentThread().interrupt();
            }
        }
    }

    private void handleApi(HttpExchange exchange) throws IOException {
        addSecurityHeaders(exchange);
        String path = exchange.getRequestURI().getPath();
        String method = exchange.getRequestMethod().toUpperCase(Locale.ROOT);
        try {
            if (method.equals("OPTIONS")) {
                Headers headers = exchange.getResponseHeaders();
                headers.set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
                headers.set("Access-Control-Allow-Headers", "Content-Type, Authorization");
                send(exchange, 204, "", "text/plain; charset=utf-8");
                return;
            }
            if (!path.equals("/api/health")) requireApiAccess(exchange);
            if (path.equals("/api/health") && method.equals("GET")) {
                Map<String, Object> health = new LinkedHashMap<>();
                health.put("status", "UP"); health.put("version", VERSION);
                health.put("timestamp", Instant.now().toString()); health.put("host", actualHost());
                health.put("port", actualPort());
                health.put("writeAuthenticationRequired", isExternalBinding() || configuredToken() != null);
                json(exchange, 200, health); return;
            }
            if (path.equals("/api/stats") && method.equals("GET")) { sendStats(exchange); return; }
            if (path.equals("/api/alerts") && method.equals("GET")) { sendAlerts(exchange); return; }
            if (path.equals("/api/correlations") && method.equals("GET")) {
                AnalysisResult result = latest.get();
                json(exchange, 200, correlations.correlate(result == null ? List.of() : result.alerts)); return;
            }
            if (path.equals("/api/hosts") && method.equals("GET")) { sendHosts(exchange); return; }
            if (path.equals("/api/rules") && method.equals("GET")) { json(exchange, 200, config.get()); return; }
            if (path.equals("/api/rules") && method.equals("PUT")) {
                requireWriteAuthorization(exchange);
                JsonNode body = readJson(exchange);
                RulesConfig next = Json.mapper().treeToValue(body, RulesConfig.class);
                if (next == null) throw new IllegalArgumentException("Configuration JSON is required.");
                next.validate();
                ConfigLoader.save(next);
                config.set(next);
                json(exchange, 200, Map.of("success", true, "data", next)); return;
            }
            if (path.equals("/api/rules/reset") && method.equals("POST")) {
                requireWriteAuthorization(exchange);
                RulesConfig defaults = new RulesConfig();
                ConfigLoader.save(defaults);
                config.set(defaults);
                json(exchange, 200, Map.of("success", true, "data", defaults)); return;
            }
            if (path.equals("/api/samples") && method.equals("GET")) { json(exchange, 200, SAMPLE_LIST); return; }
            if (path.equals("/api/analyze") && method.equals("POST")) {
                requireWriteAuthorization(exchange); analyzeUpload(exchange); return;
            }
            if (path.equals("/api/analyze/sample") && method.equals("POST")) {
                requireWriteAuthorization(exchange); analyzeSample(exchange); return;
            }
            if (path.equals("/api/reports/latest") && method.equals("GET")) {
                AnalysisResult result = latest.get();
                if (result == null) json(exchange, 404, error("NO_REPORT", "No report is available. Run an analysis first."));
                else json(exchange, 200, result);
                return;
            }
            if (path.equals("/api/reports/latest.csv") && method.equals("GET")) {
                AnalysisResult result = latest.get();
                if (result == null) json(exchange, 404, error("NO_REPORT", "No report is available. Run an analysis first."));
                else {
                    exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"netsentry-alerts.csv\"");
                    send(exchange, 200, reports.alertsAsCsv(result.alerts), "text/csv; charset=utf-8");
                }
                return;
            }
            if (path.equals("/api/history") && method.equals("GET")) { json(exchange, 200, history.list()); return; }
            if (path.equals("/api/history/compare") && method.equals("GET")) { compareHistory(exchange); return; }
            if (path.startsWith("/api/history/") && path.endsWith("/export.csv") && method.equals("GET")) {
                String id = path.substring("/api/history/".length(), path.length() - "/export.csv".length());
                AnalysisResult result = history.getReport(id);
                if (result == null) json(exchange, 404, error("NOT_FOUND", "History record not found."));
                else {
                    exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"netsentry-" + safeFilename(id) + ".csv\"");
                    send(exchange, 200, reports.alertsAsCsv(result.alerts), "text/csv; charset=utf-8");
                }
                return;
            }
            if (path.startsWith("/api/history/") && path.endsWith("/export.json") && method.equals("GET")) {
                String id = path.substring("/api/history/".length(), path.length() - "/export.json".length());
                AnalysisResult result = history.getReport(id);
                if (result == null) json(exchange, 404, error("NOT_FOUND", "History record not found."));
                else json(exchange, 200, result);
                return;
            }
            if (path.startsWith("/api/history/") && (method.equals("GET") || method.equals("DELETE"))) {
                String id = path.substring("/api/history/".length());
                if (id.contains("/") || id.isBlank()) { json(exchange, 400, error("INVALID_ID", "Provide one analysis ID.")); return; }
                if (method.equals("DELETE")) {
                    requireWriteAuthorization(exchange);
                    if (history.delete(id)) json(exchange, 200, Map.of("success", true, "id", id));
                    else json(exchange, 404, error("NOT_FOUND", "History record not found."));
                } else {
                    AnalysisResult report = history.getReport(id);
                    if (report == null) json(exchange, 404, error("NOT_FOUND", "History record not found."));
                    else json(exchange, 200, report);
                }
                return;
            }
            if (path.equals("/api/incidents") && method.equals("GET")) { json(exchange, 200, incidents.list()); return; }
            if (path.equals("/api/incidents") && method.equals("POST")) {
                requireWriteAuthorization(exchange); createIncident(exchange); return;
            }
            if (path.startsWith("/api/incidents/") && (method.equals("PUT") || method.equals("DELETE"))) {
                requireWriteAuthorization(exchange);
                String id = path.substring("/api/incidents/".length());
                if (id.contains("/") || id.isBlank()) { json(exchange, 400, error("INVALID_ID", "Provide one incident ID.")); return; }
                if (method.equals("DELETE")) {
                    if (incidents.delete(id)) json(exchange, 200, Map.of("success", true, "id", id));
                    else json(exchange, 404, error("NOT_FOUND", "Incident not found."));
                } else {
                    JsonNode node = readJson(exchange);
                    Incident updated = incidents.update(id, textField(node, "status"), textField(node, "assignedTo"),
                            textField(node, "notes"), textField(node, "resolutionDetails"));
                    if (updated == null) json(exchange, 404, error("NOT_FOUND", "Incident not found."));
                    else json(exchange, 200, updated);
                }
                return;
            }
            if (isKnownPath(path)) {
                exchange.getResponseHeaders().set("Allow", allowedMethods(path));
                json(exchange, 405, error("METHOD_NOT_ALLOWED", "HTTP method is not supported for this endpoint."));
            } else json(exchange, 404, error("NOT_FOUND", "Unknown API endpoint."));
        } catch (RequestTooLarge ex) {
            json(exchange, 413, error("PAYLOAD_TOO_LARGE", ex.getMessage()));
        } catch (AuthorizationFailure ex) {
            json(exchange, ex.status, error(ex.code, ex.getMessage()));
        } catch (IllegalArgumentException ex) {
            json(exchange, 400, error("INVALID_REQUEST", safeMessage(ex)));
        } catch (IOException ex) {
            String message = safeMessage(ex);
            int status = message.startsWith("Unsupported file extension") || message.startsWith("Content-Type") ? 415 : 400;
            json(exchange, status, error("INPUT_ERROR", message));
        } catch (Exception ex) {
            System.err.println("NetSentry: request failed with " + ex.getClass().getSimpleName());
            json(exchange, 500, error("INTERNAL_ERROR", "The request could not be completed."));
        }
    }

    private void sendStats(HttpExchange exchange) throws IOException {
        AnalysisResult result = latest.get();
        if (result == null) { json(exchange, 200, Map.of("status", "empty", "message", "Analyse a dataset to see statistics.")); return; }
        Map<String, Object> stats = new LinkedHashMap<>();
        stats.put("status", result.status); stats.put("datasetName", result.datasetName);
        stats.put("analysisTimestamp", result.analysisTimestamp); stats.put("durationMs", result.durationMs);
        stats.put("totalRecords", result.totalRecords); stats.put("acceptedRecords", result.acceptedRecords);
        stats.put("rejectedRecords", result.rejectedRecords); stats.put("recordsPerSecond", Math.round(result.recordsPerSecond * 100.0) / 100.0);
        stats.put("alertCount", result.alertCount); stats.put("severityCounts", result.severityCounts);
        stats.put("trafficTrend", result.trafficTrend); stats.put("uniqueSourceIps", result.uniqueSourceIps);
        stats.put("uniqueDestinationIps", result.uniqueDestinationIps); stats.put("totalBytes", result.totalBytes);
        json(exchange, 200, stats);
    }

    private void sendAlerts(HttpExchange exchange) throws IOException {
        AnalysisResult result = latest.get();
        if (result == null || result.alerts == null) { json(exchange, 200, List.of()); return; }
        Map<String, String> query = query(exchange);
        String severity = query.getOrDefault("severity", "").toUpperCase(Locale.ROOT);
        String rule = query.getOrDefault("rule", "").toLowerCase(Locale.ROOT);
        String ip = query.getOrDefault("ip", "").toLowerCase(Locale.ROOT);
        List<Alert> selected = result.alerts.stream()
                .filter(alert -> severity.isBlank() || (alert.severity != null && alert.severity.equals(severity)))
                .filter(alert -> rule.isBlank() || (alert.ruleName != null && alert.ruleName.toLowerCase(Locale.ROOT).contains(rule)))
                .filter(alert -> ip.isBlank() || (alert.srcIp != null && alert.srcIp.toLowerCase(Locale.ROOT).contains(ip))
                        || (alert.dstIp != null && alert.dstIp.toLowerCase(Locale.ROOT).contains(ip)))
                .toList();
        json(exchange, 200, selected);
    }

    private void sendHosts(HttpExchange exchange) throws IOException {
        AnalysisResult result = latest.get();
        List<HostSummary> hosts = result == null || result.hosts == null ? List.of() : result.hosts;
        String ip = query(exchange).getOrDefault("ip", "").toLowerCase(Locale.ROOT);
        json(exchange, 200, hosts.stream().filter(host -> ip.isBlank() || host.ip.toLowerCase(Locale.ROOT).contains(ip)).toList());
    }

    private void compareHistory(HttpExchange exchange) throws IOException {
        Map<String, String> query = query(exchange);
        String previousId = query.getOrDefault("previousId", "");
        String currentId = query.getOrDefault("currentId", "");
        if (previousId.isBlank() || currentId.isBlank()) throw new IllegalArgumentException("previousId and currentId are required.");
        AnalysisHistoryEntry previous = history.get(previousId);
        AnalysisHistoryEntry current = history.get(currentId);
        if (previous == null || current == null) { json(exchange, 404, error("NOT_FOUND", "Both saved analysis records must exist.")); return; }
        json(exchange, 200, comparisons.compare(previous, current));
    }

    private void createIncident(HttpExchange exchange) throws IOException {
        JsonNode body = readJson(exchange);
        String alertId = textField(body, "alertId");
        if (alertId == null || alertId.isBlank()) throw new IllegalArgumentException("alertId is required.");
        AnalysisResult result = latest.get();
        if (result == null) throw new IllegalArgumentException("Analyze a dataset before creating an incident.");
        Alert alert = result.alerts == null ? null : result.alerts.stream().filter(a -> alertId.equals(a.id)).findFirst().orElse(null);
        if (alert == null) throw new IllegalArgumentException("The alert was not found in the latest analysis.");
        Incident incident = incidents.create(alert, textField(body, "title"));
        json(exchange, 201, incident);
    }

    private void analyzeUpload(HttpExchange exchange) throws IOException {
        Map<String, String> query = query(exchange);
        String filename = query.get("filename");
        String contentType = exchange.getRequestHeaders().getFirst("Content-Type");
        String lowerType = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);
        if (filename == null || filename.isBlank()) filename = lowerType.contains("json") ? "upload.json" : "upload.csv";
        String lowerName = filename.toLowerCase(Locale.ROOT);
        if (!(lowerName.endsWith(".csv") || lowerName.endsWith(".json"))) throw new IllegalArgumentException("filename must end with .csv or .json");
        if (lowerName.endsWith(".csv") && !(lowerType.startsWith("text/csv") || lowerType.startsWith("application/csv") || lowerType.startsWith("application/octet-stream") || lowerType.startsWith("text/plain")))
            throw new IOException("Content-Type must be text/csv, application/csv, or application/octet-stream for CSV uploads");
        if (lowerName.endsWith(".json") && !(lowerType.startsWith("application/json") || lowerType.startsWith("application/octet-stream") || lowerType.startsWith("text/plain")))
            throw new IOException("Content-Type must be application/json or application/octet-stream for JSON uploads");
        byte[] body = readLimited(exchange.getRequestBody());
        ParseResult parsed = parser.parse(body, filename);
        completeAnalysis(exchange, parsed, filename);
    }

    private void analyzeSample(HttpExchange exchange) throws IOException {
        JsonNode body = readJson(exchange);
        String sample = textField(body, "sample");
        if (sample == null || SAMPLE_LIST.stream().noneMatch(item -> sample.equals(item.get("name"))))
            throw new IllegalArgumentException("Choose a sample name returned by GET /api/samples");
        try (InputStream input = ApiServer.class.getResourceAsStream("/samples/" + sample)) {
            if (input == null) throw new IOException("Bundled sample is unavailable");
            completeAnalysis(exchange, parser.parse(readLimited(input), sample), "sample: " + sample);
        }
    }

    private void completeAnalysis(HttpExchange exchange, ParseResult parsed, String datasetName) throws IOException {
        AnalysisResult result = engine.analyze(parsed, datasetName, config.get());
        history.save(result);
        latest.set(result);
        json(exchange, 200, result);
    }

    private static JsonNode readJson(HttpExchange exchange) throws IOException {
        String contentType = exchange.getRequestHeaders().getFirst("Content-Type");
        if (contentType == null || !contentType.toLowerCase(Locale.ROOT).startsWith("application/json"))
            throw new IOException("Content-Type must be application/json");
        byte[] body = readLimited(exchange.getRequestBody());
        if (body.length == 0) throw new IllegalArgumentException("JSON request body is required");
        JsonNode node;
        try { node = Json.mapper().readTree(body); }
        catch (Exception ex) { throw new IllegalArgumentException("Malformed JSON request body"); }
        if (node == null || !node.isObject()) throw new IllegalArgumentException("JSON request body must be an object");
        return node;
    }

    private static String textField(JsonNode node, String field) {
        if (node == null || node.get(field) == null || node.get(field).isNull()) return null;
        JsonNode value = node.get(field);
        if (!value.isValueNode()) throw new IllegalArgumentException(field + " must be a string");
        return value.asText();
    }

    private static byte[] readLimited(InputStream input) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int count;
        while ((count = input.read(buffer)) != -1) {
            if ((long) output.size() + count > MAX_BODY) throw new RequestTooLarge("Request body exceeds the 10 MiB limit");
            output.write(buffer, 0, count);
        }
        return output.toByteArray();
    }

    private static Map<String, String> query(HttpExchange exchange) {
        Map<String, String> values = new LinkedHashMap<>();
        String raw = exchange.getRequestURI().getRawQuery();
        if (raw == null || raw.isBlank()) return values;
        for (String part : raw.split("&")) {
            String[] pair = part.split("=", 2);
            try { values.put(URLDecoder.decode(pair[0], StandardCharsets.UTF_8), pair.length > 1 ? URLDecoder.decode(pair[1], StandardCharsets.UTF_8) : ""); }
            catch (IllegalArgumentException ex) { throw new IllegalArgumentException("Query string contains invalid URL encoding"); }
        }
        return values;
    }

    private void requireApiAccess(HttpExchange exchange) throws AuthorizationFailure {
        String expected = configuredToken();
        if (expected == null) {
            if (isExternalBinding()) throw new AuthorizationFailure(503, "API_ACCESS_DISABLED", "Set NETSENTRY_API_TOKEN before exposing analysis data or write operations on a non-loopback interface.");
            return;
        }
        String header = exchange.getRequestHeaders().getFirst("Authorization");
        String supplied = header != null && header.startsWith("Bearer ") ? header.substring(7) : "";
        boolean valid = MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8), supplied.getBytes(StandardCharsets.UTF_8));
        if (!valid) throw new AuthorizationFailure(401, "UNAUTHORIZED", "A valid Bearer API token is required.");
    }

    private void requireWriteAuthorization(HttpExchange exchange) throws AuthorizationFailure {
        requireApiAccess(exchange);
    }

    private static String configuredToken() {
        String token = System.getenv("NETSENTRY_API_TOKEN");
        if (token == null || token.isBlank()) return null;
        if (token.length() < 24) throw new IllegalStateException("NETSENTRY_API_TOKEN must contain at least 24 characters");
        return token;
    }

    private boolean isExternalBinding() {
        try {
            java.net.InetAddress address = java.net.InetAddress.getByName(actualHost());
            return address.isAnyLocalAddress() || !address.isLoopbackAddress();
        } catch (Exception ex) { return true; }
    }

    private static String configuredHost() {
        String host = System.getProperty("netsentry.host");
        if (host == null || host.isBlank()) host = System.getenv("NETSENTRY_HOST");
        if (host == null || host.isBlank()) host = System.getenv("HOST"); // legacy hosting compatibility
        return host == null || host.isBlank() ? "127.0.0.1" : host.trim();
    }

    private static boolean isKnownPath(String path) {
        return path.equals("/api/health") || path.equals("/api/stats") || path.equals("/api/alerts")
                || path.equals("/api/correlations") || path.equals("/api/hosts") || path.equals("/api/rules")
                || path.equals("/api/rules/reset") || path.equals("/api/samples") || path.equals("/api/analyze")
                || path.equals("/api/analyze/sample") || path.equals("/api/reports/latest") || path.equals("/api/reports/latest.csv")
                || path.equals("/api/history") || path.startsWith("/api/history/") || path.equals("/api/incidents")
                || path.startsWith("/api/incidents/");
    }

    private static String allowedMethods(String path) {
        if (path.equals("/api/health") || path.equals("/api/stats") || path.equals("/api/alerts") || path.equals("/api/correlations") || path.equals("/api/hosts") || path.equals("/api/samples") || path.startsWith("/api/reports/")) return "GET, OPTIONS";
        if (path.equals("/api/rules")) return "GET, PUT, OPTIONS";
        if (path.equals("/api/rules/reset") || path.equals("/api/analyze") || path.equals("/api/analyze/sample") || path.equals("/api/incidents")) return path.equals("/api/incidents") ? "GET, POST, OPTIONS" : "POST, OPTIONS";
        if (path.equals("/api/history")) return "GET, OPTIONS";
        if (path.startsWith("/api/history/")) return "GET, DELETE, OPTIONS";
        if (path.startsWith("/api/incidents/")) return "PUT, DELETE, OPTIONS";
        return "OPTIONS";
    }

    private static void handleStatic(HttpExchange exchange) throws IOException {
        addSecurityHeaders(exchange);
        String method = exchange.getRequestMethod().toUpperCase(Locale.ROOT);
        if (!method.equals("GET") && !method.equals("HEAD")) {
            exchange.getResponseHeaders().set("Allow", "GET, HEAD, OPTIONS");
            json(exchange, 405, error("METHOD_NOT_ALLOWED", "Only GET and HEAD are supported for static assets.")); return;
        }
        String path = exchange.getRequestURI().getPath();
        if (path.equals("/")) path = "/index.html";
        if (path.indexOf('\0') >= 0 || path.contains("\\") || path.contains("..") || !path.startsWith("/")) {
            send(exchange, 400, "Bad path", "text/plain; charset=utf-8"); return;
        }
        String resource = "/web" + path;
        try (InputStream input = ApiServer.class.getResourceAsStream(resource)) {
            if (input == null) { send(exchange, 404, "Not found", "text/plain; charset=utf-8"); return; }
            byte[] bytes = readStaticLimited(input);
            exchange.getResponseHeaders().set("Cache-Control", "no-store");
            if (method.equals("HEAD")) {
                exchange.getResponseHeaders().set("Content-Type", mime(path));
                exchange.sendResponseHeaders(200, -1); exchange.close();
            } else sendBytes(exchange, 200, bytes, mime(path));
        }
    }

    private static byte[] readStaticLimited(InputStream input) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192]; int count;
        while ((count = input.read(buffer)) != -1) {
            if (output.size() + count > 5 * 1024 * 1024) throw new IOException("Static resource exceeds the 5 MiB limit");
            output.write(buffer, 0, count);
        }
        return output.toByteArray();
    }

    private static void addSecurityHeaders(HttpExchange exchange) {
        Headers headers = exchange.getResponseHeaders();
        String origin = exchange.getRequestHeaders().getFirst("Origin");
        if (origin != null && origin.matches("https?://(localhost|127\\.0\\.0\\.1)(:\\d+)?")) {
            headers.set("Access-Control-Allow-Origin", origin); headers.set("Vary", "Origin");
        }
        headers.set("X-Content-Type-Options", "nosniff"); headers.set("X-Frame-Options", "DENY");
        headers.set("Referrer-Policy", "no-referrer"); headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
        headers.set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'");
    }

    private static Map<String, Object> error(String code, String message) {
        return Map.of("success", false, "error", Map.of("code", code, "message", message == null ? "Request failed" : message));
    }
    private static String safeMessage(Exception ex) { return ex.getMessage() == null ? "Request failed" : ex.getMessage(); }
    private static String safeFilename(String value) { return value.replaceAll("[^a-zA-Z0-9-]", ""); }
    private static void json(HttpExchange exchange, int status, Object value) throws IOException { send(exchange, status, Json.mapper().writeValueAsString(value), "application/json; charset=utf-8"); }
    private static void send(HttpExchange exchange, int status, String body, String contentType) throws IOException { sendBytes(exchange, status, body.getBytes(StandardCharsets.UTF_8), contentType); }
    private static void sendBytes(HttpExchange exchange, int status, byte[] body, String contentType) throws IOException {
        Headers headers = exchange.getResponseHeaders(); headers.set("Content-Type", contentType); headers.set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(status, status == 204 ? -1 : body.length);
        if (status != 204) exchange.getResponseBody().write(body);
        exchange.close();
    }
    private static String mime(String path) {
        if (path.endsWith(".html")) return "text/html; charset=utf-8";
        if (path.endsWith(".css")) return "text/css; charset=utf-8";
        if (path.endsWith(".js")) return "application/javascript; charset=utf-8";
        if (path.endsWith(".svg")) return "image/svg+xml";
        if (path.endsWith(".json")) return "application/json; charset=utf-8";
        return "application/octet-stream";
    }
    private static Map<String, String> sample(String name, String description) {
        return Map.of("name", name, "description", description, "format", name.endsWith(".json") ? "JSON" : "CSV", "synthetic", "true");
    }

    private static final class RequestTooLarge extends IOException { RequestTooLarge(String message) { super(message); } }
    private static final class AuthorizationFailure extends Exception {
        final int status; final String code;
        AuthorizationFailure(int status, String code, String message) { super(message); this.status = status; this.code = code; }
    }
}
