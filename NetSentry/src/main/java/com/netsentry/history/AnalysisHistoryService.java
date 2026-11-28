package com.netsentry.history;

import com.netsentry.model.AnalysisResult;
import com.netsentry.util.Json;
import com.netsentry.config.DataDirectory;
import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;

/** Persists compact history indexes and complete analysis reports outside the project directory. */
public final class AnalysisHistoryService {
    private final Path directory;
    private final Path reportsDirectory;

    public AnalysisHistoryService() {
        this.directory = DataDirectory.root().resolve("history").toAbsolutePath().normalize();
        this.reportsDirectory = DataDirectory.root().resolve("reports").toAbsolutePath().normalize();
    }

    public AnalysisHistoryService(Path directory) {
        this.directory = directory.toAbsolutePath().normalize();
        this.reportsDirectory = this.directory.resolveSibling("reports");
    }

    public synchronized AnalysisHistoryEntry save(AnalysisResult result) throws IOException {
        if (result == null || !"completed".equalsIgnoreCase(result.status)) throw new IllegalArgumentException("Only completed analyses can be saved");
        Files.createDirectories(directory);
        Files.createDirectories(reportsDirectory);
        AnalysisHistoryEntry entry = AnalysisHistoryEntry.from(result);
        Path reportPath = reportsDirectory.resolve(entry.id + ".json");
        Path target = pathFor(entry.id);
        writeAtomically(reportPath, Json.mapper().writeValueAsString(result), "report-");
        try {
            writeAtomically(target, Json.mapper().writeValueAsString(entry), "analysis-");
        } catch (IOException failure) {
            Files.deleteIfExists(reportPath);
            throw failure;
        }
        return entry;
    }

    public synchronized List<AnalysisHistoryEntry> list() throws IOException {
        if (!Files.isDirectory(directory)) return List.of();
        List<AnalysisHistoryEntry> entries = new ArrayList<>();
        try (Stream<Path> files = Files.list(directory)) {
            for (Path file : files.filter(p -> p.getFileName().toString().matches("[0-9a-fA-F-]{36}\\.json")).toList()) {
                try {
                    entries.add(Json.mapper().readValue(Files.readAllBytes(file), AnalysisHistoryEntry.class));
                } catch (Exception ex) {
                    System.err.println("NetSentry: skipping malformed history record " + file.getFileName());
                }
            }
        }
        entries.sort(Comparator.comparing((AnalysisHistoryEntry e) -> e.timestamp == null ? "" : e.timestamp).reversed());
        return entries;
    }

    public synchronized AnalysisHistoryEntry get(String id) throws IOException {
        Path file = pathFor(id);
        if (!Files.isRegularFile(file)) return null;
        try {
            return Json.mapper().readValue(Files.readAllBytes(file), AnalysisHistoryEntry.class);
        } catch (Exception ex) {
            throw new IOException("History record is malformed: " + id, ex);
        }
    }

    public synchronized boolean delete(String id) throws IOException {
        boolean indexDeleted = Files.deleteIfExists(pathFor(id));
        boolean reportDeleted = Files.deleteIfExists(reportPathFor(id));
        return indexDeleted || reportDeleted;
    }

    public synchronized Path export(String id, Path output) throws IOException {
        AnalysisResult report = getReport(id);
        if (report == null) throw new IOException("No history record found for ID: " + id);
        Path target = output.toAbsolutePath().normalize();
        if (target.getParent() != null) Files.createDirectories(target.getParent());
        Path parent = target.getParent();
        Path temp = Files.createTempFile(parent == null ? directory : parent, "history-export-", ".tmp");
        try {
            Files.writeString(temp, Json.mapper().writeValueAsString(report));
            try { Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE); }
            catch (AtomicMoveNotSupportedException ex) { Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING); }
        } finally { Files.deleteIfExists(temp); }
        return target;
    }


    public synchronized com.netsentry.model.AnalysisResult getReport(String id) throws IOException {
        Path report = reportPathFor(id);
        if (Files.isRegularFile(report)) {
            try { return Json.mapper().readValue(Files.readAllBytes(report), com.netsentry.model.AnalysisResult.class); }
            catch (Exception ex) { throw new IOException("Saved analysis report is malformed: " + id, ex); }
        }
        AnalysisHistoryEntry entry = get(id);
        if (entry == null) return null;
        com.netsentry.model.AnalysisResult legacy = new com.netsentry.model.AnalysisResult();
        legacy.datasetName = entry.datasetName; legacy.analysisTimestamp = entry.timestamp;
        legacy.status = "summary-only";
        legacy.totalRecords = entry.totalRecords == null ? 0 : entry.totalRecords;
        legacy.acceptedRecords = entry.acceptedRecords == null ? 0 : entry.acceptedRecords;
        legacy.rejectedRecords = entry.rejectedRecords == null ? 0 : entry.rejectedRecords;
        legacy.alertCount = entry.alertCount == null ? 0 : entry.alertCount;
        legacy.durationMs = entry.durationMs == null ? 0 : entry.durationMs;
        legacy.severityCounts = entry.severityCounts == null ? new java.util.LinkedHashMap<>() : entry.severityCounts;
        legacy.ruleCounts = entry.ruleCounts == null ? new java.util.LinkedHashMap<>() : entry.ruleCounts;
        legacy.uniqueSourceIps = entry.uniqueSourceIps == null ? 0 : entry.uniqueSourceIps;
        legacy.uniqueDestinationIps = entry.uniqueDestinationIps == null ? 0 : entry.uniqueDestinationIps;
        return legacy;
    }

    public synchronized com.netsentry.model.AnalysisResult latestReport() throws IOException {
        List<AnalysisHistoryEntry> entries = list();
        return entries.isEmpty() ? null : getReport(entries.get(0).id);
    }

    private Path reportPathFor(String id) {
        try { UUID.fromString(id); } catch (Exception ex) { throw new IllegalArgumentException("Invalid analysis ID"); }
        Path path = reportsDirectory.resolve(id + ".json").normalize();
        if (!path.getParent().equals(reportsDirectory)) throw new IllegalArgumentException("Invalid analysis ID");
        return path;
    }

    private void writeAtomically(Path target, String content, String prefix) throws IOException {
        Path parent = target.getParent();
        Files.createDirectories(parent);
        Path temp = Files.createTempFile(parent, prefix, ".tmp");
        try {
            Files.writeString(temp, content);
            try { Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE); }
            catch (AtomicMoveNotSupportedException ex) { Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING); }
        } finally { Files.deleteIfExists(temp); }
    }

    private Path pathFor(String id) {
        try {
            UUID.fromString(id);
        } catch (Exception ex) {
            throw new IllegalArgumentException("Invalid analysis ID");
        }
        Path path = directory.resolve(id + ".json").normalize();
        if (!path.getParent().equals(directory)) throw new IllegalArgumentException("Invalid analysis ID");
        return path;
    }
}
