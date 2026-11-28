package com.netsentry.incidents;

import com.netsentry.config.DataDirectory;
import com.netsentry.model.Alert;
import com.netsentry.util.Json;
import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

/** Stores incident cases as atomically replaced local JSON files. */
public class IncidentService {
    private final Path directory;
    private final Object lock = new Object();

    public IncidentService() { this.directory = DataDirectory.root().resolve("incidents").toAbsolutePath().normalize(); }
    public IncidentService(Path directory) { this.directory = directory.toAbsolutePath().normalize(); }

    public Incident create(Alert alert, String title) throws IOException {
        if (alert == null || alert.id == null || alert.id.isBlank()) throw new IllegalArgumentException("A valid alert is required.");
        if (title != null && title.length() > 200) throw new IllegalArgumentException("Incident title must be at most 200 characters.");
        synchronized (lock) { Incident incident = Incident.fromAlert(alert, title); write(incident); return incident; }
    }

    public List<Incident> list() throws IOException {
        synchronized (lock) {
            if (!Files.isDirectory(directory)) return List.of();
            List<Incident> incidents = new ArrayList<>();
            try (var paths = Files.list(directory)) {
                for (Path path : paths.filter(p -> p.getFileName().toString().matches("[0-9a-fA-F-]{36}\\.json")).toList()) {
                    try {
                        Incident incident = Json.mapper().readValue(path.toFile(), Incident.class);
                        if (incident.timeline == null) incident.timeline = new ArrayList<>();
                        incidents.add(incident);
                    } catch (Exception ex) { System.err.println("NetSentry: skipping malformed incident record " + path.getFileName()); }
                }
            }
            incidents.sort(Comparator.comparing((Incident i) -> i.updatedAt == null ? "" : i.updatedAt).reversed());
            return incidents;
        }
    }

    public Incident get(String id) throws IOException {
        synchronized (lock) {
            Path path = path(id);
            if (!Files.isRegularFile(path)) return null;
            Incident incident = Json.mapper().readValue(path.toFile(), Incident.class);
            if (incident.timeline == null) incident.timeline = new ArrayList<>();
            return incident;
        }
    }

    public Incident update(String id, String status, String assignedTo, String notes) throws IOException {
        return update(id, status, assignedTo, notes, null);
    }

    public Incident update(String id, String status, String assignedTo, String notes, String resolutionDetails) throws IOException {
        synchronized (lock) {
            Incident incident = get(id);
            if (incident == null) return null;
            if (incident.timeline == null) incident.timeline = new ArrayList<>();
            boolean changed = false;
            if (status != null) {
                String normalized = status.trim().toUpperCase(Locale.ROOT);
                if (!List.of("OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE").contains(normalized)) throw new IllegalArgumentException("status must be OPEN, INVESTIGATING, RESOLVED, or FALSE_POSITIVE.");
                if (!normalized.equals(incident.status)) {
                    incident.timeline.add(new Incident.Event("STATUS_CHANGED", Instant.now().toString(), incident.status + " → " + normalized));
                    incident.status = normalized; changed = true;
                }
            }
            if (assignedTo != null) {
                String value = assignedTo.trim().isEmpty() ? "Unassigned" : assignedTo.trim();
                if (value.length() > 100) throw new IllegalArgumentException("Assignee must be at most 100 characters.");
                if (!value.equals(incident.assignedTo)) {
                    incident.timeline.add(new Incident.Event("ASSIGNED", Instant.now().toString(), "Assignee changed to " + value));
                    incident.assignedTo = value; changed = true;
                }
            }
            if (notes != null) {
                if (notes.length() > 5000) throw new IllegalArgumentException("Notes must be at most 5000 characters.");
                String value = notes.trim();
                if (!value.equals(incident.notes)) {
                    incident.timeline.add(new Incident.Event("NOTE_UPDATED", Instant.now().toString(), "Investigation notes updated"));
                    incident.notes = value; changed = true;
                }
            }
            if (resolutionDetails != null) {
                if (resolutionDetails.length() > 2000) throw new IllegalArgumentException("Resolution details must be at most 2000 characters.");
                String value = resolutionDetails.trim();
                if (!value.equals(incident.resolutionDetails)) {
                    incident.timeline.add(new Incident.Event("RESOLUTION_UPDATED", Instant.now().toString(), value.isEmpty() ? "Resolution details cleared" : value));
                    incident.resolutionDetails = value; changed = true;
                }
            }
            if ("RESOLVED".equals(incident.status) && (incident.resolutionDetails == null || incident.resolutionDetails.isBlank()))
                throw new IllegalArgumentException("Resolution details are required when resolving an incident.");
            if (changed) { incident.updatedAt = Instant.now().toString(); write(incident); }
            return incident;
        }
    }

    /** Destructive deletion remains available for local case cleanup; there is no bulk-delete route. */
    public boolean delete(String id) throws IOException { synchronized (lock) { return Files.deleteIfExists(path(id)); } }

    private Path path(String id) {
        try { UUID.fromString(id); } catch (Exception ex) { throw new IllegalArgumentException("Provide a valid incident ID."); }
        Path resolved = directory.resolve(id + ".json").normalize();
        if (!resolved.getParent().equals(directory)) throw new IllegalArgumentException("Invalid incident ID.");
        return resolved;
    }

    private void write(Incident incident) throws IOException {
        Files.createDirectories(directory);
        Path target = path(incident.id);
        Path temp = Files.createTempFile(directory, "incident-", ".tmp");
        try {
            Json.mapper().writeValue(temp.toFile(), incident);
            try { Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE); }
            catch (AtomicMoveNotSupportedException ex) { Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING); }
        } finally { Files.deleteIfExists(temp); }
    }
}
