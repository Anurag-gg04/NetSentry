package com.netsentry.incidents;

import com.netsentry.model.Alert;
import java.time.Instant;
import java.util.UUID;

/** Case details copied from an alert for later triage. */
public class Incident {
    public String id;
    public String alertId;
    public String title;
    public String severity;
    public String srcIp;
    public String dstIp;
    public String ruleName;
    public String explanation;
    public String status;
    public String assignedTo;
    public String notes;
    public String resolutionDetails;
    public java.util.List<Event> timeline = new java.util.ArrayList<>();
    public String createdAt;
    public String updatedAt;

    public Incident() {
    }

    public static Incident fromAlert(Alert alert, String title) {
        Incident i = new Incident();
        i.id = UUID.randomUUID().toString();
        i.alertId = alert.id;
        i.title = title == null || title.isBlank() ? alert.ruleName + " — " + alert.srcIp : title.trim();
        i.severity = alert.severity;
        i.srcIp = alert.srcIp;
        i.dstIp = alert.dstIp;
        i.ruleName = alert.ruleName;
        i.explanation = alert.explanation;
        i.status = "OPEN";
        i.assignedTo = "Unassigned";
        i.notes = "";
        i.resolutionDetails = "";
        i.timeline.add(new Event("CREATED", Instant.now().toString(), "Incident created from alert " + alert.id));
        i.createdAt = Instant.now().toString();
        i.updatedAt = i.createdAt;
        return i;
    }

    public static class Event {
        public String type;
        public String timestamp;
        public String detail;
        public Event() { }
        public Event(String type, String timestamp, String detail) { this.type = type; this.timestamp = timestamp; this.detail = detail; }
    }
}
