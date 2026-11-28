(() => {
  const NS = window.NetSentry;
  const STATUS_LABELS = {
    OPEN: "Open",
    INVESTIGATING: "Investigating",
    RESOLVED: "Resolved",
    FALSE_POSITIVE: "False positive",
  };
  let incidents = [];
  let selectedIncidentId = null;
  const el = (id) => document.getElementById(id);
  NS.renderHosts = function () {
    const values = Array.isArray(NS.result?.hosts) ? NS.result.hosts : [];
    const body = el("hosts-table-body");
    if (!body) return;
    el("host-count").textContent = NS.fmt(values.length);
    el("host-source-count").textContent = NS.fmt(values.filter(h => (h.sourceFlows || 0) > 0).length);
    el("host-destination-count").textContent = NS.fmt(values.filter(h => (h.destinationFlows || 0) > 0).length);
    el("host-high-count").textContent = NS.fmt((NS.alerts || []).filter(a => a.severity === "HIGH").length);
    body.replaceChildren();
    const q = (el("host-search")?.value || "").trim().toLowerCase();
    const shown = values.filter(h => String(h.ip || "").toLowerCase().includes(q));
    if (!shown.length) {
      body.innerHTML = `<tr><td colspan="7" class="empty-cell">${values.length ? "No hosts match this search." : "Analyze a dataset to populate host intelligence."}</td></tr>`;
      return;
    }
    shown.forEach(h => {
      const tr = document.createElement("tr");
      tr.className = "clickable-row";
      const roles = [h.sourceFlows > 0 ? "Source" : "", h.destinationFlows > 0 ? "Destination" : ""].filter(Boolean).join(" / ") || "Observed";
      tr.innerHTML = `<td class="ip-cell">${NS.esc(h.ip)}</td><td>${NS.esc(roles)}</td><td>${NS.fmt(h.totalFlows)}</td><td>${NS.fmt(h.totalBytes)} B</td><td>${NS.fmt(h.alertCount)}</td><td>${NS.esc(NS.fmtDate(h.lastSeen))}</td><td>${NS.esc(Object.keys(h.protocolCounts || {}).join(", ") || "—")}</td>`;
      tr.addEventListener("click", () => showHost(h));
      body.appendChild(tr);
    });
  };
  function showHost(host) {
    const detail = el("host-detail");
    const related = (NS.alerts || []).filter(a => host.alertIds?.includes(a.id));
    const ports = (values) => Object.entries(values || {}).map(([port,count]) => `${NS.esc(port)} (${NS.fmt(count)})`).join(", ") || "—";
    const protocols = Object.entries(host.protocolCounts || {}).map(([name,count]) => `${NS.esc(name)}: ${NS.fmt(count)}`).join(" · ") || "—";
    detail.innerHTML = `<div class="panel-heading"><div><h2>${NS.esc(host.ip)}</h2><p class="muted">Observed across ${NS.fmt(host.totalFlows)} flow endpoint(s) · ${NS.fmt(related.length)} related alert(s)</p></div><button class="secondary-btn" id="host-open-alerts">View alerts</button></div><div class="report-summary-grid"><div class="report-metric"><span>Source flows</span><strong>${NS.fmt(host.sourceFlows)}</strong></div><div class="report-metric"><span>Destination flows</span><strong>${NS.fmt(host.destinationFlows)}</strong></div><div class="report-metric"><span>Bytes sent</span><strong>${NS.fmt(host.bytesSent)}</strong></div><div class="report-metric"><span>Bytes received</span><strong>${NS.fmt(host.bytesReceived)}</strong></div><div class="report-metric"><span>First seen</span><strong>${NS.esc(NS.fmtDate(host.firstSeen))}</strong></div><div class="report-metric"><span>Last seen</span><strong>${NS.esc(NS.fmtDate(host.lastSeen))}</strong></div></div><div class="detail-block"><h3>Observed protocols</h3><p>${protocols}</p><h3>Top destination ports</h3><p>${ports(host.destinationPortCounts)}</p><h3>Top source ports</h3><p>${ports(host.sourcePortCounts)}</p></div><div class="detail-block"><h3>Related alert evidence</h3>${related.length ? `<div class="table-scroll"><table><thead><tr><th>Severity</th><th>Rule</th><th>Observed</th><th>Detected</th></tr></thead><tbody>${related.map(a => `<tr><td>${NS.esc(a.severity)}</td><td>${NS.esc(a.ruleName)}</td><td>${NS.esc(a.observedMetric)} ${NS.esc(a.metricName)}</td><td>${NS.esc(NS.fmtDate(a.detectionTimestamp))}</td></tr>`).join("")}</tbody></table></div>` : `<p class="muted">No alert is associated with this host in the latest analysis.</p>`}</div><p class="helper-text">These are observations from uploaded flow records only. They do not establish asset ownership, device identity or compromise.</p>`;
    el("host-open-alerts").addEventListener("click", () => {
      NS.navigate("alerts");
      el("ip-filter").value = host.ip;
      NS.renderAlerts();
    });
  }
  NS.loadIncidents = async function () {
    try {
      incidents = await NS.api("/api/incidents");
    } catch (e) {
      incidents = [];
      NS.toast(`Could not load incidents: ${e.message}`, true);
    }
    NS.renderIncidents();
  };
  NS.renderIncidents = function () {
    el("nav-incident-count").textContent = NS.fmt(incidents.length);
    el("incident-total").textContent = NS.fmt(incidents.length);
    el("incident-open").textContent = NS.fmt(
      incidents.filter((i) => i.status === "OPEN").length,
    );
    el("incident-investigating").textContent = NS.fmt(
      incidents.filter((i) => i.status === "INVESTIGATING").length,
    );
    el("incident-closed").textContent = NS.fmt(
      incidents.filter((i) => ["RESOLVED", "FALSE_POSITIVE"].includes(i.status))
        .length,
    );
    const activeCount = incidents.filter(i => ["OPEN", "INVESTIGATING"].includes(i.status)).length;
    if (el("metric-active-incidents")) el("metric-active-incidents").textContent = NS.fmt(activeCount);
    const filter = el("incident-status-filter")?.value || "";
    const body = el("incidents-table-body");
    body.replaceChildren();
    const shown = incidents.filter((i) => !filter || i.status === filter);
    if (!shown.length) {
      body.innerHTML = `<tr><td colspan="7" class="empty-cell">${incidents.length ? "No incidents match this status." : "No incidents yet. Open an alert and choose Create incident."}</td></tr>`;
      el("incident-editor-content").textContent = "No incident selected.";
      return;
    }
    shown.forEach((i) => {
      const tr = document.createElement("tr");
      tr.className = "clickable-row";
      tr.classList.toggle("selected", i.id === selectedIncidentId);
      tr.innerHTML = `<td><span class="severity-pill ${NS.esc(i.severity)}">${NS.esc(i.severity)}</span></td><td>${NS.esc(i.title)}</td><td class="ip-cell">${NS.esc(i.srcIp)}</td><td><span class="status-pill status-${NS.esc(i.status)}">${NS.esc(STATUS_LABELS[i.status] || i.status)}</span></td><td>${NS.esc(i.assignedTo || "Unassigned")}</td><td>${NS.esc(NS.fmtDate(i.updatedAt))}</td><td><button class="icon-btn incident-delete" title="Delete incident" aria-label="Delete incident">×</button></td>`;
      tr.addEventListener("click", (e) => {
        if (e.target.closest(".incident-delete")) return;
        selectedIncidentId = i.id;
        NS.renderIncidents();
      });
      tr.querySelector(".incident-delete").addEventListener(
        "click",
        async (e) => {
          e.stopPropagation();
          if (!confirm("Delete this incident permanently?")) return;
          try {
            await NS.api(`/api/incidents/${encodeURIComponent(i.id)}`, {
              method: "DELETE",
            });
            incidents = incidents.filter((x) => x.id !== i.id);
            if (selectedIncidentId === i.id) selectedIncidentId = null;
            NS.renderIncidents();
            NS.toast("Incident deleted");
          } catch (err) {
            NS.toast(err.message, true);
          }
        },
      );
      body.appendChild(tr);
    });
    const selected = shown.find((i) => i.id === selectedIncidentId) || shown[0];
    selectedIncidentId = selected.id;
    renderIncidentEditor(selected);
  };
  function renderIncidentEditor(i) {
    el("incident-editor-content").innerHTML =
      `<form id="incident-edit-form" class="incident-form"><div class="detail-severity-row"><span class="severity-pill ${NS.esc(i.severity)}">${NS.esc(i.severity)}</span><span class="panel-tag">${NS.esc(i.id.slice(0, 8))}</span></div><h3>${NS.esc(i.title)}</h3><p class="muted">${NS.esc(i.ruleName)} · ${NS.esc(i.srcIp)} → ${NS.esc(i.dstIp)}</p><label class="field-label" for="edit-status">Status</label><select class="select-field" id="edit-status"><option value="OPEN">Open</option><option value="INVESTIGATING">Investigating</option><option value="RESOLVED">Resolved</option><option value="FALSE_POSITIVE">False positive</option></select><label class="field-label" for="edit-assignee">Assigned to</label><input class="text-input" id="edit-assignee" maxlength="100" value="${NS.esc(i.assignedTo || "")}" placeholder="Analyst name"><label class="field-label" for="edit-notes">Investigation notes</label><textarea class="text-input notes-input" id="edit-notes" maxlength="5000" placeholder="Evidence checked, findings, next steps…">${NS.esc(i.notes || "")}</textarea><label class="field-label" for="edit-resolution">Resolution details (required when status is Resolved)</label><textarea class="text-input notes-input" id="edit-resolution" maxlength="2000" placeholder="Document why the case is resolved…">${NS.esc(i.resolutionDetails || "")}</textarea><p class="helper-text">Created ${NS.esc(NS.fmtDate(i.createdAt))}</p><button class="primary-btn full-width" type="submit">Save case updates</button><div class="muted" id="incident-save-status" role="status"></div></form><div class="detail-block incident-timeline"><h3>Investigation timeline</h3>${(i.timeline || []).length ? `<ol>${i.timeline.map(event => `<li><strong>${NS.esc(event.type)}</strong> · ${NS.esc(NS.fmtDate(event.timestamp))}<p>${NS.esc(event.detail)}</p></li>`).join("")}</ol>` : `<p class="muted">No timeline events were recorded in this case.</p>`}</div>`;
    el("edit-status").value = i.status;
    el("incident-edit-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const button = e.currentTarget.querySelector('button[type="submit"]');
      button.disabled = true;
      try {
        const updated = await NS.api(
          `/api/incidents/${encodeURIComponent(i.id)}`,
          {
            method: "PUT",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              status: el("edit-status").value,
              assignedTo: el("edit-assignee").value,
              notes: el("edit-notes").value,
              resolutionDetails: el("edit-resolution").value,
            }),
          },
        );
        incidents = incidents.map((x) => (x.id === updated.id ? updated : x));
        NS.renderIncidents();
        NS.toast("Incident updated");
      } catch (err) {
        el("incident-save-status").textContent = err.message;
        NS.toast(err.message, true);
        button.disabled = false;
      }
    });
  }
  NS.createIncident = async function (alert) {
    try {
      const existing = incidents.find(
        (i) =>
          i.alertId === alert.id &&
          !["RESOLVED", "FALSE_POSITIVE"].includes(i.status),
      );
      if (existing) {
        NS.navigate("incidents");
        selectedIncidentId = existing.id;
        await NS.loadIncidents();
        NS.toast("An active incident already exists for this alert");
        return;
      }
      const created = await NS.api("/api/incidents", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ alertId: alert.id }),
      });
      incidents.unshift(created);
      selectedIncidentId = created.id;
      NS.navigate("incidents");
      NS.renderIncidents();
      NS.toast("Incident created");
    } catch (e) {
      NS.toast(`Could not create incident: ${e.message}`, true);
    }
  };
  document.addEventListener("DOMContentLoaded", () => {
    el("host-search").addEventListener("input", () => NS.renderHosts());
    el("refresh-hosts").addEventListener("click", async () => {
      try {
        await NS.refreshFromApi();
        NS.renderHosts();
        NS.toast("Host intelligence refreshed");
      } catch (e) {
        NS.toast(e.message, true);
      }
    });
    el("refresh-incidents").addEventListener("click", () => NS.loadIncidents());
    el("incident-status-filter").addEventListener("change", () =>
      NS.renderIncidents(),
    );
  });
})();
