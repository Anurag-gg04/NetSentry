(() => {
  const NS = window.NetSentry;
  let entries = [];
  const el = (id) => document.getElementById(id);
  const known = (value) => value == null ? "Unknown" : NS.fmt(value);
  NS.loadHistory = async function () {
    try {
      entries = await NS.api("/api/history");
      renderHistory();
    } catch (error) {
      el("history-table-body").innerHTML = `<tr><td colspan="6" class="empty-cell">${NS.esc(error.message)}</td></tr>`;
      el("history-comparison").textContent = "History could not be loaded.";
    }
  };
  function renderHistory() {
    const body = el("history-table-body"); body.replaceChildren();
    const previous = el("history-previous"), current = el("history-current");
    const prevValue = previous.value, currValue = current.value;
    previous.replaceChildren(new Option("Select previous run", ""));
    current.replaceChildren(new Option("Select current run", ""));
    entries.forEach((entry) => {
      const label = `${NS.fmtDate(entry.timestamp)} · ${entry.datasetName || "analysis"} · ${entry.alertCount == null ? "unknown" : entry.alertCount} alerts`;
      previous.add(new Option(label, entry.id));
      current.add(new Option(label, entry.id));
      const tr = document.createElement("tr");
      tr.innerHTML = `<td>${NS.esc((entry.id || "").slice(0, 8))}<br><span class="muted">${NS.esc(entry.datasetName || "—")}</span></td><td>${NS.esc(NS.fmtDate(entry.timestamp))}</td><td>${known(entry.acceptedRecords)} / ${known(entry.totalRecords)}</td><td>${known(entry.alertCount)}</td><td>${entry.durationMs == null ? "Unknown" : `${NS.fmt(entry.durationMs)} ms`}</td><td><button class="text-btn history-export" data-id="${NS.esc(entry.id)}" data-format="json">JSON</button> · <button class="text-btn history-export" data-id="${NS.esc(entry.id)}" data-format="csv">CSV</button></td>`;
      body.appendChild(tr);
      tr.querySelectorAll(".history-export").forEach(button => button.addEventListener("click", () => downloadHistory(button.dataset.id, button.dataset.format)));
    });
    previous.value = entries.some(x => x.id === prevValue) ? prevValue : (entries.length > 1 ? entries[1].id : "");
    current.value = entries.some(x => x.id === currValue) ? currValue : (entries.length ? entries[0].id : "");
    if (!entries.length) body.innerHTML = '<tr><td colspan="6" class="empty-cell">No saved analyses yet. Run an analysis to create the first report.</td></tr>';
    if (entries.length < 2) el("history-comparison").textContent = "At least two saved reports are required for comparison.";
  }
  function metricRows(metrics) {
    return Object.entries(metrics || {}).map(([name, metric]) => {
      const prev = metric.previous == null ? "Unknown" : NS.fmt(metric.previous);
      const curr = metric.current == null ? "Unknown" : NS.fmt(metric.current);
      const diff = metric.difference == null ? "—" : (metric.difference > 0 ? "+" : "") + NS.fmt(metric.difference);
      const pct = metric.percentageChange == null ? "N/A" : `${metric.percentageChange > 0 ? "+" : ""}${Number(metric.percentageChange).toFixed(1)}%`;
      return `<tr><td>${NS.esc(name)}</td><td>${prev}</td><td>${curr}</td><td>${diff}</td><td>${pct}</td></tr>`;
    }).join("");
  }
  async function downloadHistory(id, format) {
    try {
      const data = await NS.api(`/api/history/${encodeURIComponent(id)}/export.${format}`);
      const content = format === "json" ? JSON.stringify(data, null, 2) : data;
      const blob = new Blob([content], { type: format === "json" ? "application/json" : "text/csv" });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `netsentry-${id}.${format}`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (error) { NS.toast(error.message, true); }
  }
  NS.compareHistory = async function () {
    const prev = el("history-previous").value;
    const curr = el("history-current").value;
    if (!prev || !curr || prev === curr) { NS.toast("Select two different saved analysis runs.", true); return; }
    try {
      const data = await NS.api(`/api/history/compare?previousId=${encodeURIComponent(prev)}&currentId=${encodeURIComponent(curr)}`);
      const host = el("history-comparison");
      const severity = Object.entries(data.severityDistribution || {}).map(([k,v]) => `<tr><td>${NS.esc(k)}</td><td>${v.previous ?? "Unknown"}</td><td>${v.current ?? "Unknown"}</td><td>${v.difference ?? "—"}</td></tr>`).join("");
      const rules = Object.entries(data.ruleDistribution || {}).map(([k,v]) => `<tr><td>${NS.esc(k)}</td><td>${v.previous ?? "Unknown"}</td><td>${v.current ?? "Unknown"}</td><td>${v.difference ?? "—"}</td></tr>`).join("");
      host.innerHTML = `<h3>Analysis comparison</h3><p class="muted">${NS.esc(NS.fmtDate(data.previousTimestamp))} → ${NS.esc(NS.fmtDate(data.currentTimestamp))}</p><div class="table-scroll"><table><thead><tr><th>Metric</th><th>Previous</th><th>Current</th><th>Difference</th><th>Change</th></tr></thead><tbody>${metricRows(data.metrics)}</tbody></table></div><div class="report-summary-grid"><div><h3>Severity distribution</h3><table><tbody>${severity || "<tr><td>No saved severity data</td></tr>"}</tbody></table></div><div><h3>Detection-rule distribution</h3><table><tbody>${rules || "<tr><td>No saved rule data</td></tr>"}</tbody></table></div></div>`;
    } catch (error) { NS.toast(error.message, true); }
  };
  document.addEventListener("DOMContentLoaded", () => {
    el("refresh-history").addEventListener("click", NS.loadHistory);
    el("compare-history").addEventListener("click", NS.compareHistory);
  });
})();
