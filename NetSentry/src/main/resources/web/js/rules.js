(() => {
  const NS = window.NetSentry;
  const definitions = [
    { key: "portScan", name: "Port Scan Detection", description: "Distinct destination ports contacted by one source and target within a rolling time window.", fields: [{key:"threshold",label:"Unique ports threshold",type:"number",min:1},{key:"windowSeconds",label:"Window (seconds)",type:"number",min:1}] },
    { key: "connectionBurst", name: "Connection Burst Detection", description: "High flow-record count from one source within a rolling window.", fields: [{key:"threshold",label:"Flow threshold",type:"number",min:1},{key:"windowSeconds",label:"Window (seconds)",type:"number",min:1}] },
    { key: "failedConnections", name: "Repeated Failed Connections", description: "Repeated failed connection records between a source and destination.", fields: [{key:"threshold",label:"Failure threshold",type:"number",min:1},{key:"windowSeconds",label:"Window (seconds)",type:"number",min:1}] },
    { key: "trafficSpike", name: "Traffic Spike Detection", description: "Compares observed bucket counts against other buckets in the input dataset.", fields: [{key:"threshold",label:"Minimum bucket records",type:"number",min:1},{key:"bucketSeconds",label:"Bucket (seconds)",type:"number",min:1},{key:"baselineMultiplier",label:"Baseline multiplier",type:"number",min:1.01,step:0.1}] },
    { key: "hostSweep", name: "Host Sweep Detection", description: "One source contacting many distinct destination IP addresses in a short window.", fields: [{key:"threshold",label:"Unique hosts threshold",type:"number",min:1},{key:"windowSeconds",label:"Window (seconds)",type:"number",min:1}] },
    { key: "periodicBeaconing", name: "Periodic Beaconing Pattern", description: "Looks for repeated, regular timestamp intervals between the same endpoint pair. A pattern is not proof of command-and-control activity.", fields: [{key:"minimumObservations",label:"Minimum valid intervals",type:"number",min:3},{key:"minimumIntervalSeconds",label:"Minimum interval (seconds)",type:"number",min:1},{key:"maximumIntervalSeconds",label:"Maximum interval (seconds)",type:"number",min:1},{key:"regularityThreshold",label:"Interval coefficient-of-variation limit",type:"number",min:0,max:1,step:0.01}] },
    { key: "highVolumeTransfer", name: "High-Volume Transfer Anomaly", description: "Aggregates observed bytes by endpoint pair over a sliding window. An anomaly is not proof of data exfiltration.", fields: [{key:"thresholdBytes",label:"Absolute threshold (bytes)",type:"number",min:1},{key:"windowSeconds",label:"Window (seconds)",type:"number",min:1},{key:"minimumRecords",label:"Minimum records",type:"number",min:1}] },
  ];
  const esc = NS.esc;
  function input(rule, field, value) {
    return `<label class="filter-field"><span>${esc(field.label)}</span><input class="text-input" type="number" data-rule="${esc(rule.key)}" data-field="${esc(field.key)}" min="${field.min ?? 0}" ${field.max ? `max="${field.max}"` : ""} step="${field.step || 1}" value="${esc(value ?? "")}" required></label>`;
  }
  function severity(rule, value) {
    return `<label class="filter-field"><span>Severity</span><select class="select-field" data-rule="${esc(rule.key)}" data-field="severity"><option ${value === "CRITICAL" ? "selected" : ""}>CRITICAL</option><option ${value === "HIGH" ? "selected" : ""}>HIGH</option><option ${value === "MEDIUM" ? "selected" : ""}>MEDIUM</option><option ${value === "LOW" ? "selected" : ""}>LOW</option></select></label>`;
  }
  NS.renderRules = function (config) {
    if (!config) return;
    const host = document.getElementById("rules-grid");
    host.replaceChildren();
    definitions.forEach((rule) => {
      const settings = config[rule.key] || {};
      const card = document.createElement("article");
      card.className = "panel rule-card";
      card.innerHTML = `<div class="rule-card-top"><div><h2>${esc(rule.name)}</h2><p>${esc(rule.description)}</p></div><label class="rule-toggle"><input type="checkbox" data-rule="${esc(rule.key)}" data-field="enabled" ${settings.enabled ? "checked" : ""}> Enabled</label></div><div class="rule-values">${rule.fields.map(f => input(rule, f, settings[f.key])).join("")}${severity(rule, settings.severity || "MEDIUM")}</div>`;
      host.appendChild(card);
    });
    document.getElementById("allowlist-input").value = (config.allowlist || []).join(", ");
    document.getElementById("rules-loaded").textContent = "CONFIGURATION LOADED";
    const ruleFilter = document.getElementById("rule-filter");
    if (ruleFilter) {
      const selectedRule = ruleFilter.value;
      ruleFilter.replaceChildren(new Option("All rules", ""));
      definitions.forEach((rule) => ruleFilter.add(new Option(rule.name, rule.name)));
      ruleFilter.value = selectedRule;
    }
  };
  function collectConfig() {
    const next = structuredClone(NS.rules || {});
    definitions.forEach((rule) => {
      if (!next[rule.key]) next[rule.key] = {};
      const node = document.querySelector(`[data-rule="${rule.key}"][data-field="enabled"]`);
      next[rule.key].enabled = Boolean(node && node.checked);
      rule.fields.forEach((field) => {
        const control = document.querySelector(`[data-rule="${rule.key}"][data-field="${field.key}"]`);
        const value = Number(control.value);
        if (!Number.isFinite(value) || value < (field.min ?? 0) || (field.max != null && value > field.max))
          throw new Error(`${rule.name}: ${field.label} is outside the allowed range.`);
        next[rule.key][field.key] = field.step && field.step < 1 ? value : Math.trunc(value);
      });
      const sev = document.querySelector(`[data-rule="${rule.key}"][data-field="severity"]`);
      next[rule.key].severity = sev.value;
    });
    next.allowlist = document.getElementById("allowlist-input").value.split(",").map(x => x.trim()).filter(Boolean);
    return next;
  }
  async function saveRules() {
    const status = document.getElementById("rules-save-status");
    try {
      const next = collectConfig();
      const result = await NS.api("/api/rules", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(next) });
      NS.rules = result.data || result;
      NS.renderRules(NS.rules);
      status.textContent = "Saved. New settings apply to the next analysis.";
      NS.toast("Detection configuration saved");
    } catch (error) {
      status.textContent = error.message;
      NS.toast(error.message, true);
    }
  }
  async function resetRules() {
    if (!confirm("Reset every detection rule and allowlist to safe defaults?")) return;
    try {
      const result = await NS.api("/api/rules/reset", { method: "POST" });
      NS.rules = result.data || result;
      NS.renderRules(NS.rules);
      document.getElementById("rules-save-status").textContent = "Default configuration restored.";
      NS.toast("Detection defaults restored");
    } catch (error) { NS.toast(error.message, true); }
  }
  document.addEventListener("DOMContentLoaded", () => {
    document.getElementById("save-rules").addEventListener("click", saveRules);
    document.getElementById("reset-rules").addEventListener("click", resetRules);
    document.getElementById("save-api-token").addEventListener("click", () => {
      const token = document.getElementById("api-token-input").value.trim();
      if (token && token.length < 24) { NS.toast("API token must be at least 24 characters.", true); return; }
      if (token) sessionStorage.setItem("netsentryApiToken", token);
      else sessionStorage.removeItem("netsentryApiToken");
      document.getElementById("api-token-input").value = "";
      NS.toast(token ? "API token saved for this session" : "API token cleared");
    });
  });
})();
