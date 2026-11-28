# NetSentry 2.0 API reference

Base URL by default: `http://127.0.0.1:8080`. JSON endpoints return `application/json`; exports return CSV or JSON. Successful report responses are the report data object. Errors use:

```json
{"success":false,"error":{"code":"VALIDATION_ERROR","message":"Invalid request"}}
```

## Server security

The default bind address is `127.0.0.1`. Set `NETSENTRY_HOST` to change it. The legacy `HOST` environment variable is a fallback for hosting environments. `PORT` or CLI `web --port` selects the listening port.

When binding to a non-loopback address, the API is disabled (except health) until `NETSENTRY_API_TOKEN` is configured with at least 24 characters. If a token is configured, all API routes other than health require `Authorization: Bearer <token>`, even on loopback. The UI prompts for the token and stores it in tab-scoped session storage. Keep the secret in deployment configuration, not in source files. CORS is restricted to localhost origins and is not an authentication control.

## Health and discovery

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/health` | Unauthenticated health, version, bind host/port and whether API token protection is required. |
| `GET` | `/api/samples` | List bundled synthetic sample names and metadata. |
| `GET` | `/api/rules` | Current validated configuration. |
| `PUT` | `/api/rules` | Validate and persist the complete rules configuration; changes apply to the next analysis. Requires JSON object. |
| `POST` | `/api/rules/reset` | Restore and persist safe default settings. |

Example rule update: send a full `RulesConfig` object returned by `GET /api/rules` with any desired fields modified. Unsupported/missing required configuration values and invalid IP/threshold/severity settings are rejected with `400`.

## Analysis and investigation data

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/stats` | Latest analysis counters, severity counts, traffic trend, byte totals and unique endpoint counts. |
| `GET` | `/api/alerts` | Latest alerts. Optional query parameters: `severity`, `rule` substring and `ip` substring. |
| `GET` | `/api/correlations` | Alert correlation groups for the latest report. |
| `GET` | `/api/hosts` | Host summaries derived from all accepted flow records. Optional `ip` substring. |
| `POST` | `/api/analyze?filename=flows.csv` | Raw CSV or JSON body. Extension in `filename` selects the parser. Content type must match CSV/JSON (or be `application/octet-stream`/`text/plain`). |
| `POST` | `/api/analyze/sample` | JSON body such as `{"sample":"port-scan.csv"}`. Only a name returned by `/api/samples` is accepted. |
| `GET` | `/api/reports/latest` | Full latest analysis result or `404` if no report exists. |
| `GET` | `/api/reports/latest.csv` | Alert-only CSV export for the latest result. |

Uploads are limited to 10 MiB and 500,000 flow records. A valid file may contain rejected rows; the analysis report includes rejection counts and validation messages.

## Saved history and comparison

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/history` | Compact saved report list, newest first. |
| `GET` | `/api/history/{id}` | Full saved `AnalysisResult` for the analysis ID. |
| `GET` | `/api/history/compare?previousId={id}&currentId={id}` | Compare two saved report summaries. |
| `GET` | `/api/history/{id}/export.json` | Full saved report JSON. |
| `GET` | `/api/history/{id}/export.csv` | Alert-only CSV for a saved report. |
| `DELETE` | `/api/history/{id}` | Delete one history index and matching full report. |

The default data root is `~/.netsentry`. Override it with `NETSENTRY_DATA_DIR` or `-Dnetsentry.dataDir=...`. Compact metadata is saved under `history/`; complete reports are saved under `reports/`. Legacy compact-only records remain retrievable as summary objects, but their original alert detail is unavailable. Comparison metrics with missing legacy data are returned as unknown; percentage change is `null` when the previous value is zero or unavailable.

## Incident cases

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/incidents` | List persisted incident cases. |
| `POST` | `/api/incidents` | Create a case from an alert in the latest analysis. |
| `PUT` | `/api/incidents/{id}` | Update one case. |
| `DELETE` | `/api/incidents/{id}` | Delete one case. |

Create example:

```json
{"alertId":"<alert-id>","title":"Review repeated failures"}
```

Update example:

```json
{"status":"INVESTIGATING","assignedTo":"Analyst A","notes":"Checked the relevant service logs."}
```

Allowed statuses: `OPEN`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE`. When changing a case to `RESOLVED`, include non-empty `resolutionDetails`. Status, assignment, note and resolution changes are added to a timestamped event timeline. Case JSON is stored under `~/.netsentry/incidents` by default.

## Error codes and methods

Known routes reject unsupported methods with `405 METHOD_NOT_ALLOWED` and an `Allow` header. Malformed JSON or invalid fields return `400`; missing resources return `404`; unsupported upload media types return `415`; bodies over 10 MiB return `413`; missing/invalid bearer tokens return `401`; non-loopback requests without a configured token receive `503 API_ACCESS_DISABLED`. Internal exceptions are logged by exception type only and return a generic `500 INTERNAL_ERROR` response.

## Evaluation

Evaluation is currently a CLI workflow rather than an API route:

```powershell
java -jar .\target\netsentry.jar evaluate --input .\samples\mixed.csv --labels .\samples\mixed-ground-truth.csv
```

The labelled CSV uses `srcIp,label` with `SUSPICIOUS` or `NORMAL`. Predictions are source IPs appearing in alerts. Metrics apply only to labelled hosts in that dataset; they should not be represented as general real-world accuracy.
