# Phase 11 observability and audit

## Read and replay events

Use a tenant session or short-lived OIDC bearer token with `audit:read`. All endpoints are under `/api/v1`.

| Endpoint | Behavior |
| --- | --- |
| `GET /events` | Lists committed security outbox events. |
| `GET /audit` | Lists audit evidence in ascending ledger sequence. `format=ndjson` requires `audit:export` and returns one JSON record per line. Export pagination uses the `X-Next-Cursor` response header. |
| `GET /events/stream` | Sends `security` SSE events and a heartbeat comment every 10 seconds. |
| `GET /traces/{id}` | Lists audit evidence for one server-generated trace ID. Responses to API requests include `X-Trace-Id`. |

List endpoints take `limit` from 1 to 100, an `after` event UUID from the same tenant, an inclusive `start`, an exclusive `end`, `severity`, and `event_type`. Supply UTC timestamps. JSON pages return `next_cursor` when there is another page. Use a fixed `end` time when exporting an active chain for verification.

Audit, event, and trace responses use `Cache-Control: no-store`. Configured browser origins can read `X-Trace-Id` and `X-Next-Cursor` from the response. Authenticated security scans are available at `/api/v1/security/scan` and record detections in the tenant event feed. Cookie-authenticated scan requests require `X-CSRF-Token`.

Start a stream from the current head or specify `?after=<event UUID>`. The initial `cursor` frame gives an event ID even when no new events arrive. Reconnect with `Last-Event-ID` and deduplicate by event ID. The stream uses the active tenant of a cookie session, rechecks stored session expiry and revocation, and rechecks membership and permission before loading each batch. Bearer authentication rechecks expiry and membership. IdP-side bearer revocation takes effect at JWT expiry unless the user's local access is revoked sooner. The all-zero stream cursor represents the start of a ledger. Set reverse-proxy idle timeouts above the heartbeat interval and disable response buffering for the stream path.

The audit feed starts polling the transactional outbox every 250 ms and backs off to one second while idle. It loads up to `AUDIT_STREAM_BATCH_SIZE` events at once and applies backpressure through ASGI writes. `AUDIT_STREAM_MAX_CONNECTIONS` caps audit and approval subscriptions together per API process. A saturated stream sends a `busy` event with a retry delay and closes. Audit streams close after `AUDIT_STREAM_SECONDS` or when access can no longer be verified. Each approval poll expires at most 100 approvals and loads at most 100 events.

## Integrity and checkpoints

Migration `0011` introduces a SHA-256 chain per tenant and a separate system chain for authentication attempts without a verified tenant. The system chain is accessible to authorized database operators. Tenant APIs never expose it. Legacy rows remain in storage and predate the new chain. Authorization evidence and its security outbox entry commit together. Denied authentication attempts may lack evidence during datastore outages, which the audit dependency metric records.

Use the PostgreSQL migration role for schema changes and a distinct non-owner, `NOSUPERUSER`, `NOBYPASSRLS` application role in operation. The migration revokes update, delete, and truncate privileges on audit evidence from the application role and prevents deleting a tenant through a cascading audit foreign key. SQLite supports development and testing with application-level append-only writes. Database owners and privileged operators retain administrative access.

Export ascending, unfiltered NDJSON from sequence 1 and concatenate the pages in order. Use the verifier in a trusted environment with externally held Ed25519 keys. Store signed checkpoints outside the database in an independently administered store.

```powershell
cd backend
python -m app.observability.checkpoints sign audit.ndjson --private-key signing-key.pem --key-id ops-1
python -m app.observability.checkpoints verify audit.ndjson --checkpoint checkpoint.json --public-key signing-public.pem
```

Save the signing command's JSON output as the checkpoint. On subsequent signing runs, supply the previous `--checkpoint` and its trusted `--public-key` to verify continuity before creating a new signature. A trusted checkpoint detects a rewritten prefix and truncation before its sequence. Records after the latest signed checkpoint depend on the database until another checkpoint is issued. Schedule checkpoints independently at the cadence required by your recovery objectives.

## Monitor the API

`OBSERVABILITY_METRICS_ENABLED=true` exposes Prometheus samples on `/metrics`. Staging and production require `OBSERVABILITY_METRICS_TOKEN` and a matching scrape bearer token from a secret store. Counters cover requests, threats, blocks, and dependency errors. Histograms cover scanner, policy, approval, tool, and database latency. Use Prometheus `up` to alert on loss of the API scrape and `/health/ready` to check PostgreSQL and Redis. Metrics are process-local. Scrape each replica and aggregate in Prometheus.

Set `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` to the full OTLP HTTP trace endpoint. Use a trusted HTTPS collector in deployed environments. The exporter uses a bounded queue. Missing SDK dependencies disable export and register a telemetry dependency error. The audit ledger and security checks continue to use their normal fail-closed paths. Collector delivery is best effort.

The localhost development profile includes Prometheus, Grafana, and an OpenTelemetry Collector. Configure three separate PostgreSQL passwords in `.env` as shown in `.env.example`, and apply migration `0011` with `agentshield_migrator` before starting the profile. On a fresh Compose volume, `agentshield_bootstrap` provisions the application and migration roles. The database health check connects as `agentshield_app` and rejects database ownership and elevated role privileges. For an existing volume, ask the database administrator to verify the runtime role and audit table ownership before starting the profile. The image only runs initialization scripts on an empty data directory. [PostgreSQL container initialization](https://github.com/docker-library/docs/blob/master/postgres/README.md#initialization-scripts)

Provide `GRAFANA_ADMIN_PASSWORD` through the environment before starting the profile.

```powershell
docker compose -f docker-compose.yml -f docker-compose.observability.yml --profile observability up api prometheus grafana otel-collector
```

Grafana is available on `127.0.0.1:3001`. Prometheus and the collector use the internal observability network. The collector logs basic trace summaries in this profile. Set up a trace backend in deployments that require historical span search.
