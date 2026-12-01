# HCWW Incident Agent Operations Runbook

## Purpose

This runbook covers deployment, configuration, supervised rollout, and day-to-day operations for the HCWW incident agent.

## Production Responsibilities

The incident agent is responsible for:

- receiving Better Stack alerts forwarded from Teams Workflows or Power Automate
- classifying incidents for `hcww.net`
- running DNS and HTTP diagnostics
- attempting safe remediation playbooks
- posting status updates back into the originating Teams incident thread
- preserving audit history in SQLite

## Required Integrations

### Microsoft Teams / Workflows

- Standard Teams channel for Better Stack incident posts
- Teams Workflows or Power Automate flow in the default environment
- Shared secret for webhook authentication sent in `X-HCWW-Workflow-Secret`
- `TEAMS_POST_MODE=workflow` for V1 production threaded replies
- `TEAMS_POST_MODE=webhook` only as a non-threaded Adaptive Card fallback

### Better Stack

- Uptime monitors for HCWW public routes
- Alert routing into the Teams incident channel
- Stable incident identifiers and alert metadata in the forwarded payload

### Cloudflare

- API token scoped for cache purge
- Zone ID
- Cloudflare API base URL

### Deploy Integration

- Deploy hook or API token capable of triggering a known-good redeploy
- Clearly documented target project and environment

## Environment Variables

Create local runtime configuration from the tracked template, then populate the
values in [`.env`](/Users/rkane/repos/hcww_incident_agent/.env):

```bash
cp .env.example .env
```

Never commit `.env`; it is intentionally ignored and excluded from Docker image
builds.

Safety-sensitive settings:

- `TEAMS_WORKFLOW_SHARED_SECRET`
- `TEAMS_WORKFLOW_SECRET_HEADER`
- `BETTERSTACK_WEBHOOK_SHARED_SECRET`
- `HCWW_ADMIN_SHARED_SECRET`
- `HCWW_MAX_REMEDIATION_ATTEMPTS`
- `HCWW_MAX_PLAYBOOK_RETRIES`
- `HCWW_REMEDIATION_COOLDOWN_SECONDS`
- `HCWW_MAX_WEBHOOK_BODY_BYTES`
- `HCWW_RETENTION_DAYS`
- `HCWW_REMEDIATION_DISABLED`
- `HCWW_ENABLE_CACHE_PURGE`
- `HCWW_ENABLE_REDEPLOY`

Cloudflare-specific settings:

- `CLOUDFLARE_API_BASE_URL`
- `CLOUDFLARE_API_TOKEN`
- `CLOUDFLARE_ZONE_ID`

Deploy-specific settings:

- `HCWW_DEPLOY_MODE`
- `HCWW_DEPLOY_BASE_URL`
- `HCWW_DEPLOY_API_TOKEN`

Diagnostic-specific settings:

- `HCWW_ALLOWED_PUBLIC_ORIGINS`
- `HCWW_SMOKE_CHECK_URL`
- `HCWW_CORE_SMOKE_URLS`
- `HCWW_SMOKE_CHECK_EXPECTED_TEXT`
- `HCWW_CONTACT_FORM_EXPECTED_ACTION`

Recommended production starting values:

- `HCWW_AGENT_DB_PATH=data/agent_state.db` for direct host startup
- `HCWW_MAX_REMEDIATION_ATTEMPTS=2`
- `HCWW_MAX_PLAYBOOK_RETRIES=1`
- `HCWW_REMEDIATION_COOLDOWN_SECONDS=300`
- `HCWW_MAX_WEBHOOK_BODY_BYTES=65536`
- `HCWW_RETENTION_DAYS=90`
- `HCWW_REMEDIATION_DISABLED=false`
- `HCWW_ENABLE_CACHE_PURGE=false`
- `HCWW_ENABLE_REDEPLOY=false`

`TEAMS_WORKFLOW_SHARED_SECRET` is required when `HCWW_AGENT_ENV` is anything
other than `development`. `BETTERSTACK_WEBHOOK_SHARED_SECRET` is accepted as a
legacy fallback secret name, but new deployments should use
`TEAMS_WORKFLOW_SHARED_SECRET`.

`HCWW_ALLOWED_PUBLIC_ORIGINS` defaults to `https://hcww.net,https://www.hcww.net`.
The agent rejects webhook monitor URLs, smoke-check URLs, core route URLs, and
redirect targets outside this allowlist. Only add origins after confirming they
are HCWW-owned public HTTPS surfaces and do not point at private, local, or
internal services.

For Docker Compose, `docker-compose.yml` overrides `HCWW_AGENT_DB_PATH` to
`/app/data/agent_state.db` and mounts a Docker-managed named volume at
`/app/data`. For direct host startup with `python3 app.py`, use a host path such
as `data/agent_state.db` in `.env`.

Allowed origin change process:

1. Confirm the new origin is an HCWW-owned public HTTPS surface.
2. Confirm it does not resolve to localhost, private, link-local, internal, or IP-literal targets.
3. Add it to `HCWW_ALLOWED_PUBLIC_ORIGINS` in staging first.
4. Run `python3 -m unittest discover -s tests` and the diagnostics-only drill sequence.
5. Promote the exact value to production only after reviewing `/healthz` and `/schema/webhooks/teams/betterstack`.

Start production in diagnostics-only mode. Enable `HCWW_ENABLE_CACHE_PURGE` and
`HCWW_ENABLE_REDEPLOY` only after validating credentials and running supervised
drills for each mutating playbook.

Set `HCWW_REMEDIATION_DISABLED=true` as the global remediation kill switch. When
enabled, `/healthz` reports remediation mode as `disabled`, all effective
playbooks as off, and the configured playbook flags separately for operator
visibility. Any unresolved incident escalates without action attempts or
external mutation.

## Local Validation

Run the test suite:

```bash
python3 -m unittest discover -s tests
```

Run the service:

```bash
python3 app.py
```

Preview retention cleanup:

```bash
python3 tools/retention.py --retention-days 90
```

Run with Docker:

```bash
docker compose up -d --build
```

Health check:

```bash
curl -s http://127.0.0.1:8787/healthz
```

The health response includes a `remediation` block showing whether the agent is
running in diagnostics-only mode or has mutating playbooks enabled.
It includes a `request_policy` block showing the webhook body-size limit,
required content type, and `Content-Length` requirement.
It also includes a `url_policy` block showing the currently allowed public
origins and redirect-target validation status.
The response also includes a compact `metrics` summary with aggregate intake,
rejection, duplicate, diagnostics, remediation, and escalation counts.

Inspect the webhook schema:

```bash
curl -s http://127.0.0.1:8787/schema/webhooks/teams/betterstack
```

## Supervised Drills

The repository includes a fixture replay harness for local or staging validation:

```bash
python3 tools/drill_agent.py --list
python3 tools/drill_agent.py \
  --agent-url http://127.0.0.1:8787 \
  --workflow-secret "$TEAMS_WORKFLOW_SHARED_SECRET" \
  --admin-secret "$HCWW_ADMIN_SHARED_SECRET" \
  --scenario self-recovery \
  --strict
```

Drills print a one-line summary per scenario with the check count, final incident
status, and remediation attempt count when available. Failed checks appear below
the summary. Add `--json` for the full results, including responses and audit
events. The `--list` and `--dry-run` commands emit JSON.

Inspect a drill payload without posting it:

```bash
python3 tools/drill_agent.py \
  --scenario self-recovery \
  --workflow-secret "$TEAMS_WORKFLOW_SHARED_SECRET" \
  --dry-run
```

Replay a captured redacted payload file:

```bash
python3 tools/drill_agent.py \
  --agent-url http://127.0.0.1:8787 \
  --workflow-secret "$TEAMS_WORKFLOW_SHARED_SECRET" \
  --admin-secret "$HCWW_ADMIN_SHARED_SECRET" \
  --payload-file ./tests/fixtures/recovery.json \
  --expect-status resolved \
  --expect-duplicate false \
  --expect-action-count 0 \
  --expect-audit-event incident.received \
  --strict
```

Available drills:

- `self-recovery`: recovery fixture should resolve without action attempts
- `dns-failure`: DNS alert fixture exercises live diagnostics without mutation. The final status depends on the live checks.
- `contact-down`: contact fixture exercises contact-path diagnostics
- `edge-cache-purge`: edge fixture exercises cache-purge eligibility when enabled
- `failed-redeploy`: persistent edge fixture exercises cache purge plus redeploy escalation when both playbooks are enabled
- `duplicate-event`: sends the same event twice and expects duplicate suppression on replay

Built-in scenarios generate fresh event and incident IDs for each run.
Payload-file replays preserve the IDs in the supplied fixture.

Recommended drill sequence:

1. Start with `HCWW_ENABLE_CACHE_PURGE=false` and `HCWW_ENABLE_REDEPLOY=false`.
2. Confirm `HCWW_REMEDIATION_DISABLED=false` before testing any mutating playbook.
3. Run `self-recovery`, `dns-failure`, `contact-down`, and `duplicate-event`.
4. Enable `HCWW_ENABLE_CACHE_PURGE=true` only after diagnostics-only drills pass, then run `edge-cache-purge`.
5. Enable `HCWW_ENABLE_REDEPLOY=true` only after cache-purge validation, then run `failed-redeploy`.
6. Review each drill's final incident status, action attempt count, and audit events before leaving mutating playbooks enabled.

Strict drill validation reports status, duplicate handling, action-attempt count,
and required audit-event checks. When expected audit events are configured,
provide `--admin-secret`; otherwise strict mode fails with an `audit_available`
check.

## Teams Workflow Contract

HTTP 202 confirms the event was durably queued. Incident processing continues
in a background worker. Run one service instance per SQLite database. Strict
drills should supply the admin secret so the harness can wait for completion.
An interrupted job reruns diagnostics and escalates if the failure persists,
with mutations suppressed for that job.

The workflow should `POST` to:

- `/webhooks/teams/betterstack`

Headers:

- `Content-Type: application/json`
- `Content-Length: <byte length>` no larger than `HCWW_MAX_WEBHOOK_BODY_BYTES`
- `X-HCWW-Workflow-Secret: <shared secret>`

Incident read endpoints require:

- `X-HCWW-Admin-Secret: <admin shared secret>`

Admin metrics endpoint:

- `GET /metrics`
- requires `X-HCWW-Admin-Secret`
- returns a JSON snapshot of in-memory runtime counters

Payload requirements:

- stable `event_id`
- Teams thread context
- Better Stack alert identifiers
- monitor URL
- alert type
- status
- check timestamp
- raw alert text

V1 Teams posting decision:

- production uses workflow-managed threaded replies
- the agent persists and audits a workflow payload for each lifecycle phase
- the workflow posts `text` as a reply to `reply_target_message_id`
- `reply_target_message_id` is `reply_to_message_id` when present, otherwise `root_message_id`
- direct webhook mode can post Adaptive Cards, but should not be treated as authoritative threaded reply behavior

Agent update payload fields:

- `marker`: automation marker used to suppress self-generated workflow events
- `phase`: one of `acknowledged`, `diagnosis`, `remediation_started`, `verifying`, `remediation_completed`, `resolved`, or `escalated`
- `title`: human-readable update title
- `text`: formatted message body for Teams
- `details`: structured evidence for the phase
- `details.operator_guidance`: escalation-only recommended next step and checklist
- `teams`: original Teams context
- `reply_target_message_id`: message ID the workflow should reply to

### Claim and report workflow deliveries

Run a scheduled Teams workflow that sends JSON requests with the same workflow
secret used for alert intake. Repeat the claim step until the response contains
`"delivery": null`.

1. Send `POST /teams/updates/claim` with `{}`. The response contains a
   `delivery` with `delivery_id`, `attempt`, `lease_until`, and `payload`.
2. Post `payload.text` as a reply using `payload.teams` and
   `payload.reply_target_message_id`. Keep the agent marker in the text. Include
   the delivery ID in the reply so operators can look up a post after a timeout.
3. Send `POST /teams/updates/report` with the original delivery ID and attempt.
   For example:

   ```json
   {"delivery_id": 42, "attempt": 1, "status": "delivered"}
   ```

Use `delivered` after Teams confirms the post, `failed` when Teams confirms it
did not post, and `uncertain` when the result is ambiguous. Retrying a report
with the same attempt and status is safe. A stale attempt returns HTTP 409.
If a workflow claim times out, an in-flight delivery becomes uncertain after
five minutes. Automatic claims never retry an uncertain or failed delivery.
Later phases for that thread wait while other threads can continue.

Inspect `teams_deliveries` on the authenticated incident audit endpoint for
the delivery ID, attempt count, and state. After checking the Teams thread,
send `POST /teams/updates/reconcile` with the admin secret and the same JSON
fields. Use `delivered` if the reply exists, or `pending` to retry only after
confirming the reply is absent and the original workflow run has stopped.
Leave an inconclusive delivery uncertain.

The drill harness validates that lifecycle phases were queued. Use the actual
Teams workflow in staging to verify posts arrive in the originating thread.

## Deployment Checklist

1. Copy `.env.example` to `.env`, then add real Teams, Better Stack, Cloudflare, and deploy credentials.
2. Validate the Teams workflow can reach the agent endpoint.
3. Confirm `GET /healthz` succeeds from the runtime host.
4. Trigger a controlled test incident from Better Stack or a fixture-driven synthetic workflow payload.
5. Confirm the agent posts acknowledgement, diagnosis, and final state updates into the same Teams thread.
6. Confirm audit records are written and retrievable with `GET /incidents/:incident_id/audit`.
7. Confirm cache purge and redeploy integrations are disabled until credentials are validated.
8. Enable one mutating playbook at a time and run a supervised drill.

## Reverse Proxy Expectations

Run the Python service behind a production reverse proxy or ingress. The app
should listen on a private interface such as `127.0.0.1` or a private container
network, while the proxy owns public exposure. Compose publishes the service
at `127.0.0.1:8787` for a reverse proxy on the same host. Place a containerized
proxy on a private network with the agent and remove its host port mapping.

Public diagnostics validate the configured origin before DNS and before each
redirect request. Connections use the checked public address and verify TLS
against the URL hostname. The diagnostic timeout applies to the full HTTP
probe, including DNS and redirects. Each probe follows at most five redirects
and inspects up to 256 KiB of response content. The stored diagnostic excerpt
has its own smaller limit.

Required proxy behavior:

- terminate TLS with a valid certificate and redirect HTTP to HTTPS
- expose only `POST /webhooks/teams/betterstack`, `POST /teams/updates/claim`,
  and `POST /teams/updates/report` to the Teams workflow
- keep `POST /teams/updates/reconcile` private alongside the admin endpoints
- keep admin endpoints such as `/incidents`, `/incidents/:incident_id/audit`, and `/metrics` private or IP-restricted
- preserve the request body unchanged and forward `Content-Type`, `Content-Length`, and `X-HCWW-Workflow-Secret`
- enforce request body limits at or below `HCWW_MAX_WEBHOOK_BODY_BYTES`
- set upstream connect/read/send timeouts no higher than the workflow retry window
- write access logs with timestamp, method, path, status, latency, and source IP
- avoid logging shared secret values, request bodies, or query strings containing sensitive data

Example Nginx-style policy:

```nginx
client_max_body_size 64k;
proxy_connect_timeout 5s;
proxy_send_timeout 15s;
proxy_read_timeout 30s;

location = /webhooks/teams/betterstack {
    limit_except POST { deny all; }
    proxy_pass http://127.0.0.1:8787;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto https;
}

location ~ ^/teams/updates/(claim|report)$ {
    limit_except POST { deny all; }
    proxy_pass http://127.0.0.1:8787;
}

location ~ ^/(incidents(?:/[0-9]+(?:/audit)?)?|metrics|teams/updates/reconcile)$ {
    allow 203.0.113.10;
    deny all;
    proxy_pass http://127.0.0.1:8787;
}

location / {
    return 404;
}
```

In staging, verify the three workflow POST routes through the proxy with
synthetic credentials and confirm other methods are denied. From outside the
admin allowlist, verify the admin and reconciliation routes are denied and the
agent port is unreachable directly.

If the proxy supports source allowlists for Teams Workflows or Power Automate,
enable them in staging first. Keep shared-secret authentication enabled even
when source IP restrictions are present.

## Pre-Production Hardening Checklist

Before enabling unattended production remediation:

- Confirm `HCWW_AGENT_ENV` is not `development`.
- Confirm `TEAMS_WORKFLOW_SHARED_SECRET` and `HCWW_ADMIN_SHARED_SECRET` are present, unique, and stored outside source control.
- Confirm `/healthz` reports shared-secret workflow auth, a valid `request_policy`, the expected `url_policy`, and diagnostics-only remediation mode.
- Confirm operators know how to set `HCWW_REMEDIATION_DISABLED=true` and restart or redeploy the service during an emergency.
- Confirm `.dockerignore` excludes `.env`, `.git`, `data/`, caches, and local artifacts from image builds.
- Confirm the container runs as the non-root `hcww` user and stores SQLite state on the Docker-managed `/app/data` volume.
- Confirm `HCWW_ALLOWED_PUBLIC_ORIGINS` contains only HCWW-owned public HTTPS origins.
- Confirm the reverse proxy terminates TLS, enforces body/time limits, writes safe access logs, and restricts admin endpoints.
- Confirm admin incident and audit endpoints return redacted payloads.
- Run `python3 -m unittest discover -s tests`.
- Run the diagnostics-only drill sequence: `self-recovery`, `dns-failure`, `contact-down`, and `duplicate-event`.
- Enable `HCWW_ENABLE_CACHE_PURGE` only after a supervised cache-purge drill succeeds.
- Enable `HCWW_ENABLE_REDEPLOY` only after a supervised redeploy drill succeeds and deploy responses show explicit success signals.

## Cloudflare Hookup

The current implementation uses Cloudflare's documented zone cache purge endpoint:

- `POST /zones/{zone_id}/purge_cache`

Current behavior:

- uses bearer token authentication
- performs targeted URL purge with the `files` payload
- avoids `purge_everything`

Recommended token scope:

- `Cache Purge`

Rollout steps:

1. Create a Cloudflare API token with cache purge permission for the HCWW zone.
2. Populate `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ZONE_ID`.
3. Start with `HCWW_ENABLE_CACHE_PURGE=false` and confirm ingestion and diagnostics only.
4. Enable `HCWW_ENABLE_CACHE_PURGE=true`.
5. Run a supervised drill against a controlled stale-content scenario.

## Deploy Hookup

The current implementation expects a deploy endpoint that accepts:

- `POST <HCWW_DEPLOY_BASE_URL>`
- optional `Authorization: Bearer <HCWW_DEPLOY_API_TOKEN>` when `HCWW_DEPLOY_MODE` is not `deploy_hook`
- JSON body containing the incident context and `action: redeploy`

Current behavior:

- supports `deploy_hook` mode for Cloudflare Pages native deploy hooks
- supports bearer-token mode for generic deployment APIs
- sends a generic redeploy payload
- treats generic API responses as successful only when they include `success: true`
- treats deploy-hook responses as successful only when the hook returns HTTP 2xx
- records action status and verification status separately before declaring recovery

Recommended rollout:

1. For Cloudflare Pages, set `HCWW_DEPLOY_MODE=deploy_hook`.
2. Create a Pages Deploy Hook and set `HCWW_DEPLOY_BASE_URL` to the full hook URL.
3. Leave `HCWW_DEPLOY_API_TOKEN` blank in deploy-hook mode.
4. Keep `HCWW_ENABLE_REDEPLOY=false` until the hook is validated.
5. Run a supervised synthetic redeploy test before enabling unattended use.

## Secret Rotation

Rotate secrets one integration at a time. During rotation, keep
`HCWW_REMEDIATION_DISABLED=true` unless the change is only for the workflow or
admin secret and diagnostics-only behavior has already been validated.

Workflow secret rotation:

1. Generate a new random `TEAMS_WORKFLOW_SHARED_SECRET`.
2. Update the service environment and restart or redeploy the agent.
3. Update the Teams workflow header value to match.
4. Run `python3 tools/drill_agent.py --scenario self-recovery --workflow-secret "$TEAMS_WORKFLOW_SHARED_SECRET" --strict`.
5. Remove the old secret from any password manager notes or workflow history where possible.

Admin secret rotation:

1. Generate a new random `HCWW_ADMIN_SHARED_SECRET`.
2. Update the service environment and restart or redeploy the agent.
3. Verify `GET /metrics` and `GET /incidents` with the new secret.
4. Confirm the old secret receives `401` on an admin endpoint.
5. Update operator runbooks or secret references that used the old value.

Cloudflare credential rotation:

1. Create a replacement token scoped only for cache purge on the HCWW zone.
2. Update `CLOUDFLARE_API_TOKEN` and confirm `CLOUDFLARE_ZONE_ID` is unchanged.
3. Keep `HCWW_ENABLE_CACHE_PURGE=false` until a supervised cache-purge drill passes.
4. Revoke the old Cloudflare token after validation.

Deploy credential rotation:

1. Create a replacement deploy hook or API token for the intended production target.
2. Update `HCWW_DEPLOY_BASE_URL` and `HCWW_DEPLOY_API_TOKEN` as needed.
3. Keep `HCWW_ENABLE_REDEPLOY=false` until a supervised redeploy drill passes.
4. Revoke the old hook or token after validation.

After any secret rotation, review structured logs for auth failures and confirm
no secret value appears in logs, Teams payloads, audit responses, or dry-run
output.

## Docker Deployment

The repository now includes:

- [`Dockerfile`](/Users/rkane/repos/hcww_incident_agent/Dockerfile)
- [`docker-compose.yml`](/Users/rkane/repos/hcww_incident_agent/docker-compose.yml)

Container-specific requirements:

- set `HCWW_AGENT_HOST=0.0.0.0`
- mount the Docker-managed `hcww-agent-data` volume at `/app/data`
- keep `.env` available at the project root for `docker compose` runtime injection
- keep `.env`, `.git`, `data/`, caches, and local artifacts out of the image build context through `.dockerignore`
- run the application as the non-root `hcww` user created by the image
- avoid host bind mounts for SQLite unless the host directory ownership is managed explicitly

Recommended server-side validation:

```bash
docker compose up -d --build
curl -s http://127.0.0.1:8787/healthz
curl -s http://127.0.0.1:8787/schema/webhooks/teams/betterstack
```

If the agent must be reachable from another machine on the LAN, publish port `8787`
on all interfaces rather than only `127.0.0.1`.

## Structured Logs

The agent writes newline-delimited JSON logs to stdout. Each record includes:

- `timestamp`
- `level`
- `event`
- `incident_id` when available
- redacted `details`

Logged events include webhook acceptance/rejection, duplicate suppression,
diagnostic completion, remediation start/completion, escalation, and queued
Teams updates. Log details are passed through the shared redaction helper before
emission.

## Runtime Metrics

The agent keeps in-memory counters for the current process lifetime. Use
`GET /metrics` with the admin shared secret for the full counter snapshot, and
`GET /healthz` for a compact summary.

Tracked counters cover:

- accepted webhook payloads and duplicate event suppression
- auth, request-policy, payload-validation, and URL-policy rejections
- diagnostic outcomes
- remediation attempts, successes, and failures
- incident escalations

These counters are intentionally process-local. Treat them as lightweight
operational visibility, not a durable audit source.

## Retention Cleanup

Use the retention tool to keep the SQLite data volume bounded. It previews by
default and only deletes when `--apply` is present.

Preview using configured `HCWW_RETENTION_DAYS`:

```bash
python3 tools/retention.py
```

Apply cleanup:

```bash
python3 tools/retention.py --apply
```

Cleanup removes:

- terminal `resolved` and `escalated` incidents older than the retention cutoff
- audit rows older than the retention cutoff
- action attempts older than the retention cutoff
- all child audit and action rows for incidents deleted by retention

Recent incidents and non-terminal incidents are preserved. Back up the SQLite
data volume before the first production `--apply` run and after any retention
policy change.

## Backup And Restore Drill

The SQLite database is the durable incident and audit record. Back up the whole
data volume while the service is stopped, or use SQLite's online backup tooling
if the runtime cannot be stopped.

Backup checklist:

1. Set `HCWW_REMEDIATION_DISABLED=true`.
2. Stop the service or pause inbound webhook delivery.
3. Copy `/app/data/agent_state.db` from the Compose service to encrypted storage with a timestamped filename:

```bash
docker compose cp incident-agent:/app/data/agent_state.db ./agent_state.$(date -u +%Y%m%dT%H%M%SZ).db
```

4. Record the app version, commit SHA, `HCWW_RETENTION_DAYS`, and backup time.
5. Restart the service and confirm `GET /healthz` returns `status=ok`.

Restore drill checklist:

1. Restore the backup into a staging data directory, not production.
2. Start the agent against the restored database with mutating playbooks disabled.
3. Confirm `GET /incidents` and `GET /incidents/:incident_id/audit` return redacted data.
4. Run `python3 tools/retention.py --db-path <restored-db> --retention-days 90` in preview mode.
5. Run a diagnostics-only drill and verify no unexpected action attempts are created.

Run a restore drill after the first production deployment, after schema-affecting
changes, and at least quarterly.

## Operational Guardrails

The current implementation includes:

- duplicate event suppression by `event_id`
- per-playbook retry limits
- cooldown-based remediation loop protection
- persisted action attempts with `started`, `failed`, `succeeded`, and `verified` statuses
- configurable route and contact-path diagnostics before mutation
- persisted audit trail for notifier and lifecycle events
- centralized redaction for raw payloads, secrets, sensitive headers, deploy/webhook URLs, and large body excerpts
- structured JSON logs for incident lifecycle and request rejection events
- admin-secret-protected runtime metrics and health-summary counters
- a global remediation kill switch through `HCWW_REMEDIATION_DISABLED`
- preview-first retention cleanup through `tools/retention.py`
- playbook feature flags for risky actions

## Routine Operator Checks

- Review recent incidents via `GET /incidents`
- Review current process counters via `GET /metrics`
- Review redacted audit history for escalated incidents
- Confirm the SQLite database file is retained and backed up appropriately for the environment
- Run `python3 tools/retention.py` before applying scheduled cleanup
- Run a restore drill after backup or retention policy changes
- Check that Teams delivery is still functioning after any workflow or connector changes
- Revalidate Cloudflare and deploy credentials after rotation

## Reconcile an Interrupted Provider Action

An interrupted action appears as `uncertain` in the incident's action attempts.
Further automated mutations for that incident are blocked while any action
remains uncertain. Review provider activity using the attempt ID, timestamp,
and target. Use `succeeded` only when the provider confirms success and use
`failed` when it confirms failure or confirms the action did not run. Leave
the action uncertain if the evidence is inconclusive.

Record the confirmed outcome with a non-secret provider activity reference:

```bash
python3 tools/reconcile_action.py --action-id 42 --outcome failed --evidence "Provider activity ref 123"
```

For Compose, run the command with `docker compose exec incident-agent`.
The command records an audit event. The action still counts toward the
retry limit, and the cooldown applies from the time of reconciliation.

## Incident Handling Notes

### If incidents resolve during diagnostics

The agent should close the incident as `resolved` without running remediation.

### If diagnostics fail and no safe playbook applies

The agent should escalate and provide the diagnostic evidence already gathered.
Escalated Teams payloads include `operator_guidance` with a concise recommended
next step and checklist based on incident type and failure mode.

Escalation guidance covers:

- DNS failures
- Cloudflare or edge failures
- public availability and route-check failures
- contact-path failures
- deploy failure after remediation attempts
- third-party provider outages
- URL policy blocks, cooldowns, kill-switch escalations, and unknown failures

### If the remediation kill switch is enabled

The agent should escalate unresolved incidents without recording action attempts
or calling Cloudflare or deploy integrations. `/healthz` should report
`remediation.mode` as `disabled`.

### If remediation starts but cooldown is active on a repeated alert

The agent should skip additional mutation and escalate to avoid automation loops.

## Recommended Production Rollout

1. Deploy with both mutating playbooks disabled.
2. Validate ingestion, classification, diagnostics, and Teams updates only.
3. Enable cache purge and run a supervised drill.
4. Enable redeploy only after deploy hook verification succeeds.
5. Review early incidents and adjust smoke-check markers and retry windows before relying on unattended remediation.
