# HCWW Incident Agent Release Backlog

Both mutating playbooks should stay disabled in production until the staged
rollout gates below pass. Checked tasks are implemented.

## P0. Make event processing durable and ordered

- [x] Persist each accepted source event ID in SQLite in the incident claim
  transaction. Backfill the latest known event IDs from existing incident rows.
  Keep event IDs for the lifetime of their incident.
- [x] Enqueue each accepted event in the same transaction as its event ID.
- [ ] Validate incident retention against the workflow's retry window in staging.
- [x] Return HTTP 202 after the transaction commits. Run incident processing in
  a single worker that resumes interrupted jobs with mutations suppressed.
- [x] Serialize processing through the single worker. Compare Better Stack
  timestamps in UTC and reject older alerts. For equal timestamps, use arrival
  order. Guard state changes and reserve actions atomically with current-event,
  cooldown, and retry checks.
- [x] Mark interrupted action attempts uncertain and escalate. Block further
  mutations until an operator records a confirmed provider outcome.

**Acceptance.** Test a current database upgrade, an older event retried after
a newer event, concurrent outage and recovery events, and restarts both before
and after an external action. A retry must preserve the original job and must
never trigger a second mutation for an action with an uncertain outcome.

## P0. Deliver Teams updates reliably

- [x] Persist workflow lifecycle updates with stable delivery IDs and the
  original Teams reply target. Commit state-changing phases and their updates
  together.
- [x] Provide authenticated retrieval and acknowledgement endpoints. Document
  the contract and check queued lifecycle phases in asynchronous drills.
- [x] Track delivery attempts and expose failures or uncertain outcomes for
  reconciliation. Make repeated acknowledgements safe and preserve phase order
  within a thread.
- [x] Verify the live Better Stack and Teams workflow in staging. Confirm
  acknowledgement, diagnosis, and final status appear in the originating thread,
  interrupt a delivery, and confirm that workflow retries and loop suppression
  behave as expected.

**Local acceptance.** Tests cover persisted delivery across reinitialization,
thread ordering, reply target preservation, authentication, expired claims,
reconciliation, and repeated acknowledgements.

**Reported drill results.** All four scenarios resolved with zero remediation
attempts. Self-recovery passed 7/7 checks, DNS failure 6/6, contact down 5/5,
and duplicate event 3/3.

## P0. Tighten network boundaries

- [ ] Bind Compose to loopback for a host reverse proxy, or use a private network
  for a containerized proxy. Align the runbook with the chosen default.
- [ ] Validate every diagnostic redirect before following it. Enforce the public
  IP policy against the destination actually used for each connection, while
  preserving hostname and TLS certificate verification.
- [ ] Set bounds on redirect hops, response bytes, and total probe duration.
  Keep the diagnostic excerpt limit separate from the bytes inspected for
  expected content.

**Acceptance.** Verify that only the intended webhook route is publicly
reachable through the proxy. Use controlled transport tests to verify that a
disallowed origin or address is rejected before a connection and that oversized
or slow responses terminate within the configured limits.

## P0. Verify recovery before closing incidents

- [ ] Always probe the alert's monitor URL alongside configured smoke routes.
  Record Better Stack recovery independently from local verification and keep
  incidents open or escalate when required probes fail.
- [ ] Distinguish redeploy trigger acceptance, deployment completion, and public
  site recovery. Where completion status is available, poll it with a deadline
  before verifying the site. Where it is unavailable, record that limitation
  and use a bounded readiness window for public probes.
- [ ] Stop subsequent mutations as soon as required probes pass, including
  after an ambiguous provider response. Keep provider action results separate
  from site recovery in the audit trail.

**Acceptance.** Test a healthy smoke URL with an unhealthy monitor URL, a
recovery alert with failing probes, delayed deployment readiness, expiration of
the verification window, and restored service after an ambiguous action response.

## P1. Automate checks and bound notifier memory

- [ ] Add CI for the isolated Python suite, Compose validation, and a container
  startup smoke check using a fresh named volume and synthetic settings.
- [ ] Remove production reliance on the unbounded notifier message history.
  Use a recording fake for tests and persisted delivery records for operations.

**Acceptance.** CI fails on a test regression or failed container startup.
The container runs as the intended non-root user, writes SQLite state to the
named volume, and retains data across container recreation. Processing repeated
alerts does not grow an in-memory message history.

## Release gates

- [ ] Deploy to staging in diagnostics-only mode after the P0 tasks pass their
  automated checks. Run the recovery, DNS, contact, duplicate-delivery, and
  Teams threading drills.
- [ ] Restore a backup into staging and verify the incident and audit history.
  Exercise the kill switch and verify it blocks external mutations.
- [ ] Enable cache purge and redeploy separately in supervised staging drills.
  Verify the expected provider action, public recovery checks, Teams updates,
  and persisted audit records for each playbook.
- [ ] Record the commit, configuration, drill results, and rollback steps before
  enabling either playbook for unattended production use.

See [OPERATIONS.md](OPERATIONS.md) for deployment and drill commands.
