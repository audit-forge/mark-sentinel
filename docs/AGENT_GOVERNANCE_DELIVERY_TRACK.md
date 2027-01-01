# Agent Governance Delivery Track

## Status And Boundary

**Status: release blocked; no production release. Version bumped to 1.3.0, changelog updated, PyPI/Docker builds verified build-only, tenant isolation fixes and customer ID reservation/report scope/audit history implemented; remaining release blockers still unresolved. No signed release candidate; no production access verified.**

Current build state (final factual state):

- Full pytest result: **5,670 passed, 3 skipped, 597 warnings**, run with bcrypt in an isolated overlay and other dependencies shared; this is not a clean, fully isolated environment and is not by itself a release approval.
- Version bumped to **1.3.0**; changelog updated. PyPI and Docker builds are verified build-only; no published artifact release or deployment is claimed.
- MCP discovery containment implemented as disabled: updated server and agent reject new discovery requests and skip queued discovery commands. Existing inventory remains readable and may be stale; other discovery paths (local helpers, direct database writers) are not fenced. See `docs/MCP_DISCOVERY_CUTOFF.md`.
- Tenant isolation fixes, customer ID reservation, report scope controls, and audit history implemented.
- Remaining unsolved release blockers are listed below and still prevent production release.

Review dates are informational only. The UI classifies a valid review date as
future, today or past using the viewer's device-local calendar, timezone and clock;
missing dates are unknown and malformed dates are invalid. The viewer's timezone
is shown, with an unknown fallback if it cannot be determined. Refresh after a
clock or timezone change to recalculate the classification. Viewers may see
different classifications; there is no organization timezone. This UI-only
classification is provisional and is not evidence of enforcement or an
authoritative due/overdue status. Other
slices are not asserted complete. The 2-3 working day window is a timebox for one engineer with timely reviewer and
test-tenant access, not a delivery guarantee. If dependencies or security gates
do not clear, ship a smaller internal demonstration or defer the item; do not
represent it as production-ready.

Current progress and limits:

- MCP HTML and CSV labels were updated to reflect probe-limited authentication
  observations, and summary refresh sequencing was updated. The targeted related
  suite was reported to have passed 151 tests with 9 warnings; the full suite was
  not rerun. These changes do not add runtime events or fix privacy risks.
- MCP discovery is fail-closed in the current version: the server rejects new
  discovery requests and reports, skips queued discovery commands without
  consuming them, and updated agents ignore discovery commands. Existing inventory
  remains readable but can be stale. There is no enable switch; local helper calls,
  direct database writers and other discovery paths are not fenced by this cutoff.
  See `docs/MCP_DISCOVERY_CUTOFF.md` for its operational limits.
- Legacy commands already delivered or in transit can still be executed by old
  agents, including scans already running; old servers can issue commands and
  ingest reports, and intermediaries can capture reports before rejection. The
  cutoff does not cancel that work or resolve reassignment races or historical
  exposure. Inventory and isolate old versions and account for in-flight work
  before reassignment; keep devices isolated if completion cannot be established.
- MCP discovery and advertised names are not actual tool-call events or results.
  No runtime visibility is available. The UI has been clarified to reflect this
  distinction. Instrumented runtime visibility remains blocked
  pending an authorized event-emitting source and the ingestion and review gates
  below. Source distinction and tenant scoping require independent review.
- Updated discovery omits raw command lines from `process_info`, and updated
  servers ignore that field and clear existing values on database initialization.
  Old agents, servers, intermediaries and historical copies can still expose
  sensitive command lines. The operational privacy and restore gates in
  `docs/MCP_PROCESS_PRIVACY.md` remain open; this is not an erasure guarantee.
- 44 focused tests were reported passed for this work. This is a reported result,
  not independent verification, a full-suite result, a release decision or proof
  that sensitive data cannot leak.
- The in-progress UI has a page-local "Needs attention" filter and actionable
  guidance for unassigned owners, unapproved or under-review records, stale MCP
  server observations, and review dates due today or overdue on the viewer's local
  calendar. It filters only the loaded page, not a full registry queue; no matches
  on that page do not establish that none need attention elsewhere. Coverage is
  limited to reported observations. The guidance does not record a remediation
  outcome or enforce access or governance decisions.
- Seven focused tests, including an actual Chrome test, were reported passed for
  this work. This is reported coverage, not a full-suite or production release
  claim, and does not replace the gates below.
- An Okta integrator org exists with a staged synthetic, manually registered agent
  and owner. A service app has been created, but no scopes have been granted;
  no AI agent endpoint or role has been verified, and a forum question is pending.
  This is not a completed integration.
- A full suite run reported 5,469 passed and 3 skipped with bcrypt 4.0.1 in an
  isolated overlay and other packages shared; this was not a clean environment.
  Its date was not recorded here, and it preceded the newest tests below.
- An earlier full pytest result was **5,591 passed, 3 skipped, 573
  warnings**, using an isolated bcrypt overlay with other dependencies shared,
  not a clean, fully isolated environment. The exact command and individual skip
  report are not recorded here. The real Chrome test is opt-in via
  `ARCKON_RUN_CHROME_TEST=1`; without it, the test skips. The two fresh dependency
  resolution audit cases are opt-in via `RUN_DEPENDENCY_RESOLUTION_AUDIT=1`
  because fresh resolution requires network access. Do not infer the individual
  reasons for this run's three skips without its pytest skip report. The separate
  Chrome result below does not mean Chrome ran in the full suite.
- The latest reported full suite was **5,617 passed, 3 skipped**, before the
  latest review UI edits. After those edits, **31 focused tests passed**; that is
  not a full-suite rerun or release approval.
- Final full pytest result: **5,670 passed, 3 skipped, 597 warnings**, run with
  bcrypt in an isolated overlay and other dependencies shared; not a clean,
  fully isolated environment, and not a release approval.
- For the viewer-local behavior, 163 relevant tests and 2 opt-in Chrome tests
  were reported passed. Earlier UTC-specific test results do not establish the
  current behavior. A full suite after the earlier classification changes was not
  reported passed: it used shared bcrypt and hit a two-minute timeout. These
  reports do not replace the test and release gates below; no production release
  is claimed.
- As reported on 2027-01-01, 24 browser and related tests passed. This is an
  agent-reported result, not a new full-suite result; the exact combined command
  and individual results were not recorded here.
- On 2027-01-01, an agent reported an isolated actual headless Chrome admin UI
  pass using `tests/test_registry_review_browser.py` and
  `tests/registry_review_browser.cjs`: invalid date and retry, save and reload,
  prefill, cancel and clear. The test injects an admin session cookie. It does
  not verify login or authorization flows, mobile visual layout, other browsers,
  or a deployed environment.
- On 2027-01-01, an agent reported an isolated compatibility experiment using
  storage from prior git HEAD `9b01843`: upgrade, preservation of a review date
  through a legacy update, reassignment trigger clearing audit records, and
  transactional rollback after an injected failure. A direct old-handler test
  accepted a legacy payload and rejected the new payload. These are isolated
  tests, not an actual deployment or rollback, representative production-data
  migration, backup restore, or routing/version-combination validation. The exact
  commands and experiment artifacts were not recorded here.
- Current mixed-version improvements and isolated compatibility results do not
  establish safe rollout or rollback across actual server, UI and agent versions.
  They remain gated on routing and version-combination validation, representative
  migration and rollback evidence, and the security and privacy reviews below.

Repository starting points, not a live deployment verification:

- `storage.py`, `server.py`, and `tests/test_agent_identity_registry_api.py`
  contain a scoped registry, administrative updates, audit structures, and a
  `reported_observations_only` coverage label. `tests/test_agent_scope_atomicity.py`
  covers additional revision and scope behavior. Verify actual deployed versions
  and test results before claiming availability. The broader registry vision in
  `docs/ROADMAP.md` is not proof of complete discovery or access enforcement.
- `docs/AUTOMATIC_TECHNICAL_ASSESSMENT.md` describes bounded credential-permission
  metadata and unknown states, not universal secret discovery. The device credential
  lifecycle and its limitations are described in `docs/AUTHENTICATION_HARDENING.md`.
- `docs/customer-single-login.md` describes central customer login, not an Okta
  agent identity or evidence exchange. Existing MCP discovery is not proof of
  visibility into runtime tool calls or their results.
- The new review-date UI payload is incompatible with an old server's exact-key
  validation. Mixed-version routing can therefore reject registry updates; the
  review-date slice is not safe to roll out by assuming old and new versions
  interoperate.

Remaining unsolved release blockers (final state):

- Old agents with delivered scans: legacy commands already delivered or in transit can still execute, including scans already running. Old servers can issue commands and ingest reports, and intermediaries can capture reports before rejection. Inventory, isolation and in-flight completion must be established before reassignment.
- Physical and network isolation of tenants and workloads is not verified.
- Backup and restore of multi-customer bundles is unresolved; restore paths may re-expose or mix customer data.
- Ambiguous legacy database migration in production, if present, needs an approved fail-closed mapping and representative migration/rollback evidence. Do not assume ambiguous records can be safely assigned.
- No production access verified; no live production environment has been exercised or confirmed.
- No signed release candidate created; release is not approved or shipped.

Additional release blockers requiring investigation and evidence:

- Claimed discover behavior across reassignment is not established. Test and
  resolve stale results across reassignment, including ABA changes where scope
  changes away and back, before relying on isolation or freshness claims.
- Legacy migration with ambiguous customer ownership needs an approved,
  fail-closed mapping and representative customer-data migration and rollback
  evidence; do not assume ambiguous records can be safely assigned.
- Old servers and agents can remain in service during rollout or rollback and
  may expose data or bypass newer behavior. Inventory and test actual versions,
  routing and compatibility, and address old backups and restores that may retain
  exposed data. The isolated experiments above do not clear these risks.
- Release is not approved or shipped. Passing tests do not establish that security
  or privacy risks are solved; the review and release gates remain open.

## Timebox

| Window | Work and decision | Exit evidence |
| --- | --- | --- |
| Day 1 | Baseline existing registry and tests, including the in-progress review-date slice; agree tenant scope, owner and review semantics. Implement the smallest missing registry and manual review/remediation slice using existing patterns. Define the event and privacy contract for one MCP source; verify Okta API documentation and inventory sandbox prerequisites. | Recorded baseline and scoped demo; known gaps and source coverage listed; no claim of enforcement. |
| Day 2 | Finish lifecycle and review UX/API, audit and isolation tests. Implement a metadata-only MCP event path for one authorized test source if available; otherwise document the blocked integration and use synthetic fixtures only. Add credential exposure/lifecycle guidance and bounded metadata if supported. | Automated results and a synthetic end-to-end walkthrough; explicit unknowns and blocked dependencies. |
| Day 3, optional | Exercise the approved tenant and Okta sandbox if ready; fix gate failures, conduct security/privacy review and rehearse rollback. Cut scope rather than bypass gates. | Tenant evidence and release decision, or documented deferral with owner and next action. |

Priority order when time is short: registry and manual ownership/review first,
then bounded MCP visibility and credential metadata, then Okta sandbox
integration. All production gates apply to every included slice.

## MVP And Acceptance

Each criterion below is a proposed acceptance test, not a claim it currently
passes. Changes should reuse existing controls and avoid replacing working flows.

| Priority | Implementable MVP and acceptance criteria | Dependencies and limits |
| --- | --- | --- |
| Registry | A scoped administrator can list and inspect reported agent records with source, last observation, current/stale or unknown state, owner, purpose and approval state. New or unowned observations are visibly not approved; repeated observations do not silently create conflicting records. Pagination and scope work, and absent observations are not presented as a complete inventory. | Existing collectors, stable source identity and organization mapping; validate deduplication and stale behavior. Discovery is limited to reporting sources and does not establish a verified workload identity. |
| Ownership, approval, review, remediation | An authorized administrator assigns owner and purpose and records approve, under-review or unapproved decisions with actor and timestamp in audit history. A review date can be recorded as informational data; its UI-only future/today/past, unknown or invalid classification is provisional, not an authoritative due/overdue status or evidence of enforcement. A stale revision cannot overwrite a newer observation or decision. An unowned, unapproved, changed or stale record is actionable in a review list; an operator can record a manual remediation outcome and re-review it without claiming the external action succeeded. Approval is a governance record, not a grant or a block. | The review-date slice is in progress, not shipped; confirm its implementation and audit behavior before extending it. Actual remediation remains a human-owned external action; access enforcement, ticketing and automated revocation are not MVP promises. |
| MCP runtime visibility | For one explicitly instrumented and authorized source, ingest and display a tenant-scoped metadata event with source, event type, observed/received time, relevant agent/server/tool identifiers when known, and unknown or stale coverage when not. A synthetic tool-call event appears once in its tenant and never in another; failed or absent telemetry is not shown as zero activity. | Requires an instrumented client, proxy or source that actually emits events, authenticated ingestion and an agreed mapping. Discovery alone is not runtime observation. Coverage excludes uninstrumented paths; event delivery can be incomplete, delayed or duplicated. If unavailable, defer live runtime visibility and label fixture results synthetic. |
| Credential exposure and lifecycle | Surface supported, scoped credential-permission findings with evidence source, time and unknown states; allow an owner to record manual investigation, rotation/revocation and verification status without storing the secret. Show expiry/rotation only when an authoritative source supplies it; otherwise show unknown. Test that secret-shaped fixture values never appear in output or logs. | Existing device credential issuance/revocation is distinct from third-party agent credentials; automatic rotation is not implied. No broad filesystem scan, validity check, provider revocation or exposure-free guarantee. Customer must perform and verify external rotation/revocation. |
| Okta | If supported and approved, implement one read-only, tenant-bound sandbox ingestion path for agent identity and governance evidence. Match a synthetic source identity to a registry record only by an agreed stable, scoped identifier; surface available owner, authorization, lifecycle and review outcomes with provenance, observation time and unknown for absent fields. Demonstrate isolation, correct mapping and repeatable ingestion. | First verify an applicable, currently documented Okta API, supported object types, fields, access method and minimum permissions against the customer's sandbox; record documentation links/version and evidence. No specific endpoint or agent capability is assumed. Where no supported source exposes a field, mark it unavailable, not inferred. If prerequisites fail, deliver only the mapping/verification contract and mark integration blocked. Writes and outbound evidence exchange are deferred unless separately documented, scoped, approved and tested; no human OIDC login substitution. |

### Okta Data Contract

Before implementation, the integration owner and tenant identity/security owners
approve a field-by-field mapping with the verified documentation link, source
object and field, semantics, scope, permissions, target field, timestamp,
freshness and handling of missing or conflicting values. At minimum evaluate:

| Requested evidence | Mapping rule |
| --- | --- |
| Agent identity | Map only a documented stable identifier with explicit tenant binding and an approved match to the registry. Ambiguous or unmatched identities remain separate and require review. |
| Owner | Map a documented owner reference only when its meaning and resolution are verified; otherwise unknown. Do not infer ownership from email or a human login. |
| Authorization | Record only documented assigned access or authorization evidence and its scope; distinguish observed assignment from effective permissions or approval. |
| Lifecycle | Record supported source status and source timestamp with a documented translation; unknown source states remain unknown, not active or revoked. |
| Review outcomes | Record only supported, attributable source decisions and dates, preserving source and semantics; absent evidence is unknown and must not overwrite local approvals. |

Imported evidence is not itself a local approval, proof of access enforcement, or
proof of complete coverage. Define precedence and conflict handling before any
update to local fields; default to displaying source evidence separately. Inbound
ingest is the MVP exchange direction; no Okta writes, provisioning, remediation
or outbound synchronization are implied. Treat unsupported capabilities as
deferred, not as APIs to invent.

## Security And Privacy

- Derive customer and organization from authenticated server-side context; never
  trust an event body or user-supplied tenant selector as authorization. Require
  backend role checks on every read and mutation, CSRF/origin protections for
  browser mutations, bounded inputs, and optimistic concurrency for decisions.
- Authenticate and authorize each telemetry source for its tenant and scope;
  validate event schema, size, timestamps and replay/idempotency behavior. Treat
  agent-supplied identity and timestamps as untrusted observations, not attestation.
  Fail closed for ambiguous scope or identity and show collection failures.
- Collect the minimum metadata needed. Do not ingest tool arguments, prompts,
  responses, credential values, tokens, headers, or raw configuration files as
  runtime events; reject or redact unexpected sensitive fields before persistence
  and logging. Use synthetic secrets in tests, never live credentials in fixtures.
- Protect transport and storage using the deployment's approved controls, restrict
  access to audit and telemetry, and record administrative changes without secret
  values. Define and approve tenant-specific retention, deletion, legal holds and
  access before ingestion; verify backup and export handling. Owner identifiers
  and tool names may be personal or sensitive data.
- For Okta, use only the verified supported authentication method and minimum
  read permissions for the approved sandbox scope. Protect and rotate integration
  credentials through the approved secret store, restrict egress to the approved
  Okta tenant, and never log credentials or unfiltered API payloads. Require
  explicit approval before any additional scope, collection or write capability.

## Test And Release Gates

Before a production release, the responsible engineer attaches the exact commit,
test commands and results, configuration, source coverage, and known limitations
to the release decision. A fixture demo alone is not live-tenant evidence.

- Automated tests pass for registry creation/deduplication, pagination, missing
  owner, every decision transition, audit actor/time, changed observation,
  concurrent updates, stale and unknown data, informational review dates and
  missing dates, UI classification including invalid dates and recalculation on
  refresh, and manual remediation status.
- API and UI tests demonstrate unauthenticated and non-admin denial, cross-tenant
  and cross-organization isolation on reads, writes, audit and telemetry, invalid
  origin rejection, malformed/oversized input rejection, and safe text rendering.
- MCP tests cover authenticated source binding, duplicates/replay, late and missing
  events, source failure, unsupported event fields and synthetic secret redaction
  across persistence, logs and UI. Credential tests cover unknown metadata and
  prove no secret value is returned or persisted in the tested paths.
- If Okta is included, attach verified API documentation, approved mapping and
  least-privilege permissions, and sandbox evidence for each supported field.
  Test authorized and denied access, tenant isolation, unmatched and ambiguous
  identities, missing/unknown and conflicting fields, source timestamps and stale
  evidence, pagination, duplicate ingestion, rate limits, API failure and recovery,
  secret-safe logs and audit. Confirm imports cannot silently approve, overwrite
  local decisions or perform external writes. Missing source capabilities remain
  explicitly unavailable; fixture tests do not substitute for sandbox evidence.
- Run the relevant existing regression suite and migration tests on a copy of
  representative data; verify audit integrity, upgrade and rollback. Security and
  privacy reviewers approve the threat model, data flows, retention and unresolved
  risks. Release owner approves a monitored, feature-gated rollout and rollback
  after the tenant owner accepts the stated coverage and limitations.
- For review dates, require either a coordinated non-mixed rollout or a verified
  compatible server-first deployment. Exercise the actual routing and version
  combinations, including old UI against the new server and the new UI against
  every server that can receive its requests; verify that no old exact-key
  validator receives the new payload. Record evidence before enabling the UI.
  Verify migration and database trigger behavior during both upgrade and the
  proposed rollback on representative data, including review dates and audit
  history; do not assume an older binary or schema can safely handle new data.
- A failed, missing or inconclusive gate blocks production for the affected slice.
  No reviewer approval is asserted by this document.

## Tenant Test Prerequisites

- Written tenant-owner authorization, named engineering/security contacts, test
  window and isolated non-production tenant with at least two organizations or a
  second tenant for isolation tests; use synthetic accounts, events and secrets.
- Known test devices and source-to-tenant mapping, representative supported
  collector versions, explicit permission to instrument the chosen MCP path, and
  a way to generate an attributable test call without customer content.
- Approved data classification, collection scope, retention/deletion and legal
  hold decisions; least-privilege access, secure credential delivery and a
  cleanup owner. No production data or secrets without separate authorization.
- For Okta: sandbox admin and identity/security owners; documented supported API
  and accessible agent-related test objects; synthetic identities and governance
  evidence for supported fields; approved field mapping, source-to-tenant binding,
  least-privilege read access and secure credential storage. Obtain written approval
  for the integration and data use, including retention and cleanup. If any field
  or API is unsupported or access is absent, document the gap and defer it. No live
  integration test is presumed available.
- A restorable backup, agreed test cleanup, monitoring and a rollback owner; do
  not modify production identities, credentials or access as a test shortcut.

## Rollback And Decision

Before rollout, capture a verified backup and migration/compatibility plan, name
the operator and record the previous application version and configuration. On
isolation, authentication, data leakage or ingestion failure, stop rollout and
disable the affected feature or source; contain and investigate under the incident
process. Revert application/configuration only after verifying schema compatibility;
if a migration is not backward-compatible, follow the rehearsed restore/forward-fix
procedure, reconcile writes since backup, and preserve required audit evidence.
For the review-date slice, disable or route away the new UI before returning any
traffic to an old server; use only a rollback path whose migration and trigger
behavior has been verified. If compatibility cannot be established, stop and
use the approved restore or forward-fix procedure rather than mixing versions.
Do not silently discard decisions or restore revoked credentials. For Okta, disable
the connector and polling, revoke its integration access with the sandbox owner as
appropriate, and mark imported evidence stale or unavailable without altering local
decisions. Retain or delete imported data according to the approved policy and
preserve audit evidence; coordinate credential rotation with its owner. Verify
isolation and health after rollback, record impact and notify affected owners.

**Current release decision: not approved or shipped.** Version 1.3.0 is tagged
and changelog is updated; PyPI and Docker builds are verified build-only. Tenant
isolation fixes, customer ID reservation, report scope controls, and audit history
are implemented. Remaining blockers (old agents with delivered scans, physical/
network isolation, backup/restore multi-customer bundles, ambiguous legacy DB
migration in production if present, no production access verified, no signed
release candidate) still prevent release. Record the decision, approvers,
evidence links, deferred scope and residual risks when the gates are actually run.
