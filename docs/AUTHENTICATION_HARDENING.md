# Authentication Boundary Hardening

Version 1.0.95 combines this hardening with the live 1.0.94 presentation. The user
has approved a coordinated migration of the three reachable agents, with the
unavailable Pix laptop blocked pending re-enrollment. Production remains on its
separately verified release until the signed artifacts, private-copy rehearsal
and cutover gates pass. Do not treat this as a routine unattended agent update.

## Authorization

Dashboard mutations require an administrator role on the backend, not just a
visible button. Device reads and commands use the authenticated customer store
and effective organization scope. Customer-wide treatments, configuration and
user-management actions require an unscoped administrator. Central user-management
and support-session endpoints enforce the same restriction, preventing a pinned
administrator from clearing its own organization or minting unscoped accounts.

Exact source-report links retain their snapshot and organization checks. Default
device reports also enforce current scope; unavailable historical scope is not
treated as permission to disclose another organization's data.

## Device Credentials

The central admin service stores hashes of independent 256-bit device credentials.
Each credential is bound to one customer, device ID, organization and generation.
Every agent route checks the authenticated device against the URL/body and every
batch item before writes. Device identity is still a claimed identifier, not a
hardware attestation or proof that the reporting endpoint is uncompromised.
Organization and credential-generation checks run inside each SQLite write
transaction. An organization move between HTTP authentication and persistence
cannot label the old organization's payload as new-organization evidence.

Administrators issue a single-use grant through `POST /api/device-enrollments`.
The request specifies the exact device ID and, when applicable, organization.
Grants last at most 15 minutes. Existing fleet assignments are checked before
issuance and again at consumption, including devices not yet migrated into the
central credential registry. Current fleet ownership takes precedence over stale
credential ownership after an administrative move.

The agent can display its claimed ID with `--show-device-id`. An operator supplies
the approved grant using the private `device_enrollment_token` configuration field
or `SENTINEL_DEVICE_ENROLLMENT_TOKEN`. `POST /api/agent/enroll` consumes the grant
and returns the device token once. Never distribute these grants in public logs,
shared installer links or support tickets.

The agent persists its credential atomically with mode 0600 and prefers it over
legacy environment/CLI customer tokens. It does not report with a bootstrap token.
Transient enrollment failures use bounded backoff. A consumed grant whose response
or local persistence was lost requires a new administrative approval; the server
does not retain retrievable plaintext tokens for recovery.

Device credentials are long-lived until revoked or replaced by a new approved
grant. Automatic rotation, hardware attestation and a device-enrollment console
are not implemented here. Deletion requires successful central revocation before
local device removal. Revoked credentials and outstanding grants cannot resurrect
a deleted device. Org moves require explicit re-enrollment into the new scope.
Scheduled stale-device cleanup uses the same revocation boundary. Persistent
tenant-side revocation epochs also reject previously authenticated in-flight
writes after deletion; only a higher, explicitly approved generation can register
again. Cleanup fails closed until the tenant revocation schema is migrated.
An explicitly blocked device can be revoked with `hold_cleanup=true`, recording
`pending_reenrollment` and preventing monitor/broker deletion while it is
unavailable. The hold does not authenticate the device, issue a grant, or bypass
normal report-retention policy. Routine revocation and grant issuance preserve
the hold; only successful approved re-enrollment clears it.

Legacy customer credentials remain restricted to signed-release downloads and the
four existing integration ingestion routes. Central validation checks current
customer activity, suspension and rollover state; stale local token files cannot
override central rejection. Device credentials do not inherit integration access.
Dedicated backends require the provisioned `SENTINEL_CUSTOMER_ID`; incoming user
headers and a missing local customer registry are not tenant identity proofs.

Docker and Kubernetes scan subjects are reported under the enrolled reporting
host identity with separate subject metadata, not authenticated as unrelated
device IDs using the host's credential. Scheduled subjects are merged into a
single host report with explicit task failures rather than competing with the
host report's abuse throttle.

## Sessions

Ordinary central JWTs require a persisted random session ID bound to the current
user and exact expiry. Logout revokes that session, including when a redirect is
requested. Password changes, resets and user deactivation revoke related sessions;
reactivation does not revive old credentials. Current roles and organizations are
still re-read. Database failures do not grant fallback access.

Existing central JWTs without registered session IDs require a one-time re-login.
There is no legacy JWT grace path. Separate support sessions keep their durable
revocation and actor checks. GET logout is retained for shipped browser links;
logout CSRF remains a residual compatibility risk, not a session-takeover bypass.

Standalone opaque sessions are migrated once to SHA-256 digests without retaining
new plaintext tokens or losing valid existing revocable sessions. Password and
account changes revoke them transactionally. Local password login checks the same
verified password hash again during issuance to close reset/login races.

## Reinstall And Bootstrap

The old remote `reinstall` executor and server dispatch are disabled. They do not
download or run an unsigned script. Shared-token pushes are also disabled rather
than overwriting device credentials. Normal pinned signed updates remain intact.

This does not retroactively patch an old installed executable or establish trust
in every initial bootstrap installer. Recovery of old/broken agents requires a
verified signed package through an approved operator/MDM process. A new signed
repair-artifact protocol is not implemented; do not re-enable script execution as
a fallback.

## Rollout Gates

1. Inventory all agents, claimed IDs, organization assignments, stored configuration
   permissions, environment overrides and old recovery requirements without
   exposing their credentials. Retain paired database/key backups and rollback
   images. Rehearse additive admin/session/device-schema migrations on private copies.
2. Plan central authority, gateway, dedicated-tenant identity and backend cutover
   together. Test single-use grant issuance/consumption, revocation, same-customer
   impersonation rejection and cross-organization moves. Do not issue device
   credentials while any participating validator accepts only shared tokens.
   Initialize each trusted dedicated tenant's canonical `agents.db` before grant
   issuance; readiness must not infer the tenant database from file existence or
   create a nested default database instead.
   The promotion sequence deploys verified strict backends before publishing the
   new signed agent catalog. After server success, a publication failure retains
   recovery intent instead of silently downgrading credential-aware validators.
3. Prepare approved per-device enrollment for each cohort and a verified recovery
   path. Strict machine authentication will reject old shared-token reports and
   command polling; never hide this with a fallback for enrolled or revoked IDs.
4. Coordinate the one-time browser re-login. Do not mix old ordinary-JWT validators
   with new session revocation, since old validators would still accept revoked
   signed tokens.
5. Verify credential persistence across restart, normal report/command/telemetry
   delivery, exact tenant/org isolation and user logout revocation on actual signed
   artifacts. Release local changes only after full regression and independent review.
6. Rehearse rollback with device credential support. An old shared-token-only
   backend cannot authenticate newly enrolled device tokens. Do not roll back by
   reopening shared-token impersonation or discarding revocation records.

The implementation and tests improve these specific boundaries. They are not a
penetration test, an incident investigation, or a guarantee against compromise.

## Local Verification

The combined 1.0.95 full-root regression run passed 4,574 tests with zero failures, errors
or skips. Tests ran with external networking denied, loopback fixtures permitted,
developer credential/config paths denied and repository writes denied. Test
artifacts remain outside the worktree. Existing dependency deprecation warnings
remain; dependencies were not changed for this work.

Ruff, source/rendered JavaScript syntax, provisioning/restart shell syntax and
whitespace checks passed. Independent code review and isolated controlled probes
verified the authorization, enrollment, revocation, concurrent organization-move,
stale-cleanup, fresh-provisioning and merged-delivery fixes after earlier findings
were addressed. This is local verification, not hosted CI, signed-artifact runtime
verification, a production migration rehearsal or deployment approval.
