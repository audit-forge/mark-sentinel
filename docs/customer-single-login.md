# Customer Single Login

Cloud customers authenticate once at the central login service. Its Secure,
HttpOnly shared-domain cookie is verified by the gateway, which selects the
customer backend from authenticated identity. Tenant backends must not offer
an independent credential prompt, local session, or local setup flow.

A successful credential POST normally returns HTTP 303 to the dashboard.
That browser transition is intentional; single login means one credential
prompt, not the absence of HTTP redirects. A signed-in customer revisiting
the central login page returns to the requested safe dashboard destination
or their default dashboard without re-entering credentials. Login, logout,
and setup pages cannot be successful post-login return destinations.

Cloud-mode login/setup handoffs use configured public HTTPS URLs, never
request Host or forwarded headers. A configured but unavailable proxy
capability fails closed instead of turning on standalone authentication.
Standalone deployments retain their local credential/setup flow.

## Reseller Support Sessions

Support tokens last at most 30 minutes and carry a random `jti` backed by the
admin registry's `support_sessions` table. Each request checks that row's expiry
and revocation state, its actor/origin/target binding, and the current actor and
reseller relationship. Synthetic tokens without a known session row fail closed;
operators must start a new session rather than reuse pre-upgrade support tokens.
Issuing a new session prunes expired support-session rows in the same transaction;
unexpired rows (including revoked ones) and the separate audit log are retained.

Ending support revokes the session identified by the authenticated token cookie
and audits the end in the same database transaction. A body-supplied session ID
cannot select another session for revocation. The dashboard forwards the actual
support cookie, not the stashed return token, and restores the return cookie only
after the admin endpoint succeeds. A relay failure is reported instead of
claiming that the session was revoked. Already in-flight requests are not canceled.
Before relaying, the dashboard requires a compact JWT of at most 4096 characters
with three nonempty ASCII base64url segments. Missing/malformed tokens and CR/LF
cookie headers return 401 locally without relaying or changing cookies; the admin
still validates the JWT signature and session state.

## Machine Ingest Credentials

Agent bearer tokens intentionally remain accepted for cloud-assets, eTMF,
model-monitoring, and data-provenance event ingestion. Dedicated cloud-ingest
tokens are also accepted. Gateway lookup selects only an active, unsuspended
registry-backed tenant; the chosen backend still checks the actual bearer secret.
Browser cookies and caller-supplied tenant headers do not select a machine tenant.

Customer IDs use `[a-z0-9][a-z0-9-]{0,62}` throughout admin creation, provisioning,
and ingest lookup. Uppercase letters and underscores are rejected on creation,
not normalized or added to the ingest routing alphabet. The broader hostname/map
regex is not a customer-ID creation contract. There is no evidenced legacy-ID
compatibility requirement; manually inserted nonconforming IDs are unsupported.

`cloud_ingest_token.sha256` is mount-local routing metadata, not a credential and
not an HTTP resource. Lookup reads at most 66 bytes per file and accepts only 64
ASCII hex digits with an optional final LF. Malformed, unreadable, symlinked, or
non-regular fingerprint files are ignored independently per tenant.

The dedicated secret remains mode `0600`. The current mounts give each customer
only its own data directory; only admin and the host have the aggregate data
mount. Fingerprints currently need mode `0644` because customer UID 999 creates
them and admin UID 1000 must read them, without a common writable group or ACL.
Do not expose the data root through a web server or additional workload mounts.
Restrict host access to trusted operators; tighter fingerprint permissions need
an explicitly provisioned shared read group or directory ACL, not a blanket
`chmod 0640` that would break routing.

New dedicated tokens use 32 random bytes. A fingerprint permits offline guessing
if a legacy/manual token has low entropy and an attacker can read its fingerprint
(for example, through local host access). A SHA-256 digest is not password
hardening. Existing token format/entropy is not assumed, and existing secrets are
not silently rejected or rotated: that would break legitimate forwarders. Audit
legacy tokens and coordinate explicit high-entropy replacement with their owners
where needed. The fingerprint is never accepted as the bearer credential itself.

## Verification

Run scripts/smoke_customer_single_login.py inside sentinel-admin with an
explicit --expected-tenants list. It creates temporary users, each with a
generated password and its own cookie jar, and verifies one credential POST,
shared-cookie handoff, direct dashboard HTTP 200, matching tenant identity,
login-page revisits without another form, and logout. It deletes its test
users on normal completion, exceptions, and handled termination signals.
Uncatchable termination can still leave a test identity; check cleanup after
an interrupted run. Never reset real customer passwords for this test.

The smoke does not call enrollment APIs, modify customer settings, or queue
endpoint work. Privileged dashboard responses contain deployment credentials;
they remain in memory and are never printed or saved. The test is not read-only
because it inserts/deletes users. It exercises real public HTTPS and HTTP cookie
handling, but is not a browser-engine test of SameSite behavior or JavaScript.
