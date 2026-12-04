# Session Timeouts

Arckon currently enforces an eight-hour absolute login lifetime. This is not
an inactivity timeout: leaving a tab untouched does not shorten the lifetime,
and background requests do not extend it. Shared admin cookies and their JWTs
expire eight hours after login. Standalone dashboard sessions have the same
absolute database expiry. Support impersonation uses its shorter token expiry.

Browser pages must separately detect expiration to stop displaying an old
rendered dashboard. Both the authenticated admin template and main customer
dashboard check their same-origin session endpoint on load, every 60 seconds,
on focus, on becoming visible, on reconnecting, and on pageshow restoration.
Confirmed 401 responses navigate to login, preserving the return location.
Checks do not issue replacement cookies or renew sessions.

The admin /api/auth/session probe is distinct from /auth/verify: a valid
unscoped platform administrator can use the former, while the customer
gateway correctly refuses to route that administrator through the latter.
Probe responses are not cacheable and expose no credentials.

Network errors, timeouts, permission denials, and server failures are not
treated as proof of expiry. Probes are bounded and deduplicated. Browser/OS
suspension prevents timers from running; the page revalidates when resumed
and connected. Expired server authorization remains rejected regardless of
whether the old page is still visible.

Changing the eight-hour limit or adding a shorter inactivity policy requires
a separate server-enforced policy decision. A client-only inactivity timer
would not revoke authorization and must not be represented as doing so.

The 30-minute inactivity logout is deferred to [Version 2](ROADMAP.md#version-2)
and is not enabled in the current release.

## Persisted Admin Sessions

Ordinary admin/shared-dashboard JWTs require a registered, random 256-bit `jti`.
The database stores only that identifier, user ID, and the exact integer JWT
expiry, never the raw JWT. The expiry is computed once at login and is not
renewed by requests. Every request checks this tuple and the user's current
active status, role, customer, and client organization. Scoped customers must
exist and be active; a service suspension deliberately does not cut dashboard
access. Role and organization changes take effect without forcing re-login.

Central user management and reseller support entry points require an unscoped
administrator. An org-pinned administrator cannot list or modify customer-wide
users, clear their own org pin, mint an unscoped administrator, or impersonate
another customer. Existing support sessions also revalidate the actor's org
scope. Customer-wide installers containing shared credentials are unavailable
to org-pinned users. Changing one's own account password remains allowed and
retains the org pin; device enrollment through org-bound grants is unaffected.

Migration is additive and idempotent: startup creates the empty session table
and revocation triggers. It does not fabricate sessions from existing users or
accept legacy JWTs. **All ordinary tokens issued before rollout require a
one-time re-login**, even if their signatures and expirations remain valid.
There is no legacy-token fallback. Support sessions remain separately tracked.

Logout revokes only the verified cookie session, including when `next` is
provided. A support logout does not revoke its ordinary origin login. Invalid
tokens safely clear the browser cookie; session-store failures return 503
without claiming successful revocation. Password changes/resets, deactivation,
and deletion atomically revoke all ordinary sessions and all support sessions
issued by that user. Reactivation cannot revive them. Login issuance serializes
with these mutations and compares the current active user's password hash with
the hash verified at login.

GET `/logout` remains for compatibility with the existing UI link. This retains
a logout-CSRF residual risk: a cross-site navigation can log the user out.
Moving to provenance-checked POST logout requires coordinating the UI and is
not part of this migration.
