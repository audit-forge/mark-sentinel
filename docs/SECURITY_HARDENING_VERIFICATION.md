# Security Hardening Verification

Reviewed and locally verified on 2026-11-30, based on the tree shared by
`ad339db` and current main commit `af2ee7a`.
The core SEC-001 and SEC-002 fixes already existed in `b5a01d7`.

## Follow-up changes

- Restore canonical provider imports, identifiers, domains, headers, SDK and
  credential detection signatures in the copied provider-substitution diff.
- Escape dashboard-controlled values in their HTML/JavaScript contexts; use
  encoded URLs and data attributes rather than interpolated executable values.
- Restrict fleet aggregates to authorized visible devices and retain effective
  client organization scope in report navigation and the then-supported PDF links
  (PDF export has since been retired).
- Validate reseller support against the current actor and customer relationship;
  issue durable session IDs, revoke on end, reject replay, and prune expired
  session records without deleting audit history.
- Route dedicated ingest credentials without browser authentication, retain
  backend bearer validation, isolate malformed tenant fingerprints, and strip
  canonical and legacy spoofable identity headers.
- Activate shared nginx configuration transactionally, validate before reload,
  retire only positively identified legacy customer vhosts, and restore all
  prior artifacts on failure, including during repeated termination signals.

## Verification

The full repository suite passed: 1,595 tests, zero failures or skips, before
the release metadata and production security-header preservation changes.
Tests used an
isolated compatible bcrypt environment without changing application password
handling or global dependencies. External networking was sandbox-denied; local
test servers were allowed. Shell syntax and `git diff --check` passed.

Actual independent reviewer: `ollama/deepseek-v4-pro:cloud`, session
`ses_dd5dc17b0ffef7R57HpwXwlKhJ`. Initial findings were addressed and the final
delta review found no new actionable issues. The model performed static review,
not runtime validation or a guarantee that vulnerabilities are absent.

Required independent Claude review completed using `claude-opus-5`, session
`8ce0d97e-012a-4782-ba5f-27b6ba5ad0ea`. Two additional release blockers were
fixed (fingerprint publication availability and ambiguous legacy-vhost handling).
The corrected patch received code release approval. Unassigned report links,
shared-config installation approval, map locking, and the obsolete tunnel editor
wrapper were also corrected. Production-only security headers discovered during
preflight are preserved in the tracked gateway template.

## Production acceptance still pending

No live hosts, deployments, real containers, or nginx runtime were exercised.
Validate actual gateway routing, mount/UID permissions, existing database schema
migration, and deployment ordering in staging. Updating the customer containers
alone is insufficient: the admin auth service and shared gateway also change.
Existing synthetic support tokens without durable session IDs fail closed and
must be replaced by starting a new support session after upgrade.

Legacy manually chosen ingest tokens may be weak. Their readable SHA-256 routing
fingerprints allow offline guessing if those fingerprints are obtained; review
and rotate weak credentials in coordination with forwarders. No silent rotation
was performed. Agent credentials remain intentionally accepted for ingestion.

The original dirty checkout remains untouched. Changes are prepared in the
isolated release worktree. Claude review is complete; production integration,
merge, signed publication, and deployment must be recorded separately after
successful execution.

## First production attempt and recovery

Release 1.0.83 was signed and published from `148f2e9`, following PR #39 and
successful required GitHub checks. Its health-gated rollout upgraded the admin
and OPCO, then failed during MF Dynamics readiness. The deployment engine
successfully rolled back every changed workload; the operator also restored
the prior shared gateway/map and host checkout. Public login/API/CSRF/enrollment
smoke checks passed for MF Dynamics, OPCO, and PIX after restoration.

The failed candidate remained running without an observed crash/OOM during its
approximately 18-second probe window. An isolated, network-disabled instance
of the exact signed image with a consistent private snapshot passed health 200
and unauthenticated status 401; the snapshot and diagnostic container were
removed. These observations do not establish the original failure cause.

The operator authorized a new 1.0.84 release with a monotonic 60-second deadline,
bounded individual probes, explicit crash/OOM/restart checks, and strictly
allowlisted diagnostic journal messages. Security checks and rollback remain
enabled. The 1.0.83 quarantine and deployment high-water marks are preserved.
