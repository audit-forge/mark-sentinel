# Readable Technical Checks

Version 1.0.95 forward-ports this presentation onto the hardened authentication
line. The release separation described below records the 1.0.94 maintenance
rollout; it does not exempt 1.0.95 from per-device enrollment or session revocation.

Version 1.0.94 is a presentation-only maintenance release from the exact
production 1.0.92 baseline. It does not activate the separately reviewed 1.0.93
authentication migration or require agent re-enrollment. It must not be used to
replace a deployment where that stricter authentication was already activated.

## Presentation

The inventory headline leads with scoped check coverage. A partial result says
how many checks completed and how many need more information, rather than implying
that missing evidence is itself a security failure or a passing control.

See Check Results contains three plain-language cards: Local service access,
Credential protection, and Command permissions. Collection failures, unsupported
environments, denied access and absent settings have distinct explanations.
Only substantiated adverse observations retain issue severity in the headline.
Expired observations cannot reuse previous issue or clean-result claims.

One short source/scope note accompanies the cards. A second, independently
collapsed Technical Details disclosure preserves the model version, exact
observation/assessment/expiry times, bounded server references, original result
descriptions and complete limitations for support and auditing.

## Boundaries

The three checks, evidence model, freshness policy and unknown states are
unchanged. A local-only listener does not establish that the tool has no other
network access. Missing command settings do not establish unrestricted execution.
Credential contents are not opened by this check. Unsupported checks cannot be
made passing by refreshing the page or performing a demo scan.

Agent-reported findings remain unattested. The UI is not an overall endpoint-risk
or compliance assessment. Existing API/CSV contracts, stored history, governance
controls, authentication and signed update behavior are preserved.

## Release Separation

This release is reviewed on the protected `release/demo-ui-1.0.94` maintenance
line, not by reverting authentication hardening on main. The normal signed
three-platform release and full tenant/admin promotion gates still apply.
The dashboard presentation may update for all tenants, but Pix's existing
authentication remains supported and Chad need not run an enrollment procedure
for this UI-only update.

Forward-port the presentation delta to the hardened main line separately.
Authentication migration must ship under a new immutable version greater than
the actual promotion high-water mark; do not reuse or force-promote 1.0.93 after
1.0.94. Preserve old revocation/enrollment state if any stricter validator was
independently activated, and stop rather than silently weakening it.
