# Changelog

All notable changes to this project will be documented in this file.

## 1.3.1 - 2027-01-01

### Academy Updates for v1.3.0
- Add Academy sections documenting the Agent Registry (review dates, needs-attention filter, audit trail, mixed-version compatibility), Tenant Isolation (per-customer binding and health behavior), MCP Security (discovery cutoff and process privacy), and Customer Lifecycle (reservation, revocation, and permanent deletion).
- Update the Academy overview to summarize v1.3.0 capabilities.

## 1.3.0 - 2027-01-01

### Tenant Isolation and Agent Governance Hardening
- Enforce a dedicated customer binding for every authenticated dashboard and agent request. An unbound legacy top-level `data/agents.db` now fails closed instead of being shared across customers.
- Prevent customer-ID reuse in the central registry. Deleted customer IDs are reserved, and credential/grant revocation is performed in the deletion transaction.
- Scope report-derived device metadata to the device's current organization and assignment generation, so a reassigned device does not expose the previous organization's summaries.
- Disable MCP discovery and report ingestion until a safe assignment-bound command protocol is in place. Existing findings may be stale and previously delivered scans cannot be recalled.
- Clarify MCP dashboard, report, and CSV labels so discovery/advertised tools are not presented as runtime tool calls, probe-limited auth results are not presented as access proof, and empty findings do not imply comprehensive coverage.
- Add an informational, viewer-local review-date status to the agent identity registry with explicit refresh behavior; preserve missing/invalid dates as unknown and do not treat status as enforcement.
- Add a page-local "needs attention" filter for registry observations that are unassigned, unapproved, under review, stale, or have a due/overdue review date.
- Make PyPI and DockerHub workflows build-only so artifacts are not published automatically on `main` pushes.

## 1.2.0 - 2027-01-01

### PDF Retirement and Pillow Removal (CVE-2026-137940)
- Remove all server-side and CLI PDF generation, eliminating the `fpdf2` dependency and its transitive `Pillow` dependency. The dependency audit now passes without any vulnerability ignores.
- CSV exports remain for fleet findings, EU AI Act, AI-BOM, network inventory, risk register, shadow AI, and AI inventory. Added device and MCP CSV exports. Evidence ZIP manifest is now independent of PDF generation.
- Spreadsheet formula injection protection applied to all CSV exports. Tiered CSV downloads match their report previews. Scheduled email reports attach organization-scoped CSV with coverage disclosure.
- Evidence verification uses a bounded POST endpoint. Signed exports fail closed if the signing key is unavailable; CSV remains available independently.
- Registry audit events now record endpoint-tool retirement and reactivation transitions transactionally.
- 1.1.2 was tagged but superseded by this release, which takes the simpler and safer route of removing PDF rather than shipping a custom Pillow build.

## 1.1.0 - 2026-12-31

### Agent Identity Registry
- Add a customer- and organization-scoped registry and dashboard for reported endpoint AI tools and MCP server observations, with operator-managed ownership, purpose, and approval.
- Keep reported identities and categories distinct from verified identity; stale MCP observations require review, and approval does not establish security or compliance.
- Record approval and ownership changes, preserve audit events after device removal, and support organization-scoped legal holds on the one-year post-deletion retention period.
- Bound MCP ingestion and use transaction-scoped device credentials, observation revisions, and reassignment safeguards to protect registry updates.
- Coverage depends on fresh agent reports. Historical inventory is not automatically backfilled; credential identity and risk tier remain unassessed where evidence is unavailable.

## 1.0.95 - 2026-12-09

### Coordinated Authentication Cutover
- Combine authentication boundary hardening with the live plain-language technical check UI without reverting device, tenant, or session protections.
- Prepare administrator-approved enrollment for the three reachable MF Dynamics agents. Keep the unavailable Pix laptop blocked pending re-enrollment while preserving its account, device identity, and retained history.
- Preserve blocked devices through an explicit cleanup hold, separate from credential validity; only successful approved re-enrollment releases that hold.
- Publish the new agent catalog only after backend deployment succeeds, retaining a recoverable catalog journal if activation fails after server success.
- Require migration rehearsal, signed platform artifacts, synchronized gateway/broker/host helpers, and verified credential persistence before declaring rollout complete.

## 1.0.94 - 2026-12-06

### Readable Technical Check Results
- Lead with completed-check coverage and a short explanation instead of implementation terminology.
- Show three plain-language result cards under See Check Results, distinguishing missing observations, unsupported checks, denied access, and observed issues without inventing passing results.
- Keep rule versions, exact timestamps, source record IDs and full limitations under a separate collapsed Technical Details section.
- UI-only maintenance release based on production 1.0.92. Authentication, agent collection, assessment rules, storage, API and CSV behavior are unchanged. The separate 1.0.93 authentication migration is not included.

## 1.0.93 - 2026-12-03

### Authentication Boundary Hardening
- Enforce administrator and client-organization permissions on backend and central administration routes, including user management and customer-wide operations.
- Introduce hashed per-device credentials with administrator-approved, single-use enrollment grants. Bind reports, command polling and telemetry to the authenticated customer/device and check organization/generation within storage transactions.
- Revoke device credentials and pending grants before explicit or scheduled device removal; preserve revocation epochs against stale in-flight writes and require explicit higher-generation recovery.
- Add durable ordinary-session revocation, password/account invalidation, and hashed standalone sessions. Existing central browser sessions require a one-time re-login.
- Disable unsigned remote reinstall execution and shared-token pushes. Preserve signed update verification and keep bootstrap/integration credentials separate from device reporting.
- Initialize trusted dedicated tenant storage before readiness; merge host, Docker and Kubernetes findings into one authenticated report with explicit task coverage and bounded enrollment retries.
- Local verification: 4,503 full-root tests passed without failures/errors/skips; independent review, Ruff, JavaScript and shell syntax checks passed. Deployment requires coordinated enrollment and a rehearsed migration; see docs/AUTHENTICATION_HARDENING.md.

## 1.0.92 - 2026-12-03

### Responsive Device Views
- Adapt the command-center navigation and content padding for narrow screens so the device summary and technical-check tables remain usable within horizontal-scroll containers.
- Hold the immutable 1.0.91 candidate before publication/deployment after browser verification identified the inherited narrow-screen sidebar issue. Ship the device summary and simplified inventory together in 1.0.92.

## 1.0.91 - 2026-12-03

### Device Findings And Clearer Inventory
- Add a scoped Device Risk Summary to the risk register, showing highest reported failure severity, deduplicated finding counts, requested-scan coverage, report freshness, and exact source-report links. Do not invent an overall device risk score.
- Bind new reports to their server-owned device organization and assignment generation. Legacy reports are not retroactively bound; organization moves require fresh evidence. Expire device summaries after 24 hours independently of heartbeats.
- Preserve worst per-check outcomes and source occurrences across scan targets/profiles, retain skipped outcomes, and expose failed scan tasks instead of implying complete coverage.
- Correct register aggregation to count distinct devices and preserve actual status/severity pairs. Apply client-organization read scope and prevent customer-wide treatment notes from appearing in scoped views.
- Simplify Endpoint AI Inventory to one Technical Checks column with plain-language status, coverage, freshness and expandable details. Remove competing overall-risk columns and historical heuristic UI without changing endpoint API/CSV contracts.

## 1.0.90 - 2026-12-02

### Automatic Endpoint Technical Assessment
- Collect bounded, read-only listener binding, credential permission metadata, and supported command-approval observations during the normal agent inventory cycle.
- Evaluate versioned technical finding rules on the server, with explicit coverage, unknown checks, 15-minute expiry, and agent-reported source limitations. Preserve primary overall risk as NotAssessed.
- Persist snapshots and assessments atomically with tenant/org isolation, replay protection, bounded history, and additive migration. Expose separate technical findings in API and UI without changing the CSV contract.
- Gate signed Linux, macOS, and Windows artifacts with a synthetic technical runtime self-test. Native Windows collection remains unsupported; macOS ACL protection remains unknown.
- Local verification: 3,558 tests passed, Ruff and dependency consistency passed; independent Claude Opus and DeepSeek reviews found no remaining blockers.

## 1.0.89 - 2026-12-02

### Unassessed Endpoint Risk
- Show Not Assessed as the primary endpoint score and severity for every currently supported inventory source; unverified category/configuration heuristics cannot substantiate an endpoint assessment.
- Return nullable primary risk fields and explicit assessment_status in inventory reads. Retain historical heuristics only in clearly named secondary reported_risk fields and collapsed UI context.
- Replace primary severity cards with a neutral full-scope Not Assessed count; unknown does not mean low risk or an absence of critical risk.
- Preserve CSV header order but emit NotAssessed in both risk cells. This intentionally changes outbound JSON/CSV value types; input agent payloads remain numeric and historical storage is unchanged.
- Order by latest observation with tool/device tie-breaks rather than reported risk or score-sorted insertion order. Distinguish unavailable inventory from successful empty results.

## 1.0.88 - 2026-12-02

### Endpoint AI Score Presentation
- Distinguish agent-reported category/configuration heuristics from an assessed endpoint risk. Expose unverified provenance rather than inventing evidence for historical scores.
- Introduce category_baseline_v2 with no governance-label discount or running-process penalty. Support explicitly configured category/tool dimension inputs while labeling them unverified.
- Preserve historical stored scores, bands, dimensions, tenant scope, governance policies, and the CSV contract during the additive provenance migration.
- Reject missing score payloads instead of silently storing zero/LOW. Display stale or unavailable observations as Unknown rather than implying current execution.
- Keep inventory reporting operational when score settings are invalid, using an explicitly marked category fallback and a fixed non-sensitive warning.
- Local verification: 2,857 tests passed, Ruff and pip check passed; actual independent Claude Opus and DeepSeek reviews found no remaining blocking defect.

## 1.0.87 - 2026-12-01

### Release Safety
- Accept the exact bounded tar-record padding produced by the catalog packer, including the 10,752-byte trailer case, while retaining member, signature, checksum, gzip-footer, and size verification.
- Remove deployment traceback debugging and preserve generic, non-sensitive signing errors.
- Preserve verification of historical and mixed-version access-event chains without rewriting past hashes or silently deleting retained evidence.
- Use keyed path pseudonyms, minimize extension metadata, and build access alerts only from sanitized, committed records. Privacy-key failures reject legacy batches explicitly without a raw-path fallback.
- Remove detected identifier snippets from new PHI/de-identification evidence and make limited detector coverage visible rather than reporting a clean PASS.
- Replace keyword-based HIPAA/clinical compliance assertions with unverified configuration/documentation findings; de-identification screening does not certify Safe Harbor or an expert determination.
- Make risk analysis a side-effect-free draft; explicit evidence exports use private, exclusive output files and caller-supplied signing keys.
- Require supported HIPAA modules instead of silently omitting them, and gate signed platform artifacts on actual packaged healthcare checks.

## 1.0.86 - 2026-12-01

This attempted release was not promoted to production. Its draft/tag association
is superseded by the v1.0.87 candidate; do not reuse its artifacts for
the corrected source revision.

### HIPAA Evidence Screening and Planning
- AI-HIPAA-001 through AI-HIPAA-014 screen configuration/documentation for access, audit, integrity, authentication, transmission/storage encryption, minimum necessary, disclosure accounting, BAA/subcontractor tracking, and breach-response topics. These are 14 static checks, not 14 enforced safeguards: evidence remains unverified, missing evidence is not proof of absence, and runtime effectiveness and legal applicability require human review.
- HIPAA Security Risk Analysis module builds a draft, unverified questionnaire-based risk register and treatment plan; it does not complete the organization's risk analysis. HIPAA does not impose a fixed annual SRA cadence.
- Partial PHI/PII screening with custom recognizers for ICD-10, CPT, NPI (checksum-validated), MRN, and health plan beneficiary IDs. Codes alone do not establish PHI, and no hits do not establish its absence.
- AI-DEID-001 provides partial identifier screening, not verification or certification of all Safe Harbor requirements. AI-DEID-002 identifies candidate Expert Determination documentation; keywords or an attestation do not replace a qualified expert's documented determination.
- HITRUST planning labels are unvalidated local topic alignment, not an authoritative, licensed, version-specific CSF crosswalk, assessment, or certification.
- Draft, unverified HIPAA evidence summaries (JSON + PDF), unsigned by default, with optional explicit-key HMAC shared-secret integrity protection. Neither export nor HMAC establishes OCR audit readiness, regulatory acceptance, or independent certification.
- Include AI-LS-004 through AI-LS-009 and AI-TOOL-001 through AI-TOOL-007 in the healthcare profile. Framework references are contextual review leads, not proof that clinical/GxP probes verify HIPAA safeguards.
- Pseudonymize new access-event paths with keyed HMAC and constrained metadata, and preserve versioned legacy event-chain verification. This reduces raw-path exposure in that event path; it is not de-identification, a guarantee of no PHI, or a Business Associate/BAA exemption. Existing raw-path history is retained without automatic purge.
- Declare presidio-analyzer as a dependency; actual detector availability and coverage still depend on local dependencies/models, with degraded or fallback coverage reported explicitly.
- Add test coverage for AI-LS-001 through AI-LS-009 (28 tests, previously untested).
- BAA vendor inventory template and breach response plan template in compliance starter kit.
- Release boundaries, regression cases, breach-notification distinctions, and authoritative HHS references: [HIPAA Release Safety](docs/HIPAA_RELEASE_SAFETY.md).

## 1.0.85 - 2026-11-30

### Security And Reliability
- Include shadow-AI inventory in compiled agents and gate compiled artifacts on a side-effect-free inventory runtime check.
- Distinguish inventory collection failures from successful empty inventories.
- Replace support-token regex validation with bounded ASCII segment validation and parse test script elements with HTMLParser.
- Harden generated HTML reports against mixed-case script terminators and malicious report fields.
- Preserve root gitignore scope and improve model/sink evidence classification without approving unknown providers or suppressing genuine findings.
- Pin audited dependency versions and correct the Marketplace entitlement SDK service name, with offline SDK regression coverage.

## 1.0.84 - 2026-11-30

### Fixed
- Replace the 15-attempt customer readiness loop with a bounded 60-second monotonic deadline while preserving health 200 and unauthenticated status 401 requirements.
- Reject crashed, OOM-killed, or restarting candidates promptly and bound each local probe.
- Retain strictly allowlisted readiness failure diagnostics in deployment journals without forwarding raw subprocess output or credentials.
- Republish security hardening after the 1.0.83 live rollout safely rolled back at MF Dynamics readiness. The original failure cause remains unproven; its quarantined revision is not retried.

## 1.0.83 - 2026-11-30

### Security
- Escape agent-controlled dashboard content and scope fleet finding totals to authorized devices.
- Preserve client organization and unassigned-device scope throughout report navigation and exports.
- Revalidate reseller support authorization and revoke durable support sessions when access ends.
- Route dedicated machine-ingest credentials independently of browser sessions, isolate malformed tenant metadata, and strip spoofed proxy identity headers.
- Activate shared gateway updates with explicit approval, legacy-vhost ownership checks, serialized map updates, and transactional rollback.
- Preserve the existing production gateway content-security and framing headers in the tracked template.

### Verification
- Full local regression suite passed: 1,595 tests before release metadata and security-header preservation.
- Independent DeepSeek and Claude reviews completed; see `docs/SECURITY_HARDENING_VERIFICATION.md` for scope and deployment requirements.

## 1.0.82 - 2026-11-19

### Added
- **Dashboard UI for model monitoring**: summary cards, version drift list, threshold breach list, monitoring gaps, and findings with severity color coding.
- **Dashboard UI for data provenance**: summary cards, integrity violations, unapproved training, lineage breaks, anomalies, and findings.
- **IP, geolocation, and Google AI-agent flag** in cloud-asset alert titles. Forwarder captures `ipAddress`, `isAgenticAction`, and `networkInfo` from Google's Admin SDK Reports API.
- **eTMF HTTP ingest fix**: removed double-parse that caused TypeError on batch ingest.

## 1.0.80 - 2026-11-19

### Added
- **Model monitoring integration**: model registry connector, runtime metric drift detection, threshold breach alerts, version drift detection, missing monitoring gap analysis, and unapproved model detection. API endpoints for ingest and status assessment.
- **Training-data provenance**: dataset registry connector, pipeline event normalization, checksum mismatch detection, unapproved training data detection, lineage break detection, and schema/distribution anomaly flagging. API endpoints for ingest and status assessment.

## 1.0.79 - 2026-11-19

### Fixed
- eTMF ingest endpoint double-parse bug: `_read_json_body` already returns a parsed dict/list; the handler was calling `json.loads()` on it again, causing a TypeError on batch ingest.

## 1.0.78 - 2026-11-17

### Added
- **eTMF completeness assessment**: DIA TMF Reference Model profile, document metadata connector with AI provenance support, ALCOA+ dimension scoring engine (all 9 dimensions), completeness check engine with findings and framework citations, storage tables and methods, API endpoints (ingest, studies, documents, status), and dashboard UI with study/phase selectors, score cards, ALCOA+ grid, missing/present artifact lists, findings, and AI provenance gaps.

## 1.0.77 - 2026-11-17

### Added
- **Actor-aware alert routing** for Protected Cloud Assets: replace the binary "AI only" checkbox with a clear three-option alert-mode selector (All access, Automation only, Human only). Backward compatible — existing `ai_only` policies migrate automatically.
- **Multi-domain Google Workspace Drive forwarding**: support multiple Workspace domains per tenant. Each domain gets its own forwarder instance with independent polling, service account, and state file. New `add_workspace_domain.sh` helper script for adding domains to existing tenants.

### Fixed
- Duplicated timestamp in cloud-asset alert titles.

## 1.0.76 - 2026-11-17

### Fixed
- Republish the verified Codex detection release after a transient tenant restart failure caused the prior signed deployment to roll back and quarantine.

## 1.0.75 - 2026-11-12

### Fixed
- Recover the signed deployment promotion after removing stale, exited backup containers with duplicate customer labels.

## 1.0.74 - 2026-11-12

### Fixed
- Detect the OpenAI Codex CLI and process in Endpoint AI inventory and AI session tracking.

## 1.0.60 - 2026-09-11

### Fixed
- Agent self-updates now replace the running source-mode process instead of creating recursive daemon chains. Compiled onefile agents exit after an executable update so their service manager restarts a clean wrapper pair.

## 1.0.0 — 2026-07-31

### Added
- Signed agent release pipeline: pinned Ed25519 manifest signatures, immutable packaging, and automated GitHub release workflow.
- Agent self-update client: verifies HTTPS origin, pinned signature, newer numeric version, artifact size, and SHA-256 before applying any update.
- MFDynamics migration runbook and preflight script for hostname-based HTTPS / signed-update cutover.
- Tenant-aware proxy authentication with `X-Sentinel-Proxy-Token` and least-privilege default roles.
- Canned-response content for findings and Notion wiki integration.
- Docker image build workflow and PyPI packaging.
- SMB Quickstart guide, sample PDF report generator, and one-command installers for Linux/macOS/Windows.

### Changed
- Rebranded package metadata to `arckon` v1.0.0 and aligned Python requirement to 3.11+.
- Hardened deploy workflow: legacy GCS upload now requires explicit confirmation and no longer silently omits lazily-imported modules.

### Security
- Agent update path only trusts `https` origins and a pinned Ed25519 public key.
- Release artifacts are packaged with an allowlist and signed out-of-repo; private key never enters source control.
- Proxy identity headers are cleared on non-authenticated routes and require a shared proxy token.

## 1.0.56 — 2026-09-07

### Added
- **Super Admin Marketplace Subscriptions dashboard**: view AWS Marketplace buyer identity, product, Standard/Pro plan, entitlement state, last synchronization, and suspension origin for every linked tenant. Per-tenant entitlement Sync actions are super-admin-only and written to the audit log.

## 1.0.55 — 2026-09-07

### Security
- Production deployment now refreshes declared Python requirements in the running container before restart, ensuring remediated dependencies and server-only integrations are applied on every GCS deployment.

## 1.0.54 — 2026-09-07

### Security
- AWS Marketplace fulfillment now verifies current entitlement before activating a tenant, ignores expired entitlements, rate-limits unauthenticated registration-token resolution, preserves manual service suspensions during Marketplace synchronization, and disables nginx access logging for fulfillment URLs carrying the short-lived AWS token.
- Remediated current image-scan findings by requiring `msgpack>=1.2.1` and `setuptools>=78.1.1`.

## 1.0.53 — 2026-09-07

### Added
- **AWS Marketplace SaaS foundation**: tenant marketplace identity and entitlement state, AWS fulfillment landing and one-use activation session, product-code allowlisting, IAM-role-based `ResolveCustomer` and `GetEntitlements` integration, reversible suspension on missing entitlement, and seller technical setup guide.

## 1.0.52 — 2026-09-07

### Added
- **Resolved workflow for Active Issues**: responders can mark an issue Resolved with an optional note. Resolved findings leave Active Issues immediately, preventing duplicate outreach; the next scan validates the resolution. If the finding still fails in a scan received after the resolution, Arckon clears the premature resolution and reopens the issue automatically.

## 1.0.51 — 2026-09-07

### Fixed
- Protected Cloud Asset alerts now show the actual actor (person/AI identity) as the device instead of the cloud provider name. Previously the device field showed "GWORKSPACE" or "AWS" — now it shows "keith@mfdynamics.ai" or "ai-agent@mfdynamics.ai" so you can immediately see who accessed the protected asset.
- Cloud-asset event ingest now resolves the correct customer store when using the agent token (was defaulting to the 'default' store, causing events to not match policies).
- Google Workspace Drive normalizer now correctly extracts the event ID from `arckonEventId` or `id.time` at the top level of the payload.
- Nginx now routes `/api/cloud-assets/` through bearer-token auth bypass (was falling through to dashboard session auth, rejecting forwarder requests).

## 1.0.50 — 2026-09-06

### Added
- **Actor type detection (AI vs human)**: all cloud-asset events now include an `actor_type` field (`ai` or `human`) based on pattern matching of the actor identity (service accounts, assumed roles with AI/agent naming, etc.). Alert titles show `[AI]` or `[User]` so you can see at a glance who/what accessed the protected asset. Event cards in the dashboard show the same label.
- **AI-only policy filter**: each Protected Cloud Assets policy can now be toggled to "AI only" — when enabled, events are still logged but alerts only fire when the actor is classified as AI/automated. Human access is stored silently. The toggle appears as a checkbox in the Add Cloud Policy form and as a badge on policy cards.

## 1.0.49 — 2026-09-06

### Added
- **Google Workspace Drive forwarder script** (`scripts/gworkspace_drive_forwarder.py`): polls the Admin SDK Reports API for Drive audit activities and forwards them to Arckon's authenticated ingest endpoint. Includes state persistence for at-least-once delivery.

### Fixed
- **Remediation gated behind PRO tier**: standard-tier customers now receive full alerts (severity, device, title, details) but without the "Recommended fix" remediation text — they see a "log in to view" fallback instead. Remediation is stripped from all channels: Slack, Teams, Google Chat, email, generic webhook JSON, PSA tickets, and Notion pages. PRO (plus) customers continue to receive full remediation as before.

## 1.0.48 — 2026-09-06

### Fixed
- Windows activation batch script: replaced `timeout /t 1` with `ping -n 2 127.0.0.1` for the service-stop wait loop. `timeout` requires an interactive console and fails under SYSTEM scheduled task context, causing the activation to exit with code 1 before swapping the binary.

## 1.0.47 — 2026-09-06

### Added
- **Google Workspace Drive** adapter for Protected Cloud Assets: monitors Google Docs, Sheets, Slides, and Drive files via the Admin SDK Reports API (Drive audit log). Supports folder-prefix policies (`gworkspace://Protected/Financial`), optional domain restriction, read/write/delete action mapping, and CRITICAL alerts. Customer forwarder polls the Reports API with a delegated service account and sends events to the authenticated ingest endpoint.

## 1.0.46 — 2026-09-06

### Fixed
- Windows activation batch script: moved the `:update_failed` label outside the parenthesized `if/else` block. Batch `goto` labels inside `()` blocks are unreachable, causing the activation task to exit with code 1 and leave the staged binary uninstalled.

## 1.0.45 — 2026-09-06

### Fixed
- **Windows stuck-update detector**: on daemon startup, if a staged `agent.exe.new` exists from a previous failed activation, the agent retries the swap via a SYSTEM scheduled task. This catches the bootstrapping edge case where a pre-v1.0.44 agent staged an update but its child-process activation was killed by `sc stop`.
- **`reinstall` command**: server can now push a `reinstall` command that tells the agent to download and run the full platform installer (`install.ps1` / `install.sh`) as a SYSTEM scheduled task. The installer copies the binary directly — bypassing the self-update swap entirely — making it a reliable one-time bridge for Windows agents stuck on versions with broken self-update activation.

## 1.0.44 — 2026-09-05

### Added
- Protected Cloud Assets now supports Azure Blob Storage diagnostic events and GCP Cloud Storage Cloud Audit Logs, with explicit scopes and optional exact Azure tags or GCP labels.

### Fixed
- Windows agent activation now runs through a temporary SYSTEM scheduled task, so stopping the Arckon service cannot terminate its own updater before the signed binary is installed.

## 1.0.43 — 2026-09-05

### Fixed
- Promoted the Protected Cloud Assets release and CloudTrail ingest-token flow onto the production branch alongside the tag-SHA deployment manifest fix.

## 1.0.42 — 2026-09-05

### Fixed
- Release promotion manifest now records the SHA of the checked-out release tag rather than the workflow's default-branch SHA, ensuring the production deployer applies every tagged release.

## 1.0.41 — 2026-09-05

### Fixed
- Protected Cloud Assets now creates and stores a dedicated per-customer CloudTrail forwarder token with `0600` permissions, rather than relying on an environment variable. Dashboard admins can reveal it explicitly for forwarder configuration.

## 1.0.40 — 2026-09-05

### Added
- **Protected Cloud Assets (AWS S3)**: explicit bucket/prefix policies with optional `Criticality=Critical` tag matching, authenticated CloudTrail S3 data-event ingestion, idempotency by CloudTrail event ID, tamper-evident event storage, CRITICAL alerts, dashboard policy/event views, and a least-privilege deployment guide.

## 1.0.39 — 2026-09-05

### Added
- **Active issue detail panel**: click any active issue card to open a modal with full details — check ID, device, severity, last-seen timestamp, and the full finding description. False Positive / Accept Risk / Close buttons available inside the panel. Esc key or backdrop click closes it.

## 1.0.38 — 2026-09-04

### Added
- **Alert detail panel**: click any alert in the Alert History feed to open a modal with full details — event type, check ID, device, host, process, source, status, channels, timestamp, and alert ID. Close with the Close button, Esc key, or clicking outside. "Mark reviewed" is available from inside the panel too.

## 1.0.37 — 2026-09-04

### Fixed (macOS Protected Files reliability)
- ES collector daemon now **sleep-and-retries on ERR_NOT_PERMITTED** (Full Disk Access not granted) instead of exiting, eliminating launchd's crash-loop "penalty box" that prevented auto-recovery once FDA was granted.
- LaunchDaemon plist adds `ThrottleInterval` (5s) to prevent launchd penalty-box throttling.
- **Agent now auto-starts the ES daemon** if the LaunchDaemon is dead (penalty-box, never installed, or post-FDA grant), so Protected Files monitoring works without manual intervention on non-managed Macs.
- `install.sh` now **opens System Settings → Full Disk Access** directly and clears stale launchd penalty-box state on reinstall.
- `.pkg` postinstall reports daemon state clearly and tells the user the actionable next step.

### Changed
- Protected Files access alert severity raised from **HIGH → CRITICAL** (an AI process reading a protected/secret file is a critical-signal event).

## 1.0.36 — 2026-09-04

### Added
- Protected Files monitoring agent collector: macOS EndpointSecurity (ES) bridge, Linux auditd collector, Windows Event Log collector, AI-process path correlation, bounded event queue, and `post_access_events()` uploader.
- Agent handles `set_protected_paths:` command and auto-starts the platform-appropriate collector on scan cycles.
- `install.sh` auto-installs auditd (Linux) and the signed ArckonESCollector.app + LaunchDaemon (macOS).

## Unreleased (Phase 4: SMB polish & packaging)

### Added
- One-command installer (scripts/install.sh)
- SMB Quickstart + Sample PDF generator
- README polish and FAQ
- CI smoke workflow, Docker & PyPI workflow scaffolds

- One-command installer script
- SMB Quickstart guide (plain-English)
- Sample PDF report generator and template
- Docker image and Docker Hub publishing workflow
- PyPI packaging (pyproject.toml + sdist/wheel)
- README updates targeting both SMB and Enterprise audiences
