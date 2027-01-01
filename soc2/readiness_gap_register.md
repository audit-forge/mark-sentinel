# SOC 2 Readiness Gap Register

Status: **DRAFT - owner approval needed**. As of 2026-12-10, repository review only.
No live host, cloud, credentials or external evidence was inspected for this work.
No control below is marked operating/closed. Parent deployment owners must supply
actual-state evidence; prepared code and historical PASS records are not substitutes.

Proposed scope: Security, Availability and Confidentiality, pending approval despite
the existing README's declaration. No observation period start is established.
See the [proposed policy](retention_backup_recovery_policy.md) and
[engagement decision form](independent_auditor_engagement.md).

## Open Gaps

All owners and dates are **unassigned/TBD** until management accepts them. Priority
P0 blocks the relevant rollout or recovery claim; P1 blocks readiness sign-off for
the stated control, not necessarily every unrelated operational activity.

| ID / priority | Prepared or reported state, not live proof | Required closure evidence / approval |
| --- | --- | --- |
| G01 / P0: Off-host backup | Local backup/verifier code and runbook prepared; off-host uploader documented as unimplemented. | Parent confirms deployed coverage and coherent capture, encrypted off-host object/version, independent download verification, original paired-key recovery, exact release availability and isolated service restore. Local copy or upload exit status alone is insufficient. |
| G02 / P0: Identity segregation | No live backup identity/IAM inspection in this review. | Approve backup/recovery roles separate from routine application administration, least privilege, protected key custody, restore authorization and access review; verify actual configuration without repository secrets. |
| G03 / P0: Immutability | No lock configuration or retention approval verified. | Legal/privacy review of purpose, region, deletion/holds and lock mode before enabling. Verify isolation/tamper resistance and recovery testing; record any approved alternative. No blanket bucket lock. |
| G04 / P0: Notification route | Maintenance exposes failed-unit/journal state; no delivery destination verified. Backup scheduling requires separate approval. | Parent verifies monitored destination, accountable responder, test failure delivery/acknowledgment and recovery for backup, capacity, cleanup/freeze gaps and log-ingestion failures before unattended reliance. |
| G05 / P0: Legal/retention approval | Proposed schedule only; report code has a 90-day default, other AI-data guidance differs by class. | Approve per-class purpose/schedule, customer contracts, jurisdictions, regions, processing/deletion duties and legal holds. Verify live configuration and deletion records. Device cleanup hold is not legal hold or report-retention exemption. |
| G06 / P0: Service BIA | RPO 24h/RTO 8h proposed, not achieved or approved. | Service/dependency BIA, approved recovery tiers and contracts, measured loss/recovery timings, monthly representative and quarterly end-to-end tests with failures/remediation/retests. |
| G07 / P0: Security-safe restore | Local integrity verification does not establish coherent cross-database authorization recovery. | Prove original paired-key decryption, tenant boundaries, credentials/grants/sessions revoked after capture remain denied, and deletion records reapplied before service. Fail closed when authoritative current revocation state cannot be reconstructed. Never reseed master keys. |
| G08 / P1: Observation evidence | Policies, helper code and older test narratives exist; no current operating period verified. | Agree dates with CPA; retain complete dated populations, reviews, backup/restore records, alerts, changes, access reviews and exceptions throughout the actual period. Protect evidence for proposed 24 months from control-period end once approved. |
| G09 / P1: External CPA selection | Three public research candidates, no selection/contact. | Complete decision form: entity/scope, period, optional Type I, budget/signer, signing-firm license, independence/QA, evidence access and engagement terms. Platform purchase is not required. |
| G10 / P1: Penetration test | Program documentation is not a current independent test or remediation result. | Approved external/application/API/tenant/auth scope as relevant, dated qualified testing, findings triage, remediation and retest evidence; agree timing with auditor. No provider contacted in this task. |
| G11 / P0: Source-fault/Linux/Nuitka acceptance | Source tests and maintenance/backup code are prepared; macOS/mock seams do not prove Linux host behavior. | Parent supplies actual Linux/Nuitka run evidence: real freezer/cgroup/proc visibility, sandbox rename, active-reference protection, fault injection for source mutation/read failure, missing/mismatched keys, WAL/coherence, capacity/I/O failures and interruption/recovery. Demonstrate fail-closed behavior, owned thaw and continued service; preserve release/test identity. |
| G12 / P1: Runtime maintenance | Daily capacity and weekly apply-cleanup units/runbook prepared; deployment/enablement not established here. | Verify fixed ephemeral target, >=24h age, dead PID, reference-free verified quiescence, permissions, deployment/migration interlocks, failure recovery, daily/weekly run review and delivery route. Exclude records, backups, keys and Docker assets from cleanup. |
| G13 / P1: Security-log lifecycle | 90-day searchable/12-month-total retention is a proposal. | Inventory auth/admin/security sources, verify collection completeness, clock consistency, tamper/access controls, ingestion-gap alerts, review/response tickets, retention settings and archive retrieval. Minimize customer payloads/secrets. |
| G14 / P1: Historical document reconciliation | README declares scope/period guidance; older restore record calls quarterly testing mandatory. Neither establishes current state. | Program owner reconciles those documents separately. This task does not edit them. Record approved scope/period; treat old PASS as historical, not off-host DR or current RPO/RTO proof. |

## Closure Rules

- Assign an accountable owner and target date; keep status open until approval and
  attributable evidence exist. Record evidence reference, environment/release,
  execution date, reviewer and limitations. Store sensitive evidence in protected
  read-only reviewer access, not the repository.
- Distinguish **code prepared**, **deployment verified**, **control operating** and
  **auditor examined**. A test passing at one date does not prove operation over a
  period. Do not copy historical PASS counts into current closure evidence.
- No new automated Docker/backup/customer-data deletion until required archive/
  recovery verification and applicable policy approval; existing lawful deletion
  obligations remain. Ephemeral scratch cleanup is a separate bounded operation.
- Management owns risk acceptance and control operation; the independent CPA
  decides examination sufficiency and opinion. No readiness document guarantees
  SOC 2 certification, a report, or an unmodified opinion.

## Source Basis

- [AICPA SOC suite](https://www.aicpa-cima.com/resources/landing/system-and-organization-controls-soc-suite-of-services): CPA assurance services, not self-attestation.
- [Schellman Type II explanation](https://www.schellman.com/services/soc-compliance-and-attestations/soc-2): operating effectiveness over a period.
- [Linford Availability criteria](https://linfordco.com/blog/availability-soc-2-trust-service-principle/): A1.2 backup/recovery infrastructure; A1.3 recovery procedure tests.
- [Linford CC8.1 testing](https://linfordco.com/blog/change-management-risks/): actual approvals/testing and complete change populations, not policy text alone.
- [ICO erasure guidance](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/individual-rights/individual-rights/right-to-erasure/): live/backup deletion, beyond-use handling and scoped legal exceptions; UK-specific and under review.

These sources support the control objectives, not mandatory numerical retention
or testing schedules. Source detail and limitations are in the proposed policy.
