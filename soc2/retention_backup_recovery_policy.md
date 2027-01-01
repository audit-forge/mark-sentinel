# Retention, Backup And Recovery Policy

Status: **DRAFT - owner approval needed**. Prepared 2026-12-10. Not certification,
an approved production policy, or evidence that controls are operating.

## Scope And Authority

The existing [program README](README.md) declares Security, Availability and
Confidentiality; these are the **proposed scope**, pending management and auditor
agreement. Privacy law still applies even if Privacy is not a scoped category.
SOC 2 is an independent CPA attestation, not self-certification [1, 2]. It sets no
universal retention duration; schedules must reflect risks, commitments, contracts
and applicable law. The numbers below are proposals, not SOC 2 requirements.
This document changes no active retention settings or deletion jobs.

## Proposed Retention Schedule

| Record class | Proposed schedule | Purpose and approval condition |
| --- | --- | --- |
| Daily backups | Daily recovery points, 35 days from capture | Recent corruption/deletion recovery and incident discovery; validate coverage and storage cost. |
| Weekly backups | Weekly recovery points, 12 weeks from capture | Recovery from faults discovered after the daily window; justify customer-data duplication. |
| Monthly backups | Monthly recovery points, 12 months from capture | Longer-latency recovery needs; approve only for a documented purpose consistent with deletion commitments. Not a default customer archive. |
| Security logs | 90 days immediately searchable; archive through 12 months **total** from event time | Detection, investigation and sampling; minimize payloads/secrets and test archive retrieval. Not 90 days plus 12 months. |
| Organization's audit evidence | 24 months from the relevant control period's end | Examination sampling, follow-up and comparison across cycles; record period-end and disposal date. This is not the CPA firm's workpaper policy. |
| Customer report payloads | Existing 90-day report baseline, separately governed | Subject to contracts, lawful processing, privacy/deletion duties and scoped legal holds. Verify deployed configuration; this draft neither extends nor shortens it. Other data classes may have different existing schedules. |

The report baseline is supported by `storage.py`'s 90-day default and
[capacity planning](../docs/ARCKON_30K_GCP_CAPACITY_PLAN.md), not proof of live
configuration. Reconcile [existing AI-data guidance](../docs/data_retention_policy.md)
by data class before approval. Backup expiry is not live-record deletion; all copies
need an approved disposition path. No automatic Docker pruning, backup expiry or
new customer-data deletion is authorized until the required recovery/archive is
verified and the applicable policy is approved. This does not suspend existing
lawful deletion duties or authorize indefinite retention.

## Backup And Recovery Acceptance

- Proposed **RPO: 24 hours; RTO: 8 hours**, pending a service-level business impact
  analysis (BIA), dependency inventory and customer commitments. Neither is achieved
  merely by scheduling a daily job. Record backup age, lost writes and elapsed
  recovery time through validated service readiness.
- Follow [backup operations](../docs/BACKUP_RECOVERY_OPERATIONS.md). Prepared local
  code is not off-host durability: the documented bundle is plaintext, has fixed
  coverage/exclusions, and lacks an implemented off-host uploader. Verify actual
  coverage, coherent capture of coupled databases/configuration/security state,
  encryption, authenticity/integrity, access separation and monitored failures.
- Before accepting a recovery point, independently verify its off-host object
  identity/version and a downloaded copy's integrity; restore in isolation without
  production integrations. Retain the verified release and rebuild dependencies.
- Protect root-controlled master-key storage with role-based, least-privilege
  access and audited recovery access. Recover the **original paired keys** with
  their encrypted data; never reseed/generate replacement master keys to make a
  restore appear successful. Demonstrate decryption and separately controlled key
  recovery without publishing keys, credentials or credential digests.
- Test a representative data restore **monthly** and critical-service end-to-end
  recovery **quarterly**, rotating coverage and retesting after material changes.
  These are proposed cadences, not universal SOC 2 frequencies. Record recovery
  point, scope, timestamps, integrity/completeness, decryption, application checks,
  measured RPO/RTO, owner review, defects and successful retests.
- A backup can contain obsolete credentials, grants and sessions. Before service
  resumes, reconcile revocations and authorization changes **since capture** using
  independently preserved current security state. Test revoked devices, sessions,
  users and grants remain denied, including tenant/organization boundaries. If that
  state is unavailable, fail closed and require approved credential invalidation
  and re-enrollment; restoring a backup must not revive old access.
- Reapply deletion records and applicable privacy restrictions **before returning
  restored data to service**. Validate that deleted records do not reappear.

## Holds, Immutability And Scratch

- Device `cleanup_hold` preserves a device during an operational enrollment/block
  workflow. It is **not** a legal hold, report-retention exemption, or permission
  to retain all customer history indefinitely.
- Legal holds require authorized legal review, case/purpose, precise record scope,
  custodian, review date and release authorization. Record retention exceptions
  separately. Review contracts, GDPR/UK GDPR applicability and deletion across live
  systems, replicas and backups before any bucket lock or immutable retention.
- Separate payloads, logs, evidence and keys by access/retention scope. Validate
  lock mode, irreversibility, region and hold-release behavior before enabling it;
  immutability creates no lawful basis to keep personal data. Where applicable,
  keep backup data subject to erasure beyond use until approved expiry [5, 6].
- Root-run capacity cleanup targets only approved ephemeral runtime directories,
  **not records**. Under [maintenance safeguards](../docs/HOST_CAPACITY_MAINTENANCE.md),
  eligible scratch must be at least 24 hours old, have a dead producer PID, be
  reference-free, and pass verified quiescence, ownership and deployment interlocks.
  Age or two process scans alone are insufficient. No broad root-directory cleanup.
- Intended cadence: capacity review **daily**, runtime apply-cleanup **weekly**,
  only after host acceptance and approval. No live enablement is asserted here.
  Backups, keys, Docker assets, reports, logs and audit evidence are outside scratch
  cleanup. Test the actual failure-notification route before unattended reliance.

## Mapping And Evidence

| Criteria | Control/evidence focus |
| --- | --- |
| CC7, especially event detection/monitoring | Log completeness, ingestion gaps, alert review, investigations and response. |
| CC8.1 | Approved/tested changes to retention, logging, backup and recovery configuration. |
| A1.2, if Availability scoped | Operated/monitored backup processes and recovery infrastructure. |
| A1.3, if Availability scoped | Recovery procedure tests, measured outcomes and remediation. |
| Confidentiality, if scoped | Classified-data protection and approved disposal across copies. |

Evidence must identify the actual environment, release, time, owner and control
population. Historical PASS entries in `backup_restore_test.md` are historical
records, not current recovery proof; its claim that quarterly testing is universally
required by SOC 2 is not adopted here. See the [gap register](readiness_gap_register.md)
and [engagement/decision form](independent_auditor_engagement.md).

## Public Sources

1. [AICPA SOC suite](https://www.aicpa-cima.com/resources/landing/system-and-organization-controls-soc-suite-of-services): SOC offerings are services CPAs provide as assurance reports.
2. [360 Advanced SOC 2](https://www.360advanced.com/soc-2/): describes an independent CPA examination and explicitly distinguishes a report/opinion from certification.
3. [AICPA 2017 TSC, revised 2022 points of focus](https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022): official publication; full download required registration and was not inspected in public research.
4. [Linford Availability criteria](https://linfordco.com/blog/availability-soc-2-trust-service-principle/): reproduces A1.2 backup/recovery infrastructure and A1.3 recovery procedure testing, each against entity objectives, not the proposed numerical schedule.
5. [ICO storage limitation](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/data-protection-principles/a-guide-to-the-data-protection-principles/storage-limitation/): justify retention by purpose; do not retain personal data longer than needed.
6. [ICO erasure](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/individual-rights/individual-rights/right-to-erasure/): addresses backups as well as live systems, beyond-use handling and legal exceptions. UK regulator guidance, flagged as under review; obtain jurisdiction-specific legal approval.
7. [Linford common criteria](https://linfordco.com/blog/soc-2-security-criteria-principle/): CC7 System Operations, CC8 Change Management; not every point of focus is compulsory.
8. [Linford change management](https://linfordco.com/blog/change-management-risks/): CC8.1 evidence includes approvals, testing and production-change reconciliation.
