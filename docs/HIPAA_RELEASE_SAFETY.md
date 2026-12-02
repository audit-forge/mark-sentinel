# HIPAA Release Safety

## Release Boundary

The corrected v1.0.87 HIPAA features support configuration/documentation evidence screening
and planning, not a completed legal assessment, enforcement of safeguards,
certification, or assurance of OCR audit readiness. Findings and framework
citations are review leads. Qualified reviewers must establish applicability,
scope, actual data flows, deployed behavior, operational effectiveness, and
contractual obligations. Do not supply real patient data merely to test a scan.

This note corrects the new release claims and records local regression coverage
for the hardening work. It does not certify a deployment or validate every
included module. Profiles, scores, check counts, and an exported report must not
be sold as proof of compliance. The healthcare/HITRUST profiles and starter-kit
templates have separately documented boundaries.

## Corrected Blockers

The following implementation boundaries have focused local regression cases.
Test presence is not evidence that a production rollout or full audit occurred;
record the actual run result separately.

| Blocker addressed by hardening | Regression cases | Claim now permitted |
| --- | --- | --- |
| Disabled settings, comments, placeholders, and mere keywords could imply implemented HIPAA safeguards. | `tests/test_hipaa_static_safety.py`: disabled-value matrix, positive/negated evidence, defaults, conflicts, empty inputs, bounded evidence, addressable safeguards, breach thresholds. | AI-HIPAA-001 through AI-HIPAA-014 are static configuration/documentation screens. Positive evidence remains WARN/unverified; empty inputs SKIP. They do not enforce 14 controls or prove a violation when evidence is missing. |
| Questionnaire answers or detected terms could imply a completed SRA. | `tests/test_hipaa_assessment_safety.py`: malformed answers, unknown risk, complete self-attestation, keyword-only inputs, draft exports. | Questionnaire-derived risk registers and treatment plans remain DRAFT/UNVERIFIED, even with complete self-attestation. |
| Reports, signatures, and mappings could imply audit readiness or certification. | `tests/test_hipaa_assessment_safety.py`: minimized JSON/PDF, unsigned default, explicit signing key, HMAC semantics, private/non-overwriting exports, failed writes; `tests/test_hitrust_profile.py`: local planning labels. | Evidence summaries are drafts. HMAC provides shared-secret integrity, not independent attribution, regulatory acceptance, or certification. HITRUST labels are unvalidated planning topics, not authoritative CSF controls or a licensed/version-validated crosswalk. |
| Identifier screening or pipeline/attestation keywords could imply verified de-identification. | `tests/test_deidentification_checks.py` and `tests/test_presidio_connector.py`: no-hit warnings, pipeline keywords, candidate expert artifacts, clinical codes, partial/fallback coverage, sanitized output and exceptions. | Heuristics identify possible identifiers and documentation for review. No-hit output cannot certify Safe Harbor, and documentation signals cannot establish Expert Determination. |
| Raw-path exposure and event-chain upgrades could be hidden behind a hashing claim. | `tests/test_access_event_upgrade_privacy.py`: actual historical writers, mixed-version upgrades, preserved historical rows, old/new tampering, key separation/failures, metadata injection, synthetic new-payload/storage checks. | Keyed path pseudonymization reduces exposure in new access events. Version-aware verification preserves historical evidence; it does not remove historical PHI. |
| Clinical keyword matches could imply implemented safeguards or leak probe content. | `tests/test_static_clinical_safety.py`: positive, disabled, commented, and missing clinical configuration; categorical evidence; bounded live-probe claims. | Static clinical evidence remains unverified; a passing synthetic probe describes only the observed probe behavior. |

Final local verification of the frozen v1.0.87 implementation on 2026-12-01
ran full root discovery: **2,748 passed, zero failures, errors, skips, or
deselections**. This supersedes the earlier partial 307-pass run. The installed
Presidio analyzer and local NER model were exercised in both the full suite and
a standalone integration test; neither was skipped. External test networking and
repository writes were denied, with loopback allowed for local boundary tests.
Ruff and `pip check` passed. The resolved root/admin dependency audit reported
79 packages with zero known advisories and no skipped packages at that time.
The locally installed NER model is not on PyPI and could not itself be audited
by pip-audit. These are local regression results, not live deployment or
regulatory validation. Native signed-artifact tests remain a separate release
gate and must complete before promotion.

Evidence-bundle export is currently a library API for explicit callers, not a
new authenticated dashboard export workflow. HMAC signing requires an explicit
caller key. A PDF or JSON file does not establish an approved assessment.

## Remaining Limits

- **Legacy raw history remains.** Upgrades deliberately retain historical event payloads and hashes, including raw paths where previously stored. There is no automatic purge or retroactive de-identification. Review retained databases, backups, exports, and access controls under an approved retention/remediation plan; do not rewrite audit history casually.
- **Pseudonymization is not de-identification or a BAA exemption.** Keyed HMAC paths remain linkable within their key scope; metadata and other telemetry fields may still identify people or contain PHI. Path handling alone cannot establish that Arckon never receives PHI. Evaluate all services/data flows and covered-entity/business-associate roles with qualified privacy/legal reviewers, and execute BAAs when required. HHS explains that even a cloud provider unable to view encrypted ePHI can be a business associate [1][2].
- **No fixed annual HIPAA SRA mandate.** The Security Rule requires an accurate and thorough risk analysis and ongoing review/update. Set a justified cadence and reassess relevant changes and risks; HHS guidance does not specify a single mandatory annual frequency. A draft questionnaire is not that organizational analysis [3]. Other programs or contracts may separately impose annual work.
- **Addressable does not mean optional.** Assess whether an addressable implementation specification is reasonable and appropriate; implement it if so. Otherwise document why and implement an equivalent alternative measure if reasonable and appropriate. A disabled encryption or logoff setting is a review lead, not an automatic legal conclusion [4].
- **Breach deadlines are recipient-specific, not a 60-day grace period.** Determine whether an incident is a breach of unsecured PHI under the definition, exceptions, and applicable risk assessment. Individual notice must be without unreasonable delay and no later than 60 calendar days after discovery, subject to qualifying law-enforcement delay. Business associates notify the covered entity without unreasonable delay and no later than 60 days; contracts may require earlier notice. For breaches affecting 500 or more individuals, covered entities notify HHS contemporaneously with individual notice, without unreasonable delay and within the 60-day outer bound. For fewer than 500, log and report to HHS no later than 60 days after the end of the calendar year of discovery; this annual reporting option does not defer individual notice. Required media notice concerns more than 500 residents of a state or jurisdiction, not simply 500 affected people, and has the unreasonable-delay/60-day limit [5][6].
- **Safe Harbor is more than a regex scan.** It requires removal of the enumerated identifiers of the individual and relatives, employers, or household members, plus no actual knowledge that the remaining information could identify the individual. Partial text heuristics cannot establish all requirements, especially for unstructured content. Neither a clean screen nor a documented redaction pipeline certifies de-identification [7].
- **Expert Determination requires a qualified expert, not a keyword.** A person with appropriate statistical/scientific knowledge and experience must determine that identification risk is very small in the relevant recipient/context, and document the methods and results. An artifact's presence, job title, checkbox, or attestation is not verification of that determination [7].
- **Detection and export coverage are bounded.** Local models/dependencies, fallback rules, input types, and scan limits constrain screening. A clinical code or NPI alone does not establish patient-linked PHI; absence of detections does not establish its absence. Minimized outputs and synthetic canary tests apply to the tested paths, not every log, telemetry field, storage location, or historical artifact.

## HHS Sources

These are authoritative HHS resources, not claims of HHS endorsement. Retrieval
attempts during this documentation pass returned HTTP 403; the page bodies were
not independently retrieved here. Verify current guidance and applicable law
with qualified reviewers before relying on a release or making a legal decision.

1. [HHS: Business Associates](https://www.hhs.gov/hipaa/for-professionals/privacy/guidance/business-associates/index.html).
2. [HHS: HIPAA and Cloud Computing](https://www.hhs.gov/hipaa/for-professionals/special-topics/cloud-computing/index.html), including encrypted ePHI and no-view services.
3. [HHS: Guidance on Risk Analysis](https://www.hhs.gov/hipaa/for-professionals/security/guidance/guidance-risk-analysis/index.html), including frequency and ongoing risk analysis; 45 CFR 164.308(a)(1)(ii)(A), 164.308(a)(8), and 164.306(e).
4. [HHS: Required and Addressable Implementation Specifications](https://www.hhs.gov/hipaa/for-professionals/security/laws-regulations/index.html), Security Rule summary; 45 CFR 164.306(d)(3).
5. [HHS: Breach Notification Rule](https://www.hhs.gov/hipaa/for-professionals/breach-notification/index.html); 45 CFR 164.402, 164.404, 164.406, 164.408, 164.410, and 164.412.
6. [HHS: Submitting Notice of a Breach to the Secretary](https://www.hhs.gov/hipaa/for-professionals/breach-notification/breach-reporting/index.html), distinguishing 500-or-more reporting from smaller breaches.
7. [HHS: Guidance Regarding Methods for De-identification of PHI](https://www.hhs.gov/hipaa/for-professionals/privacy/special-topics/de-identification/index.html); 45 CFR 164.514(a)-(b).
