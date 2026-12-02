# HIPAA and HITRUST Planning Limitations

AI-HIPAA-001 through AI-HIPAA-014 perform generic per-control static scans of
the supplied readable files. They do not test runtime enforcement, deployment
scope, patient data flows, executed contracts, notice delivery, or operational
effectiveness. They do not determine whether HIPAA applies or a law was violated.

Candidate configuration/documentation evidence always yields WARN with
"configuration/documentation evidence, effectiveness not verified". Disabled
or negated signals and defaults/placeholders also yield WARN, not compliance
FAIL: applicability and actual deployment need review. No relevant evidence
means unknown, not proof that a safeguard is absent. Empty/unscanned inputs
are SKIP. Comments and Python docstrings are excluded where recognized.

This is conservative lexical triage, not a language interpreter: aliases,
inheritance, nested settings, dynamic values, environment overrides, external
controls, negation and document meaning cannot be resolved reliably. A default
value is not an effective deployed value. A keyword is not an implemented
safeguard. Multiple conflicting settings require manual resolution. Positive
references remain useful leads for reviewers, never compliance PASS.

Each result contains at most six evidence references, only `file_index=N;
line=N`. Indexes are one-based in supplied `ScanContext.files` iteration order,
and line numbers refer to the original content. Negative/default references
are prioritized. No filenames, raw values, source lines, matches or patient
data are emitted by these modules. References may be truncated; no absence or
coverage conclusion follows. Keep scanner inputs free of patient information.

## Legal Qualifications

- Automatic logoff (164.312(a)(2)(iii)), encryption/decryption
  (164.312(a)(2)(iv)), and transmission encryption (164.312(e)(2)(ii)) are
  addressable, not optional checkboxes. Under 164.306(d)(3), assess whether
  reasonable and appropriate, implement if so, otherwise document why and
  implement an equivalent alternative if reasonable and appropriate.
- Risk analysis under 164.308(a)(1)(ii)(A) and ongoing review under
  164.308(a)(1)(ii)(D), 164.308(a)(8), and 164.306(e) are not a mandated fixed
  annual timer. Set a justified cadence and revisit changes and new risks.
- Minimum necessary and accounting of disclosures have exceptions; do not
  equate every PHI use or disclosure with a universal logging obligation.
- Section 164.316's six-year documentation retention is not a blanket mandate
  to retain all audit logs, prompts or responses for six years.
- Breach notification concerns unsecured PHI and the definition, exceptions
  and assessment in 164.402. Individual notice is not limited to large breaches.
  Individual timing is in 164.404(b), content in (c), methods in (d).
- Individual and required media notice must be without unreasonable delay,
  no later than 60 calendar days after discovery, subject to qualifying
  law-enforcement delay. Sixty days is not an automatic grace period.
- HHS reporting for 500 or more individuals is contemporaneous with individual
  notice (164.408(b)). Smaller breaches are logged and reported no later than
  60 days after the end of the calendar year of discovery (164.408(c)). Media
  notice requires more than 500 residents of a state or jurisdiction (164.406).
  Exactly 500 is not a universal media trigger. Business associates notify the
  covered entity under 164.410; contracts can impose shorter timelines.
- Substitute individual notice depends on insufficient/out-of-date contact
  information, not state residency, with different rules for fewer than 10
  versus 10 or more individuals (164.404(d)(2)).

## Profile Boundaries

Healthcare mappings are local planning topics, not verified coverage or OCR
readiness. HITRUST labels are explicitly unvalidated planning alignment, not
licensed normative control/domain references, a version-specific crosswalk,
an assessment, or certification. Use current licensed HITRUST materials and
qualified assessors for actual mappings and certification work.

These guarantees apply only to the two modules above. Risk analysis,
de-identification, other detectors/checks, aggregate scoring, evidence bundles
and output/storage modules are outside this change and have independent
limitations. A broader profile or report may include their results; this work
does not validate their PASS decisions or certify a whole profile.

References: [45 CFR Part 164](https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164),
[HHS breach guidance](https://www.hhs.gov/hipaa/for-professionals/breach-notification/index.html).
Confirm current law and applicability with qualified counsel; these templates
and static scans are not legal advice.
