# HIPAA Breach Response Plan Template

Unverified planning aid, not legal advice or evidence of operational readiness.
Copying, completing or scanning this template cannot establish compliance or
trigger PASS in AI-HIPAA-011 through AI-HIPAA-014. Obtain qualified review of
current requirements and test the actual process. See HIPAA_MODULE_LIMITATIONS.md.

Organisation: [ORGANISATION]
Covered entity / business associate role: [ROLE AND SCOPE]
Privacy officer: [CONTACT]
Security officer: [CONTACT]
Legal counsel: [CONTACT]
Effective date / review date: [DATES]

## 1. Detection and Breach Determination

Record the discovery source, such as incident reports, egress monitoring, DLP,
SIEM or anomaly detection, and verify that detection and escalation work.
AI-assisted detection is not itself required by HIPAA.

Apply 45 CFR 164.402's definition and exceptions. An impermissible use or
disclosure of unsecured PHI is presumed a breach unless the covered entity or
business associate demonstrates a low probability of compromise through an
assessment of at least: nature and extent of PHI (identifiers and likelihood
of re-identification), the unauthorized recipient, whether PHI was actually
acquired or viewed, and mitigation. Document the rationale and evidence.

Discovery is not deferred until an investigation ends: apply the actual or
reasonable-diligence knowledge rules and applicable imputation rules in
164.404(a)(2) and 164.410(a)(2). Consult counsel on applicable exceptions,
secured PHI and qualifying law-enforcement delays under 164.412.

Discovery date and basis: [DATE / BASIS]
Assessment and determination reference: [RESTRICTED RECORD REFERENCE]
Incident owner and escalation path: [OWNER / PATH]

## 2. Recipients and Thresholds

Count affected individuals, not database rows or records. Separately determine
residency per state or jurisdiction. Do not treat 500 as a universal threshold.

| Recipient | Covered entity obligation |
|-----------|---------------------------|
| Affected individuals | Notice of a breach of unsecured PHI as required by 164.404(a), regardless of the HHS reporting threshold |
| HHS Secretary, 500 or more individuals | Notice contemporaneously with individual notice under 164.408(b) |
| HHS Secretary, fewer than 500 individuals | Maintain a log; submit no later than 60 days after the end of the calendar year of discovery under 164.408(c) |
| Prominent media outlets | Required when more than 500 residents of a state or jurisdiction are involved under 164.406(a) |

Exactly 500 individuals can trigger the larger-breach HHS rule without the
media rule. Media residency thresholds are separate from the total HHS count.

Total affected individuals: [COUNT / VERIFIED BASIS]
Residents per state or jurisdiction: [COUNTS / VERIFIED BASIS]
Recipient and threshold decisions: [RESTRICTED REFERENCE]

## 3. Timing and Responsibilities

Individual and required media notices must be provided without unreasonable
delay and no later than 60 calendar days after discovery (164.404(b),
164.406(b)), subject to qualifying 164.412 delays. This is not an automatic
60-day grace period. HHS timing depends on the thresholds above. Calculate
the smaller-breach year-end deadline rather than assuming March 1 every year.

Business associates notify the covered entity without unreasonable delay and
no later than 60 calendar days after discovery under 164.410; contracts may
require earlier notice. Include identities of affected individuals and other
available information required by 164.410(c), providing further information
as it becomes available. Do not wait for a final investigation to escalate.

| Milestone | Applicable deadline and basis | Owner | Actual date | Restricted evidence reference |
|-----------|-------------------------------|-------|-------------|-------------------------------|
| Discovery | [DATE / BASIS] | [OWNER] | [DATE] | [REFERENCE] |
| BA to covered entity notice | [DEADLINE / CONTRACT] | [OWNER] | [DATE] | [REFERENCE] |
| Individual notice | [DEADLINE / NO UNREASONABLE DELAY] | [OWNER] | [DATE] | [REFERENCE] |
| Media notice if required | [DEADLINE / RESIDENCY BASIS] | [OWNER] | [DATE] | [REFERENCE] |
| HHS notice | [DEADLINE / COUNT BASIS] | [OWNER] | [DATE] | [REFERENCE] |
| Law-enforcement delay if applicable | [164.412 BASIS / DURATION] | [OWNER] | [DATE] | [REFERENCE] |

HHS submission process and confirmation reference: [PROCESS / REFERENCE]

## 4. Individual Notification Template

Use plain language and all content required by 164.404(c). Delivery methods
are in 164.404(d), not (c): first-class mail to the last known address or
electronic mail if the individual agreed. Address deceased individuals and
urgent circumstances as applicable. Substitute notice is triggered by
insufficient or out-of-date contact information, not the number of residents
in a jurisdiction. Under 164.404(d)(2), fewer than 10 individuals and 10 or
more have different substitute-notice methods. For 10 or more, review the
90-day website or prominent print/broadcast media notice and toll-free
number requirements. Obtain legal review of the actual delivery plan.

Dear [INDIVIDUAL],

[BRIEF DESCRIPTION OF WHAT HAPPENED, INCLUDING BREACH AND DISCOVERY DATES IF KNOWN]

[TYPES OF INFORMATION INVOLVED]

[STEPS INDIVIDUALS SHOULD TAKE TO PROTECT THEMSELVES]

[WHAT THE COVERED ENTITY IS DOING TO INVESTIGATE, MITIGATE AND PREVENT RECURRENCE]

[CONTACT PROCEDURES INCLUDING THE REQUIRED CONTACT METHODS]

[AUTHORIZED SIGNATORY]

## 5. Media Notification Template

For more than 500 residents of a state or jurisdiction, identify prominent
outlets serving that area. Include the information required by 164.404(c)
and meet 164.406 timing; individual notice and HHS reporting remain separate.

Release authority and outlets: [AUTHORITY / OUTLETS]
Release date: [DATE]
Approved release with required content: [RESTRICTED REFERENCE]
Delivery confirmation: [REFERENCE]

## 6. Evidence, Review and Exercises

Keep investigation records, decisions, notices, submission confirmations and
evidence of delivery securely with appropriate access and retention controls.
Do not paste patient information into scanner inputs or this planning template.
Document the basis for notifications or why notice was not required, consistent
with 164.414's burden of proof. Plan owners must test escalation and delivery.

Next review and risk-based exercise cadence: [DATES / RATIONALE]
Last exercise, findings and corrective actions: [RESTRICTED REFERENCES]
