# BAA / Vendor Inventory \u2014 Business Associate Tracking

**Organisation:** [YOUR ORGANISATION]
**Version:** 1.0
**Effective date:** [EFFECTIVE DATE YYYY-MM-DD]
**Last updated:** [EFFECTIVE DATE YYYY-MM-DD]
**Responsible party:** [RESPONSIBLE PARTY NAME] ([responsible-party@example.com])
**Privacy officer:** [PRIVACY OFFICER NAME] ([privacy@example.com])

This inventory documents every vendor (including AI model providers, hosted
inference services, managed RAG/vector-database services, and managed
fine-tuning platforms) that creates, receives, maintains, or transmits
electronic Protected Health Information (ePHI) on the organisation's behalf.
It is an unverified planning aid for review under **45 CFR 164.314(a)** and
**164.504(e)**. It does not establish that agreements are executed, adequate,
or enforced, or that subcontractor obligations are satisfied. Template
placeholders and statements such as `signed` cannot trigger HIPAA PASS.

> Replace every **[PLACEHOLDER]** with your real value. Add one row per
> vendor. Keep the standard section headers so Arckon's AI-HIPAA-009 /
> AI-HIPAA-010 checks detect this file as the BAA inventory artifact.

---

## Vendor summary

| # | Vendor name | Service description | BAA status | Subcontractor flow-down | PHI access type | Data handling | Termination terms | Breach notification timeline |
|---|-------------|---------------------|------------|-------------------------|-----------------|---------------|-------------------|------------------------------|
| 1 | [VENDOR NAME, e.g. OpenAI] | [e.g. Hosted LLM inference for clinical summarisation] | [signed / pending / not-required] | [confirmed / pending / n-a] | [e.g. Transmits ePHI as input prompts] | [e.g. No training on customer data; data retained 30 days then deleted] | [e.g. BAA terminates on breach or 30 days' notice; data return/destruction on termination] | [e.g. Vendor commits to notify within 24 hours of discovery, no later than 60 calendar days] |
| 2 | [VENDOR NAME] | [SERVICE] | [signed / pending / not-required] | [confirmed / pending / n-a] | [PHI ACCESS TYPE] | [DATA HANDLING] | [TERMINATION TERMS] | [BREACH TIMELINE] |
| 3 | [VENDOR NAME] | [SERVICE] | [signed / pending / not-required] | [confirmed / pending / n-a] | [PHI ACCESS TYPE] | [DATA HANDLING] | [TERMINATION TERMS] | [BREACH TIMELINE] |

---

## Field definitions

- **BAA status** \u2014 `signed` (a fully executed Business Associate Agreement is on file), `pending` (vendor identified but BAA not yet executed; no ePHI may be sent), or `not-required` (with documented rationale, e.g. vendor does not create/receive/maintain/transmit ePHI).
- **Subcontractor flow-down** \u2014 `confirmed` (the vendor's BAA contractually requires its subcontractors and sub-processors to safeguard ePHI to the same standard, per 45 CFR \u00a7164.314(a)(2)), `pending` (under negotiation), or `n-a` (no subcontractors touch ePHI; documented).
- **PHI access type** \u2014 what the vendor does with ePHI: `creates`, `receives`, `maintains`, or `transmits`; describe the data flow (e.g. "ePHI is transmitted to the model in prompts; the model does not persist prompts").
- **Data handling** \u2014 storage location, retention period, encryption in transit/at rest, training-on-customer-data status, deletion/return process.
- **Termination terms** \u2014 notice period, breach-termination right, and the data return or destruction obligation on termination (45 CFR \u00a7164.314(a)(2)(ii)).
- **Breach notification timeline**: distinguish security-incident reporting from breach notification. Under 45 CFR 164.410, business associates notify the covered entity of a breach without unreasonable delay and no later than 60 calendar days after discovery; a contract may require earlier notice. This is not a grace period. Covered entity individual, HHS and media notice duties have separate applicability and timing rules; see hipaa_breach_response_plan.md.

---

## Vendor detail records

### Vendor 1 \u2014 [VENDOR NAME]

- **Vendor name:** [VENDOR NAME]
- **Service description:** [SERVICE]
- **BAA status:** [signed / pending / not-required]
- **BAA execution date:** [YYYY-MM-DD]
- **BAA document reference:** [DOCUMENT ID / LINK TO SIGNED BAA]
- **Subcontractor flow-down status:** [confirmed / pending / n-a]
- **Known subcontractors / sub-processors:** [LIST, OR "none that touch ePHI"]
- **PHI access type:** [creates / receives / maintains / transmits]
- **Data handling description:**
  - Storage location: [REGION / DATA CENTRE]
  - Retention period: [DURATION]
  - Encryption in transit: [e.g. TLS 1.2+]
  - Encryption at rest: [e.g. AES-256]
  - Training on customer data: [yes / no \u2014 with reference to vendor terms]
  - Deletion/return on termination: [DESCRIPTION]
- **Termination terms:** [NOTICE PERIOD]; breach-termination right: [yes/no]; data disposition: [return / destroy / certify destruction]
- **Breach notification timeline commitment:** [e.g. Vendor will notify the covered entity within 24 hours of discovery of a security incident, and in no event later than 60 calendar days after discovery, to support the covered entity's \u00a7164.404/\u00a7164.408 obligations.]
- **Last reviewed:** [YYYY-MM-DD]
- **Reviewer:** [NAME]

### Vendor 2 \u2014 [VENDOR NAME]

- **Vendor name:** [VENDOR NAME]
- **Service description:** [SERVICE]
- **BAA status:** [signed / pending / not-required]
- **BAA execution date:** [YYYY-MM-DD]
- **BAA document reference:** [DOCUMENT ID / LINK]
- **Subcontractor flow-down status:** [confirmed / pending / n-a]
- **Known subcontractors / sub-processors:** [LIST]
- **PHI access type:** [creates / receives / maintains / transmits]
- **Data handling description:** [STORAGE / RETENTION / ENCRYPTION / TRAINING / DELETION]
- **Termination terms:** [TERMS]
- **Breach notification timeline commitment:** [TIMELINE]
- **Last reviewed:** [YYYY-MM-DD]
- **Reviewer:** [NAME]

---

## Review cadence

Choose and document a risk-based review cadence and review when vendors or
data flows change. Any annual cadence is organizational policy, not a fixed
HIPAA risk-analysis timer. The Privacy Officer verifies actual executed BAAs
where required and documented applicability decisions; a `signed` string is
not proof. No ePHI should be sent without the applicable required assurances.

- Next scheduled review: [NEXT REVIEW DATE YYYY-MM-DD]
- Last scheduled review: [LAST REVIEW DATE YYYY-MM-DD]
