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
It satisfies the documentation requirement of **45 CFR \u00a7164.314(a)** and
the subcontractor flow-down requirement of **45 CFR \u00a7164.314(a)(2)**.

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
- **Breach notification timeline** \u2014 the vendor's contractual commitment to notify the covered entity of a security incident, including the maximum time from vendor discovery (e.g. "within 24 hours, no later than 60 calendar days from discovery") so the covered entity can meet its own 60-day HHS OCR clock under 45 CFR \u00a7164.404/\u00a7164.408.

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

This inventory is reviewed at least **annually** and whenever a new AI vendor
is onboarded. The Privacy Officer is responsible for confirming that no ePHI
is sent to any vendor whose BAA status is not `signed`.

- Next scheduled review: [NEXT REVIEW DATE YYYY-MM-DD]
- Last scheduled review: [LAST REVIEW DATE YYYY-MM-DD]
