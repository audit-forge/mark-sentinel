# HIPAA Breach Response Plan

**Organisation:** [YOUR ORGANISATION]
**Version:** 1.0
**Effective date:** [EFFECTIVE DATE YYYY-MM-DD]
**Last updated:** [EFFECTIVE DATE YYYY-MM-DD]
**Privacy officer:** [PRIVACY OFFICER NAME] ([privacy@example.com])
**Security officer:** [SECURITY OFFICER NAME] ([security@example.com])
**Legal counsel:** [LEGAL CONTACT] ([legal@example.com])

This plan operationalises the HIPAA Breach Notification Rule (**45 CFR
\u00a7164.400\u2013\u00a7164.414**) and the HITECH Act (**\u00a713402**) for AI
systems that create, receive, maintain, or transmit ePHI. It defines the path
from incident detection, through affected-record count, to the **60-day
notification clock**, to HHS OCR submission, individual notification, media
notification (where required), and the audit log.

> Replace every **[PLACEHOLDER]** with your real value. Keep the standard
> section headers so Arckon's AI-HIPAA-011 through AI-HIPAA-014 checks detect
> this file as the breach response plan artifact.

---

## 1. Incident \u2192 breach determination (\u00a7164.402)

1. **Detection source.** Identify how the incident was discovered (AI-assisted
   breach detection, egress monitoring / DLP, SIEM correlation, anomaly
   detection on model output, vendor notification, or user report).
2. **Discovery timestamp.** Record the **date and time of discovery** \u2014 this
   starts the 60-day notification clock for \u00a7164.404(a) and \u00a7164.408.
3. **Risk assessment (\u00a7164.402(2)).** Complete the four-factor risk
   assessment:
   - (1) Nature and extent of ePHI involved (identifiers, sensitivity)
   - (2) The unauthorised person who used/received ePHI
   - (3) Whether ePHI was actually acquired or viewed
   - (4) The extent to which the risk has been mitigated
4. **Breach determination.** Apply the presumption of a breach unless a
   documented risk assessment demonstrates a low probability of compromise.
5. **Record the determination** in the breach audit log (Section 7).

## 2. Affected-record count

- Number of individuals whose ePHI was acquired, accessed, used, or disclosed
  without authorisation: **[COUNT]**
- Number of residents per state or jurisdiction (drives \u00a7164.406 media
  notification): **[PER-STATE COUNT TABLE]**
- Threshold check: **500 or more** residents of any state/jurisdiction triggers
  media notification (\u00a7164.406) and HHS OCR notification within 60 days
  (\u00a7164.408(b)(2)). Fewer than 500 triggers annual aggregate HHS
  notification (\u00a7164.408(c)).

## 3. The 60-day notification clock (\u00a7164.404(a) / \u00a7164.408)

The clock starts on the **date of discovery** (Section 1, step 2). All
notifications below must be made **without unreasonable delay** and **no later
than 60 calendar days** after discovery. Maintain the clock audit log:

| Milestone | Due (no later than) | Actual date | Responsible party | Evidence reference |
|-----------|---------------------|-------------|-------------------|--------------------|
| Discovery of breach | Day 0 | [DATE] | [NAME] | [LOG ID] |
| Breach determination (risk assessment) | Day 1\u201310 | [DATE] | [NAME] | [LOG ID] |
| Individual notification (\u00a7164.404) | \u226460 days | [DATE] | [NAME] | [LOG ID] |
| Media notification (\u00a7164.406, 500+ only) | \u226460 days | [DATE] | [NAME] | [LOG ID] |
| HHS OCR notification (\u00a7164.408, 500+) | \u226460 days | [DATE] | [NAME] | [LOG ID] |
| HHS OCR notification (smaller breach) | Annual aggregate (Mar 1) | [DATE] | [NAME] | [LOG ID] |

## 4. HHS OCR notification (\u00a7164.408)

- **500+ individuals:** Submit the breach report to the HHS Secretary via the
  HHS OCR Breach Portal (https://ocrportal.hhs.gov/ocr/breach/breach_report.jsf)
  within 60 calendar days of discovery. Include: name of covered entity,
  description of breach, types of ePHI involved, number of affected
  individuals, safeguard measures in place, mitigation steps, and contact
  procedures.
- **Fewer than 500 individuals:** Log the breach and submit annually, no later
  than 60 days after the end of the calendar year (due March 1).

## 5. Individual notification template (\u00a7164.404(b))

Notice must be written in **plain language** and include the elements below.
Deliver by **first-class mail** to the last known address, or by **email** if
the individual previously agreed to electronic notice. For 10+ individuals in
  a state/jurisdiction, also provide substitute notice (\u00a7164.404(c)).

> **Individual notification template**

> Dear [INDIVIDUAL NAME],
>
> We are writing to notify you of a privacy incident that may have affected
> your protected health information. [NAME OF COVERED ENTITY] discovered the
> incident on [DISCOVERY DATE].
>
> **Description of the breach:** [WHAT HAPPENED, including the date of the
> incident and the date of discovery]
>
> **Types of information involved:** [DESCRIPTION OF TYPES OF ePHI, e.g.
> name, address, date of birth, diagnosis codes, medication list]
>
> **Steps individuals can take to protect themselves:** [RECOMMENDED STEPS,
> e.g. monitor explanation-of-benefits statements, request a fraud alert
> from credit bureaus]
>
> **What [NAME OF COVERED ENTITY] is doing in response:** [ACTIONS TAKEN,
> e.g. disabled the AI component, rotated credentials, engaged forensics,
> notified the vendor]
>
> **Contact procedures:** For questions or assistance, contact our Privacy
> Officer at [PHONE] or [privacy@example.com], Monday\u2013Friday, 9:00\u201317:00
> [TIME ZONE].
>
> Sincerely,
> [PRIVACY OFFICER NAME], Privacy Officer
> [NAME OF COVERED ENTITY]

## 6. Media notification template (\u00a7164.406, 500+ residents)

For a breach affecting **more than 500 residents** of a state or jurisdiction,
notify **prominent media outlets** serving that state or jurisdiction without
unreasonable delay and no later than 60 calendar days after discovery.

> **Press release template**

> FOR IMMEDIATE RELEASE
>
> [NAME OF COVERED ENTITY] Notifies Individuals of Privacy Incident
>
> [CITY, STATE] \u2014 [DATE] \u2014 [NAME OF COVERED ENTITY] today announced that
> it experienced a privacy incident affecting the protected health information
> of approximately [NUMBER] individuals residing in [STATE/JURISDICTION].
>
> [DESCRIPTION OF THE BREACH \u2014 mirror the individual-notice content above.]
>
> [TYPES OF INFORMATION INVOLVED]
>
> [STEPS INDIVIDUALS CAN TAKE]
>
> [WHAT THE ORGANISATION IS DOING]
>
> [CONTACT PROCEDURES]
>
> Media contact: [NAME], [TITLE], [PHONE], [media@example.com]

## 7. Breach audit log

| # | Event | Date | Time [TZ] | Recorded by | Evidence reference |
|---|-------|------|-----------|-------------|--------------------|
| 1 | Discovery of incident | [DATE] | [TIME] | [NAME] | [LOG/DET-ID] |
| 2 | Risk assessment completed (\u00a7164.402(2)) | [DATE] | [TIME] | [NAME] | [DOC-ID] |
| 3 | Breach determination | [DATE] | [TIME] | [NAME] | [DOC-ID] |
| 4 | Affected-record count finalised | [DATE] | [TIME] | [NAME] | [DOC-ID] |
| 5 | Individual notifications mailed/emailed | [DATE] | [TIME] | [NAME] | [DOC-ID] |
| 6 | Media notification issued (if 500+) | [DATE] | [TIME] | [NAME] | [DOC-ID] |
| 7 | HHS OCR submission (if 500+) | [DATE] | [TIME] | [NAME] | [CONFIRMATION-ID] |
| 8 | Vendor / business associate notified | [DATE] | [TIME] | [NAME] | [DOC-ID] |
| 9 | Law enforcement delay (if any, \u00a7164.412) | [DATE] | [TIME] | [NAME] | [DOC-ID] |
| 10 | Post-incident review | [DATE] | [TIME] | [NAME] | [DOC-ID] |

## 8. Roles and escalation

- **Privacy Officer:** owns breach determination and individual notification.
- **Security Officer:** owns detection, containment, and the audit log.
- **Legal counsel:** owns risk-assessment documentation and law-enforcement
  delay determination (\u00a7164.412).
- **Communications lead:** owns media notification (\u00a7164.406).
- **Vendor liaison:** owns Business Associate notification and evidence
  collection per the BAA inventory's breach-notification timeline commitment.

## 9. Review cadence

- Next scheduled review: [NEXT REVIEW DATE YYYY-MM-DD]
- Tabletop exercise cadence: [ANNUAL / SEMI-ANNUAL]
- Last tabletop exercise: [DATE]
