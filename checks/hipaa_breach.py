"""Unverified static breach-response planning signals, never compliance PASS."""
from connectors.config_connector import ScanContext
from .hipaa import _evaluate


def check_hipaa_011(ctx: ScanContext):
    return _evaluate(ctx, 11, "Breach Detection and Response Planning",
                     "45 CFR §164.402, §164.308(a)(6)",
                     r'\b(?:breach[_ -]?detect(?:ion)?|anomaly[_ -]?detection|egress[_ -]?monitoring|dlp|siem|incident[_ -]?detect(?:ion)?|data[_ -]?loss[_ -]?prevention)\b',
                     "Validate incident identification and response under §164.308(a)(6); AI-assisted detection is not itself mandated. Apply §164.402's definition, exceptions and presumption for impermissible uses/disclosures of unsecured PHI, unless a documented assessment shows low probability of compromise using at least the four specified factors. Detection keywords do not establish capability or a reportable breach.")


def check_hipaa_012(ctx: ScanContext):
    return _evaluate(ctx, 12, "Breach Notification Timing and Recipients",
                     "45 CFR §164.404(b), §164.408, §164.410, §164.412",
                     r'\b(?:60[_ -]?(?:calendar[_ -]?)?days?|hhs|ocr|notification[_ -]?clock|without[_ -]?unreasonable[_ -]?delay)\b',
                     "For covered entities, individual notice is without unreasonable delay and no later than 60 calendar days after discovery (§164.404(b)); 60 days is not an automatic grace period. HHS notice for 500 or more individuals is contemporaneous with individual notice under §164.408(b); for fewer than 500, maintain a log and report no later than 60 days after the end of the calendar year of discovery (§164.408(c)). Business associates notify the covered entity without unreasonable delay and no later than 60 days after discovery (§164.410), subject to shorter contractual commitments. Apply discovery rules and qualifying law-enforcement delays (§164.412); do not reset discovery while investigating.", "CRITICAL")


def check_hipaa_013(ctx: ScanContext):
    return _evaluate(ctx, 13, "Individual Breach Notification Planning",
                     "45 CFR §164.404(a)-(d)",
                     r'\b(?:individual[_ -]?notif\w*|affected[_ -]?(?:individual|patient)|notification[_ -]?template|description[_ -]?of[_ -]?(?:the[_ -]?)?breach|types[_ -]?of[_ -]?information|first[_ -]?class[_ -]?mail)\b',
                     "Covered entities notify affected individuals of breaches of unsecured PHI as required by §164.404(a), regardless of the 500-person HHS threshold. Content is specified in §164.404(c), timing in (b), and methods in (d): plain-language description, dates if known, information types, protective steps, response and contact procedures. First-class mail or agreed electronic notice applies; substitute notice addresses insufficient/out-of-date contact information, with different methods for fewer than 10 versus 10 or more individuals, not residency. Consider additional notice in urgent situations under §164.404(d)(3). Validate actual content and delivery; placeholders are not notices.")


def check_hipaa_014(ctx: ScanContext):
    return _evaluate(ctx, 14, "Media Breach Notification Planning",
                     "45 CFR §164.406",
                     r'\b(?:media[_ -]?notif\w*|prominent[_ -]?media[_ -]?outlet|press[_ -]?release|state[_ -]?or[_ -]?jurisdiction)\b',
                     "A covered entity must notify prominent media outlets serving a state or jurisdiction when a breach of unsecured PHI involves more than 500 residents of that state or jurisdiction (§164.406(a)), not a blanket 500-or-more threshold. Notice is without unreasonable delay and no later than 60 calendar days after discovery, subject to §164.412, and includes §164.404(c) content. Exactly 500 individuals can trigger HHS reporting under §164.408(b) without triggering media notice under §164.406. Validate counts, geography and actual delivery.")


def run_all(ctx: ScanContext) -> list:
    return [check_hipaa_011(ctx), check_hipaa_012(ctx),
            check_hipaa_013(ctx), check_hipaa_014(ctx)]
