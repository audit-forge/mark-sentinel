# Endpoint AI Score Basis

Without substantiated endpoint assessment evidence, the primary risk state is
**Not assessed** (`assessment_status: "NotAssessed"`), not a numeric score or a
known risk band. This includes sanctioned tools. No verified endpoint assessment
workflow is built; an agent field cannot assert an assessed state.

The currently implemented producer still emits numeric, category-based priors or
operator-configured heuristics for legacy input compatibility. These are retained
as internal unverified priors and secondary reported context, not primary endpoint
risk. They are not trusted control attestations, endpoint severity findings,
HIPAA assessments, or evidence that PHI is safe. Governance approval, operator
configuration, and reported running state do not establish assessment evidence.
See [Endpoint AI Risk Contract](ENDPOINT_AI_RISK_CONTRACT.md) for the shared
projection and intentional outbound compatibility change.

## Payload Contract

Legacy agents may omit `risk_provenance`, but every incoming entry must explicitly
provide an integer `risk_score` from 0 through 100 and its consistent string
`risk_band`. Missing scores, booleans, numeric strings, and non-integer numbers
are rejected with HTTP 400, even without provenance. Explicit 0 with LOW remains
valid. Historic stored zero scores cannot establish their original provenance;
they are not rewritten or given an inferred model or basis. Present provenance
must have exactly:

```json
{
  "model_version": "category_baseline_v2",
  "basis": "category_heuristic",
  "source": "category_baseline",
  "confidence": "unverified",
  "configured_dimensions": {}
}
```

The source `operator_configured` requires a nonempty
`configured_dimensions` object. Its keys must be drawn from `data_sensitivity`,
`validation_status`, `regulatory_impact`, `human_oversight`, and `change_control`.
Values must be integers from 0 through 20, not booleans, and match the reported
`risk_dimensions`. Both `category_baseline` and `invalid_operator_configuration`
require an empty configured object. The latter reports invalid score settings
and fallback to category priors, not verified configuration or control evidence.
All three sources require the same model, basis, unverified confidence, all five
valid dimensions, a score equal to their sum, and the
matching band: LOW 0-24, MEDIUM 25-49, HIGH 50-74, CRITICAL 75-100.
Unsupported models, verified claims, extra/freeform metadata, and malformed
provenance are rejected with HTTP 400. These checks establish payload consistency,
not the truth of an agent's claims or the adequacy of configured values.

## Score Settings

Supported category keys are exactly `coding_assistant`, `local_llm`, `saas_ai`,
`image_gen`, `transcription`, and `mcp`. Category matching is case-sensitive.

Example agent configuration (synthetic tool name, not endpoint evidence):

```json
{
  "gxp_risk_overrides": {
    "validation_status": {"coding_assistant": 10}
  },
  "endpoint_ai_risk_contexts": {
    "Fixture Tool": {
      "dimension_scores": {
        "data_sensitivity": 5,
        "validation_status": 8,
        "regulatory_impact": 10,
        "human_oversight": 5,
        "change_control": 10
      }
    }
  }
}
```

`endpoint_ai_risk_contexts` uses exact, case-sensitive tool names, not patterns,
aliases, or an `exact_tool` configuration key. `Fixture Tool` does not match
`fixture tool`. Each tool object supports only `dimension_scores`; the five
dimension keys listed above accept integers 0-20, not booleans or numeric strings.
Tool-specific scores take precedence over category overrides; omitted dimensions
retain category overrides or priors, not implicit zero. `gxp_risk_overrides` maps
dimension names to supported category names and numeric scores. Unknown category
keys, including typos, must be handled by the agent's invalid-configuration
fallback rather than silently ignored. The server does not ingest settings or
independently validate which settings were applied: it checks the reported
provenance contract. Invalid settings must not suppress inventory; the agent
reports category fallback with source `invalid_operator_configuration` and an
empty `configured_dimensions` object, without freeform error details.

## Storage And Presentation

The shared read projection sets primary `risk_score`, `risk_band`,
`risk_dimensions_json`, and `risk_provenance_json` to Python `None` (JSON `null`)
and sets `assessment_status` to `NotAssessed`. Historical or incoming reported
values are available only as secondary `reported_risk_score`,
`reported_risk_band`, `reported_risk_dimensions_json`, and
`reported_risk_provenance_json`. Missing reported values remain missing; no model,
basis, confidence, or proof is inferred from them, including stored zero scores.

`endpoint_ai_inventory.risk_provenance_json` remains nullable TEXT. The existing
additive provenance migration leaves preexisting score fields untouched and
provenance NULL. An incoming legacy update clears previous provenance rather than
retaining stale metadata. The NotAssessed projection is read-only: it does not
rewrite stored scores, bands, dimensions, provenance, or governance, and requires
no migration to zero or other replacement values. Existing scores such as 80 or
explicit 0 can remain stored without becoming primary assessments.

Primary UI risk presentation is **Not assessed**, with neutral styling. Any
secondary provenance is identified as **Agent-reported**. Missing, malformed,
inconsistent, or unsupported stored metadata renders as provenance unavailable;
it never becomes an assessed or verified label. A reported critical score band
is not verified endpoint severity. Labels are controlled text, escaped before
rendering, with no raw provenance JSON embedded in the page.

Recognized configured metadata is labeled **Agent-reported: Configured overrides
asserted by agent (unverified)**, not independently attributed operator evidence.
Invalid settings are labeled **Agent-reported: invalid score settings; category
fallback**. Both remain not assessed.

The running card is **Entries last reported running**, and the column is **Last
reported running**. These are reports, not real-time activity. Row age is compared
with the server wall clock: valid report timestamps up to 900 seconds old show
neutral Yes/No with report age; older reports show Unknown (stale) with report
age. Missing, invalid, nonpositive, or future timestamps show Unknown with report
age unavailable. Rendering never changes stored running flags or summary counts;
the card still includes stale entries whose stored last report says running.

Summary counts represent tool entries across the full selected scope, not
distinct endpoints or just the displayed page. With no verified assessments,
known assessed bands (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) each count zero and the
`NotAssessed` bucket equals the scoped total. Zero known critical assessments is
not evidence of an absence of critical risk. The primary summary card is neutral
and communicates Not assessed, not a green or reassuring zero-critical result.
Secondary `by_reported_risk_band` counts describe unverified stored heuristics,
not assessed severity; empty or unrecognized reported bands are excluded.
An inventory load failure is Unavailable rather than a fabricated zero count or
successful empty state.

Tenant/client-org scoping, role checks, exact-name governance overrides, and
audit/reset behavior remain unchanged. Ordering is `last_seen DESC, tool_name ASC,
device_id ASC, id ASC`, applied before pagination across the selected scope.
Name/device tie-breaks avoid retaining score-sorted batch insertion order.
Unassessed entries are not prioritized by legacy reported risk scores.

CSV retains its 12 header names and order, but both `Risk Score` and `Risk Band`
cells contain the string `NotAssessed`. This is an intentional outbound value/type
compatibility change, not an unchanged CSV contract. Numeric consumers must be
coordinated to accept nullable primary risk in JSON and the output string in CSV;
they must not coerce either to zero or LOW. The integer input contract above is
unchanged. Secondary reported values do not replace these primary export cells.

## Verification

The NotAssessed contract requires verification of shared projection, scoped
summaries, neutral presentation, CSV value/type changes, and recent-first ordering
before pagination. Existing ingestion, provenance validation, migration
preservation, freshness, governance, CSV security, and role tests remain relevant
regression gates; older assertions expecting numeric primary output must change
without relaxing integer input validation.

This documentation-only change does not establish that all integration paths or
tests have been updated, that a verified assessment workflow exists, or that any
deployment occurred. Version 88 remains the current stable version; this document
makes no next-release commitment. Local synthetic tests and static review are not
live endpoint control-assessment evidence.
