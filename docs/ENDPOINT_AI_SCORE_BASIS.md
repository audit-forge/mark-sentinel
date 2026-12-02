# Endpoint AI Score Basis

Endpoint AI scores are agent-reported category-based priors or operator-configured
heuristics. They are not trusted control attestations, endpoint severity findings,
HIPAA assessments, or evidence that PHI is safe. Every inventory row remains
**Endpoint assessment: Not assessed**, including sanctioned tools. Organization
approval changes governance only; it does not prove controls effective or
recalculate score, band, or dimensions.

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

`endpoint_ai_inventory.risk_provenance_json` is nullable TEXT. An additive,
idempotent migration leaves all existing fields untouched and provenance NULL.
An incoming legacy update clears previous provenance rather than retaining stale
metadata. Existing scores such as 80 can remain unchanged. No stored score,
band, dimensions, or governance policy is rewritten by migration.

The UI always identifies provenance as **Agent-reported**. Missing, malformed,
inconsistent, or unsupported stored metadata renders as provenance unavailable;
it never becomes an assessed or verified label. Missing or invalid scores render
as Unknown, not zero or LOW. A reported critical score band is not verified
endpoint severity. Labels are controlled text, escaped before rendering, with no
raw provenance JSON embedded in the page.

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
distinct endpoints or just the displayed page. Tenant/client-org scoping,
pagination, role checks, exact-name governance overrides, audit/reset behavior,
and the existing 12-column CSV contract remain unchanged. The CSV download hint
identifies its scores and bands as agent-reported heuristics.

## Verification

`tests/test_endpoint_risk_presentation.py` covers real HTTP legacy/v2 ingestion
and scoped reads, rejection without mutation, old-agent metadata clearing,
additive migration preservation, synthetic agent-model compatibility, safe row
rendering, Unknown scores, legitimate explicit zero scores, freshness boundaries,
read-only lookups, invalid-settings fallback, and page copy. Existing endpoint AI governance,
summary, CSV, and role tests remain regression gates. These are local synthetic
tests, not live deployment or endpoint control-assessment evidence.

Final local full-root verification passed 2,857 tests with zero failures, errors,
or skips. Ruff and `pip check` passed. Actual Claude Opus and DeepSeek reviews
found no remaining blocking defect after the missing-score and stale-observation
fixes. This is static/local review evidence, not a production deployment claim.
