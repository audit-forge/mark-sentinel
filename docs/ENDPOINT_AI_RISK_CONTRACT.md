# Endpoint AI Risk Contract

Release 1.0.89 changes public risk presentation as described below. Publishing
source alone is not evidence of deployment; verify the signed live revision and
public UI/API/CSV behavior before claiming the correction is operational.

## Assessment Boundary

Without substantiated endpoint assessment evidence, primary endpoint risk is
**Not assessed**, represented by `assessment_status: "NotAssessed"`. Unknown risk
is neither zero nor LOW. No actual verified endpoint assessment workflow is built.
No agent-supplied field can establish an assessed or verified state.

Tool discovery, reported running state, governance approval (including
`sanctioned`), and operator-configured dimensions are not proof of effective
controls or endpoint risk. Supported provenance metadata has only
`confidence: "unverified"`; validation establishes payload consistency, not truth.
Missing historical metadata must not be upgraded into inferred proof.

This document defines the NotAssessed read/output contract. It is not a claim
that every integration path is already wired, tested, or deployed. Version 88
remains the current stable version. There is no next-release or production
completion claim here.

## Input And Retention

The currently implemented producer still calculates numeric legacy heuristics
from category priors and operator settings. Retaining those internal unverified
priors supports existing input compatibility; it does not justify primary risk
scores or assessed bands.

The ingestion contract remains an explicit integer `risk_score` from 0 through
100 and a consistent string `risk_band`. Missing scores, booleans, numeric
strings, and non-integer numbers are rejected. Explicit integer 0 with LOW is
valid input, not evidence of an assessed low-risk endpoint. Legacy agents may
omit provenance. When present, provenance must satisfy the supported unverified
model, basis, source, dimensions, and score/band consistency rules described in
[Endpoint AI Score Basis](ENDPOINT_AI_SCORE_BASIS.md).

Stored scores, bands, dimensions, provenance, and governance are not rewritten by
this contract. There is no zeroing migration, inferred historical basis, or
conversion of legacy data into assessment evidence. Existing provenance storage
and old-agent metadata-clearing behavior remain unchanged.

## Shared Projection

All primary read surfaces must use the same read-only projection:

| Field | Primary value | Secondary reported field |
| --- | --- | --- |
| `risk_score` | `None` / JSON `null` | `reported_risk_score` |
| `risk_band` | `None` / JSON `null` | `reported_risk_band` |
| `risk_dimensions_json` | `None` / JSON `null` | `reported_risk_dimensions_json` |
| `risk_provenance_json` | `None` / JSON `null` | `reported_risk_provenance_json` |

`assessment_status` is `NotAssessed` for every current inventory entry. Secondary
fields retain available reported values without manufacturing missing metadata.
Projection must not mutate stored rows and must remain stable if applied again:
an existing secondary reported value is not overwritten with a projected null.

Secondary reported context must be clearly labeled agent-reported and unverified.
It must not supply primary severity badges, risk ordering, assessed summaries, or
numeric primary export cells. Invalid or unsupported stored provenance remains
unavailable, not verified. An agent assertion cannot override this boundary.

## Summaries And Ordering

For the full selected tenant/client-org scope, `by_risk_band` is:

```json
{
  "CRITICAL": 0,
  "HIGH": 0,
  "MEDIUM": 0,
  "LOW": 0,
  "NotAssessed": 42
}
```

Here 42 is an illustrative scoped total of tool entries, not distinct endpoints
or the displayed page size. All known assessed bands are zero because no
substantiated assessments exist. In particular, zero known critical assessments
does **not** mean no critical risk exists. The primary card and row presentation
must be neutral and communicate **Not assessed**, not a reassuring zero-critical
or low-risk state.

`by_reported_risk_band` retains secondary counts of unverified reported bands.
It is not an assessed-severity distribution; unrecognized or empty stored bands
are excluded, so these secondary buckets need not sum to the scoped total.

Order the scoped inventory by `last_seen DESC, tool_name ASC, device_id ASC,
id ASC`, before applying pagination. Tool/device tie-breaks avoid preserving
a producer's score-sorted insertion order. Do not sort a page after selecting it, or use
legacy reported scores to imply risk priority among unknown assessments.
Tenant/client-org isolation, authorization, governance overrides, and audit/reset
semantics remain unchanged.

An inventory read failure is **Unavailable**, not an empty inventory, zero
assessments, or low risk. The dashboard must distinguish unavailable data from
a successful empty response. Failed summary reads now return a generic 503
instead of the previous 500 response, without exposing exception details.

## Outbound Compatibility

This is an intentional **outbound compatibility change**. JSON consumers that
previously required numeric primary scores must accept nullable primary risk
fields and use `assessment_status`. They must not turn null into zero or LOW, or
promote secondary `reported_risk_*` values back into primary assessments.

CSV preserves exactly these 12 header names and their order:

```csv
Tool,Category,Governance,Risk Score,Risk Band,Running,Endpoint,Platform,Source,Install Path,First Seen,Last Seen
```

Both `Risk Score` and `Risk Band` cells now contain the literal string
`NotAssessed`, not a numeric heuristic, zero, LOW, or an empty cell. Preserving
headers does not preserve value/type compatibility. Coordinate consumers,
including numeric parsers, spreadsheet imports, and downstream reports, to accept
the output string. No secondary heuristic columns are added to this export.
The numeric integer **input** contract is unchanged; output strings must not be
sent back as valid input scores.

## Observation Freshness

The running card remains **Entries last reported running**, and the column remains
**Last reported running**. These are reported observations, not real-time activity
or assessment proof. The freshness threshold remains **900 seconds**, compared
with the server wall clock. Valid timestamps up to and including 900 seconds old
show neutral Yes/No with report age; older timestamps show Unknown (stale).
Missing, invalid, nonpositive, or future timestamps show Unknown with report age
unavailable. Rendering does not rewrite stored running flags or summary counts;
the running card still includes stale entries whose stored last report says
running. Freshness never changes `assessment_status` or supplies risk evidence.
