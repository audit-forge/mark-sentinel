# Automatic Endpoint Technical Assessment

## Scope

This feature automatically evaluates narrowly scoped technical observations. It
does not assess legal applicability, business impact, PHI use, clinical safety,
or overall endpoint risk. Existing primary risk fields remain NotAssessed.
Governance labels and category priors are not scoring inputs. The assessment is
automated, not human-reviewed or independently attested. Customer bearer
authentication is not device-specific cryptographic attestation.

## Observation Contract

An optional inventory-entry `technical_evidence` object contains exactly:

```json
{
  "schema_version": "endpoint_technical_observation_v1",
  "observed_at": 1700000000,
  "listener_binding": {
    "collection_status": "observed",
    "attribution": "exact_process_current_user",
    "processes": [{"pid": 123, "started_at": 1699999900}],
    "binding_scopes": ["loopback"],
    "complete": true
  },
  "credential_permissions": {
    "collection_status": "not_observed",
    "files_checked": 0,
    "owner_only": null,
    "other_readable": null,
    "acl_evaluated": false,
    "context_matches": false
  },
  "command_approval": {
    "collection_status": "observed",
    "policy": "approval_required",
    "configuration_scope": "user_known_locations",
    "complete": true
  }
}
```

Collection statuses: observed, not_observed, access_denied, unsupported,
invalid_configuration, collection_failed, ambiguous_identity. Unknown or extra
keys are rejected. There is no agent-supplied assessment, score, severity,
approval, or verified-status field. No raw paths, IPs, secrets, command lines,
configuration blobs, or snippets belong in this contract. At most 16 processes,
three unique binding scopes, and eight credential paths are represented.

Observed listener attribution is `exact_process_current_user` or
`exact_process_owner`, with at least one process. Non-observed listener results
use `unknown` attribution, empty processes and binding scopes, and `complete: false`.
For root collection, `exact_process_owner` means the agent reports matching exact
known process identity, PID and creation time before and after socket collection,
with real, effective and saved UIDs equal and unchanged across those reads.
This does not authorize scanning all user homes. Credential metadata and supported
configuration fields may be collected only from an unambiguous matched process
owner's password-database home at known allowlisted relative paths. Multiple or
ambiguous owners leave credential and configuration checks unknown. Raw UIDs and
home paths are never exported. Both observed attribution values use identical
finding rules and score weights.

Observation time is agent-reported. Server receipt time, snapshot identity,
organization binding, rule results, score and expiry are server-owned. Old,
future-invalid or unavailable observations cannot earn current scores. TTL is
900 seconds; replaying the same old observation cannot extend its expiry.

## Versioned Finding Model

Model `endpoint_technical_findings_v1` evaluates three fixed checks. Scores are
policy-defined technical finding points, not probabilities, compliance scores,
or measured business impact. They are not category defaults.

| Check | Adverse observation | Points |
| --- | --- | ---: |
| listener_binding | Exact attributed process reports a wildcard TCP binding | 40 |
| listener_binding | Exact attributed process reports a non-loopback interface binding | 30 |
| credential_permissions | Known credential-store metadata supports access by other local users, with matching user context and evaluated ACL/path traversal | 60 |
| command_approval | Supported known user configuration permits broad command execution | 40 |

Use the maximum adverse finding, not a sum of potentially correlated facts.
Bands: HIGH at 60 or more, MODERATE at 30 or more, LOW above zero. This version
does not invent CRITICAL findings. A listener does not prove Internet reachability
or absence of authentication; a permission setting does not prove execution.

Each check is pass, fail, or unknown within its stated collection scope. Missing
files, permission errors, ambiguous identity and unsupported schemas are unknown,
not successful controls. Incomplete collection cannot support a clean PASS.
Dedicated credential-store files are not opened for content. Allowlisted
permission configuration files are read locally up to the byte limit to parse
supported fields; unrelated values in those files may temporarily enter memory,
but only allowlisted enum/numeric facts are exported, never the file verbatim.

No eligible observations: NotAssessed, null score. Some evaluated checks and no
adverse observations: Partial, null score. An adverse observation: FindingsObserved,
maximum rule score, with coverage and unknown checks explicit. All three scoped
checks pass: NoFindingsObserved, score zero and NO_FINDINGS band, never a LOW
overall endpoint-risk claim. Coverage is evaluated checks out of three; it is not
overall security coverage or confidence. Expired evidence is Stale with no current
score. Scope changes invalidate old assessment visibility until a new snapshot.

## Source Limitations

Matched process identity is agent-reported, not independently verified or device
attestation, including when collection runs as root. Per-tool observations may
aggregate processes from multiple users; they do not establish a single user's
credential or configuration context. Public source assurance remains
`authenticated_customer_agent_report`, always an unattested source, regardless of
listener attribution, privileges or findings. Automated review does not upgrade
that assurance. These limitations accompany empty and evaluated public results.

## Persistence And Public Boundary

Accepted API snapshots, receipts, membership links, evidence and assessments are
written atomically. No GET, summary, renderer or CSV creates assessments. Current
rows bind to a server-owned snapshot; older tasks/snapshots cannot replace newer
results. Missing tools and legacy updates invalidate prior current assessments.
Keep at most 100 operational snapshot revisions per device, pruning only during
ingestion. This is bounded operational history, not an immutable compliance ledger.
Assessments are appended only for incoming tools on registered devices. Absent
tools are invalidated through snapshot membership without repeated assessment
clones. An unregistered device cannot earn a technical score; a fresh accepted
snapshot after normal device registration is needed.

Expose a separate `technical_assessment` object constructed only from server-owned
assessment records. Agent objects with that name must not be trusted. Preserve
existing primary NotAssessed fields and secondary reported heuristics. CSV keeps
its existing 12-column overall-risk contract. UI and JSON add technical results,
coverage, freshness, source assurance, and limitations without calling them a
reviewed HIPAA or endpoint-risk assessment. Tenant/org permissions are unchanged.

## Automatic Operation And Limits

Collection runs with the normal endpoint inventory cycle, nominally every five
minutes, without asking users to enter scores or classify the tool. No GET, page
refresh or export triggers collection, network probes or scoring writes. Stored
results expire after 15 minutes rather than staying current indefinitely.
Metadata collection has an internal eight-second soft monotonic budget checked
between operations. Budget exhaustion leaves unfinished checks unknown. It
cannot preempt an in-flight operating-system syscall or stalled filesystem.

The initial collector supports exact recognized Ollama, OpenCode, Claude Code,
OpenAI Codex and llama.cpp process identities and known user configuration paths.
It does not scan every application or home directory. Root agents may resolve a
stable observed process owner's known home; ambiguous or absent owners stay
unknown. A root service never assumes that its own account settings belong to a
tool merely because that tool was discovered on PATH.
JSONC parsing preserves quoted strings and URLs, rejects duplicate keys and
malformed input, and never falls back to a keyword match.

Linux supports the scoped socket/configuration checks and metadata protection
checks when ACL/path traversal can be evaluated. macOS socket and configuration
checks are supported subject to OS permissions; extended-ACL protection remains
unknown. Native Windows identity/ACL collection is not implemented in this
initial version, so unsupported checks remain unknown. Passing a Windows
packaging self-test is not proof of native collector coverage.

Configuration files are read only at bounded, allowlisted permission-setting
locations. Those files can contain unrelated secrets, so do not claim the parser
never encounters secret values in memory. Dedicated credential-store contents,
environment secrets and patient files are not opened by this collector. Other
agent components have their own collection scopes.
No part of this feature guarantees that all telemetry is PHI-free or determines
Business Associate status.

Server snapshot and assessment IDs identify the stored record underlying a
technical result. They provide traceability, not endpoint attestation. Source
assurance and the fact that results are automated/not human-reviewed remain
visible beside any technical points. Business context and overall risk remain
unassessed, even with complete coverage of this small technical check set.

## Local Verification And Publication

The final frozen implementation passed 3,558 full-root tests with zero failures,
errors or skips. Ruff and `pip check` passed. Actual independent Claude Opus and
DeepSeek static reviews found no remaining blockers. These results do not establish
native collector coverage on every supported packaging platform or a production
deployment. The new early runtime flag is synthetic and must also pass the actual
signed-artifact release gates before publication.

A separate, network-denied and filesystem-write-denied local dry run used the
five canonical tool names from the existing inventory. Only aggregate results
were printed; nothing was uploaded or stored as a server assessment. It observed
loopback-only listener evidence for Ollama and OpenCode, but other checks were
unknown/incomplete, so both results were Partial with no numeric score. The other
three names had insufficient observations and stayed NotAssessed. This was local
validation, not an authenticated server assessment, new inventory discovery, or
proof of those tools' overall security posture.

The feature requires a separately authorized updated agent/server release.
Existing observations are not retroactively converted into technical evidence.
Production 1.0.89 remains unchanged until that release is committed, signed,
deployed and verified. No user needs to enter technical scores, but unsupported
or inaccessible evidence remains unknown rather than producing a default number.

The public presenter may preserve an optional server-owned `evidence_reference`
from its explicit trusted `stored` argument. The object contains exactly
`snapshot_id` and `assessment_id` (integers from 1 through `2**63 - 1`) and
`received_at` (a server epoch integer from 0 through 253402300799). Booleans are
not integers in this contract. The store getter derives these values from root
SQL ID and receipt fields, not agent objects or agent-supplied assessment JSON.
References support tracing a stored assessment to its operational snapshot;
they are not source proof, device attestation or human review. Source assurance
and `Automated` review status remain unchanged.

Shared projections may call the presenter again and retain a valid reference for
fresh or stale eligible records in the same context. An invalid reference is
omitted without invalidating otherwise valid findings. Empty results have no
reference by default; scope, snapshot or presence guard failures never carry a
reference forward. References allow no strings, digests, paths, UIDs or extra
fields. They are not accepted in the agent observation contract. Renderers must
use the server-owned assessment argument, never a claimed `technical_assessment`
on an agent entry; that trust boundary belongs to the parent server integration.
