# Inventory and Scan Evidence Remediation

## Scope

This follow-up to release 1.0.84 repairs Linux agent dependency closure, adds
side-effect-free extracted-artifact inventory verification, replaces six
CodeQL-triggering constructions, improves static evidence accuracy, and fixes
related HTML report rendering defects. It does not disable findings, approve AI
providers, or change the models selected by existing integrations.

## Coverage and findings

- Linux compiler inputs and native build options include shadow inventory.
  Compiled runtime verification exercises populated and empty synthetic snapshots
  before configuration, service, auto-update, discovery, or reporting activity.
- Inventory collection failures return failure rather than pretending collection
  succeeded. A successful empty inventory remains distinct from an error.
- Root `.gitignore` protection cannot be overwritten by a nested ignore file.
- Python comments, true docstrings, and structurally recognized literal argparse
  help are excluded from model evidence. Filtering falls back to the original
  source on errors. Executable expressions and other strings are retained, but
  detection is heuristic: retained defaults or model-selection expressions are
  not necessarily recognized, and embedded examples can still produce findings.
- Latest-tag checks exclude recognized image keys, including image-suffixed keys,
  but retain nested explicit model fields and model aliases. This is not a complete
  schema-aware separation of image and model configuration, does not establish
  image immutability, and does not excuse floating model versions.
- Executable Python sink detection uses AST calls; embedded HTML/JavaScript
  strings and bytes remain subject to analysis. Unknown dynamic `.execute()`
  calls without SQL evidence are visible as MEDIUM/WARN, not critical failures.
  Strong sink patterns retain their existing failure/warning behavior, including
  in mixed cases. These heuristics do not prove dataflow or exploitability.
  Global sanitizer usage is not proof that every individual sink is protected.
  Collector path exclusions, file-size limits, and file-count budgets also limit
  coverage; a passing static result is not whole-application safety certification.
- Generated report fields use context-appropriate escaping and safe JSON script
  embedding, including mixed-case script terminators and malicious identifiers.
- Dependency ranges are replaced with audited exact direct pins. The Marketplace
  entitlement client uses the SDK's supported service name, covered with real
  SDK construction and offline Stubber tests.

## Operational verification

On 2026-11-30 the obsolete transient `arckon-cloudcli-diagnostic.service` failure
was cleared only after the root-context current deployment artifact check
succeeded and the production deployment service was confirmed successful.
The agent service and deployment timer remained active. No production release,
restart, model-policy change, or customer credential rotation was performed for
this follow-up.

## What is not an all-pass guarantee

Config-only scans cannot prove absence of shadow AI; AI-SUPPLY-004 remains WARN
when monitoring/approval evidence is insufficient. Likewise, unknown model
pinning remains WARN and genuine floating runtime defaults remain findings.
Intentional test fixtures and documentation references are not proof of deployed
models. Do not change actual model defaults without an approved compatibility and
model-selection decision merely to make a scan green.

These source changes must pass independent review, tests, and compiled-artifact
CI. They do not repair already installed agents until a separately authorized
signed release is built, published, and deployed. CodeQL alert closure must be
confirmed by analysis of the pushed revision; a green workflow alone is not proof
that the main-branch alerts have closed.

## Review Evidence

On 2026-11-30 the final frozen source passed 1,897 tests, with zero failures,
errors, skips, or deselections. Ruff and `pip check` passed. The resolved product
root/admin dependency closure (46 packages) and isolated verifier environment
(73 packages) had no known vulnerabilities reported by pip-audit at that time.
Tests denied external network access and did not perform actual AWS/provider calls.

Actual DeepSeek review used `ollama/deepseek-v4-pro:cloud`, session
`ses_dd2d6deabffezyy70a4IefWgKQ`. Actual Claude review used `claude-opus-5`, session
`967e721d-89d1-438e-a770-dd765bf0b09c`. Review findings were corrected and the final
reviews approved commit/push without a blocking finding. Both reviews were static
and are not guarantees that all vulnerabilities or heuristic misclassifications
are absent. Known model defaults and approval-policy questions remain visible.

Hosted CI for commit `01940d7` passed 1,897 tests and compiled both Linux binaries.
Both compiled runtime verification modes passed outside the checkout. Hosted
CodeQL analysis removed the six targeted findings on that revision, with zero
new findings relative to main; 58 baseline findings remained. The fixes were
merged in PR #41 as `cdbe87f` after passing required checks.

After the customer demo the operator separately authorized signed release
1.0.85 and a health-gated production rollout. This release changes version
metadata only relative to the reviewed implementation. Production success must
be recorded separately after signature verification, rollback-protected rollout,
and live tenant/agent checks; publishing source alone is not deployment evidence.
