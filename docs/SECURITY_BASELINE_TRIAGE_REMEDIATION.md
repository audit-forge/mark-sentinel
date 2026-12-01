# Security Baseline Triage — Item 4 Remediation

## Scope

This documents the resolution of the four remaining host-config scan findings
on branch `fix/security-baseline-triage` through evidence and policy, not score
manipulation. No scanner logic was weakened to suppress a signal; the only
scanner change is the addition of a test-fixture exclusion for the
AI-DEPLOY-001 `.gitignore` gap, which is not actionable for fixtures that use
synthetic credentials.

The scanners `checks/supply_chain.py` and `checks/output_safety.py` are owned
by other agents and were not modified here. `storage.py` (where the AI-OUT-005
sinks live) is owned by another agent; it was not modified by this agent for
the Item 4 triage. The +82 line delta in `storage.py` on this branch is from
another agent's parallel containment work (tenant-boundary / gateway hardening)
and is out of scope for this triage item. The three AI-OUT-005 sink locations
referenced below were verified against the current `storage.py` content.

## AI-SUPPLY-005 — Model Version Pinned (Not Floating Latest)

Resolution per reference: pin where it can be done safely, document where it
cannot.

| Reference | Action | Reason |
|---|---|---|
| `connectors/ollama_connector.py` `DEFAULT_MODEL` | **Pinned** `"llama3"` → `"llama3.1:8b-instruct-q4_K_M"` | Genuine floating Ollama alias. The pinned tag is a specific checkpoint (and the repo's own canonical pinned example). This value is only the fallback when `connect()` is called without an explicit model; `audit.py` and `server.py` always pass `--model`. |
| `docs/PILOT_TESTER_HANDOFF.md` example | **Pinned** `--model llama3` → `--model llama3.1:8b-instruct-q4_K_M` | Documentation example; updated to demonstrate the pinned form. |
| `connectors/claude_connector.py` `DEFAULT_MODEL` | **Documented, intentionally retained** as `"claude-sonnet-4-6"` | This is the canonical Anthropic alias used consistently across `server.py` and `audit.py`. Per the policy in `docs/INVENTORY_SCAN_REMEDIATION.md`, changing it is an approved model-selection decision, not a scan-hygiene fix. A dated snapshot (e.g. `claude-sonnet-4-6-YYYYMMDD`) must be approved before pinning. The scanner honestly continues to report this as floating until then. |
| `audit.py` `--model` CLI default `gemini-1.5-flash` | **Reviewed, documented** | A floating Google alias. Not currently detected by the scanner (the floating regex covers `gemini-pro`/`gemini-flash` but not the `1.5` variants — a scanner-recognition gap owned by another agent). The default doubles as a sentinel in `audit.py` (lines 194, 546) that swaps to `claude-sonnet-4-6` for `--mode anthropic`; pinning it is therefore a model-selection change requiring coordination, not a standalone fix. |
| `aibom_generator.py` | **Reviewed, clean** | The only model strings are in comments (lines 26-28), which the scanner blanks via `_python_evidence_source`. Line 149 (`'qwen' in vl`) is a substring classifier, not a model assignment. No floating reference. |
| `tests/test_scan_evidence_accuracy.py` | **Intentionally retained** | These are the scanner's own regression fixtures that prove floating models are detected. Changing them would break detection coverage. |
| `tests/test_ai_spend.py`, `tests/test_runtime_checks.py`, `tests/test_ai_optimization.py` | **Intentional test data** | Test fixtures use `gpt-4o` / `claude-sonnet-4-6` as spend-record keys, not deployed models. Per policy, "intentional test fixtures and documentation references are not proof of deployed models." A host-config scan target does not include the test suite. |

Net effect: the genuine, safely-pinnable runtime defaults are pinned; the
canonical Anthropic alias remains an honestly-reported, documented floating
reference pending an approved model-selection decision.

## AI-DEPLOY-001 — .gitignore Gap (WARN)

The WARN appeared when scanning a target directory that has no `.gitignore`
(e.g. `test/fixtures/deploy-baseline`, `tests/`). The root repo `.gitignore`
correctly protects `.env`, but a per-subdirectory scan does not load the root
ignore file.

Resolution: test fixtures and test directories use synthetic credentials only
and do not ship real `.env` files, so the `.gitignore` gap warning is not
actionable for them. `checks/deploy.py` now excludes test/fixture targets from
the gitignore-gap WARN and reports **N/A (not applicable)** — not PASS — with
evidence naming the exclusion. Reporting N/A rather than PASS is deliberate:
a non-actionable fixture target must not inflate real customer scan scores by
counting as a passing CRITICAL check. The API-key half of AI-DEPLOY-001 still
runs on fixtures; synthetic fixture keys are already excluded by the
placeholder classifier (`fixture`, `fake`, `sample`, `dummy`, `test-key`,
etc.).

Real deployment targets (e.g. `deploy/`) that lack a `.gitignore` still WARN.
The existing root-coverage behavior (`test_only_root_gitignore_provides_root_coverage`)
is unchanged.

## AI-OUT-005 — Unsafe Output Patterns (WARN)

The three remaining sink hits are all in `storage.py` (owned by another agent)
and were traced to their actual sinks:

| Location | Call | Assessment |
|---|---|---|
| `storage.py:688` | `conn.execute(query, params).fetchall()` | Safe. `query` is assembled with `?` placeholders; `params` is a tuple bound by sqlite3. No string interpolation of user input. |
| `storage.py:788` | `conn.execute(f"""... IN ({ph}) ... {org_clause} ...""", term_list + term_list + org_params)` | Safe. `ph` is a generated `?,?,?` placeholder sequence and `org_clause` is a fixed literal; all user values (`term_list`, `org_params`) are bound via the params argument. This is the standard dynamic-placeholder parameterized pattern. |
| `storage.py:1208` | `conn.execute(query, params).fetchall()` | Safe. Same parameterized pattern as line 688. |

The scanner reports these because the query argument is a dynamic variable
(`query`) or f-string, which it cannot statically prove is parameterized without
dataflow analysis. The check result is WARN (not FAIL) because a sanitization
signal (parameterized queries) is detected globally. This is the acknowledged
false-positive class noted in `docs/INVENTORY_SCAN_REMEDIATION.md`: "Global
sanitizer usage is not proof that every individual sink is protected" — and
conversely, dynamic-query parameterized SQL is not always recognized as safe.

No `storage.py` or `checks/output_safety.py` change was made (both owned by
other agents). Evidence that the three sinks are parameterized is captured in
`tests/test_security_baseline_item4.py` so the assessment is regression-tested.

## AI-SUPPLY-004 — Shadow AI Unknown (WARN)

Static config cannot prove absence of shadow AI. The check output already
includes network-based discovery guidance in its remediation text (query
DNS/network logs for connections to `api.openai.com`, `api.anthropic.com`,
`generativelanguage.googleapis.com`, `api.cohere.com` and match against the
approved AI service inventory).

This finding is **not forced to PASS**. The honest, policy-aligned outcome is
that AI-SUPPLY-004 remains WARN until network monitoring evidence is provided.
The full network-based shadow AI discovery procedure is documented in
`docs/ai_inventory.md` and the check's own remediation. A regression test in
`tests/test_security_baseline_item4.py` asserts the check output contains the
network guidance and stays WARN (not silently PASS).

## What this is not

- Not an all-pass guarantee. The Anthropic alias remains a documented floating
  reference; AI-SUPPLY-004 remains WARN by design.
- Not a score manipulation. No scanner detection pattern was narrowed to
  suppress a real signal. The only scanner change excludes test fixtures from a
  gitignore-gap warning that is not actionable for synthetic-credential targets.
- Not a model-selection decision. The `claude-sonnet-4-6` alias is retained
  pending an approved compatibility/model-selection decision per repo policy.
