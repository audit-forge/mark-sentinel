# Device Risk Summary

The risk register includes one summary per registered device in the selected
customer/client-organization scope. It prioritizes reported findings, not a
calibrated probability of compromise, overall business risk, or compliance score.
There is no numeric device risk score in this model.

## Evidence And Freshness

Model `device_report_findings_v1` reads the latest device-bound report, selected
by server receipt time and report ID. The server derives counts from findings,
not agent summary scores. Duplicate check IDs use the worst status (FAIL, WARN,
PASS, SKIP), then reported severity. Warnings remain distinct from failures and
may represent evidence gaps rather than vulnerabilities. Unknown severity never
defaults to low. Acceptance, assignment and sanctioning do not remove failures.

The highest reported failure severity is a prioritization label, not independent
validation of the agent's conclusion. Findings, report IDs and exact scoped
source-report links explain each result. The summary exports reduced check
metadata and counts, not raw evidence, target paths or configuration values.
Authorized source reports retain their existing evidence and privacy limitations.

Results expire 24 hours after the earlier of valid agent observation time and
server receipt. This is an explicit freshness policy, not a remediation deadline.
Older formats without observation time use receipt time and unknown coverage.
Invalid timestamps, malformed data, missing reports and stale reports are not
clean results. Heartbeats do not refresh report evidence.

## Coverage

The agent reports `scanner_coverage_v1` with expected, completed and failed scan
task counts and aggregation version `worst_check_v1`. Complete means the requested
target/profile tasks returned reports; it does not mean every applicable device
control was inspected. Evaluated checks, skipped outcomes and unclassified records
are shown separately. SKIP counts can include outcomes across multiple scans, not
distinct controls. Earlier agent formats have unknown coverage.

Source occurrences preserve findings across scan targets and profiles. The merged
top-level check keeps the worst reported outcome; later failures cannot be hidden
by an earlier pass. This is not proof that a disappeared finding was resolved,
especially when the requested profile or target changes.

## Scope And Migration

New reports receive server-owned organization and assignment-generation bindings.
An additive device generation column and report binding columns preserve original
report JSON and history. Legacy reports are not backfilled with guessed ownership.
They require a fresh report before becoming eligible for this summary/register.
Every organization move, including moving away and back, invalidates older
bindings. Source-report links reject mismatched devices, organizations and
generations; they reference an exact report, not whatever later becomes latest.

The register remains a check-level cross-device view. It counts distinct devices,
selects deterministic latest/previous reports, and only calls a finding recurring
when prior profile/mode/target match. Report Age is the age of contributing latest
reports, not first detection. Historical API/CSV `days_open` remains that legacy
receipt-age field, not a claim of verified continuous finding age.

Legacy treatments are customer-wide. Scoped views do not expose their notes or
offer global treatment actions. This does not turn treatments into device-specific
approvals or independently verified resolutions. Client-viewer route permissions
are unchanged.

## Inventory UI

Endpoint AI Inventory separately shows Technical Checks for individual tools.
It uses plain-language statuses, observed issue severity where applicable, check
coverage and freshness, with source limitations under View Checks. Removed overall
score/severity columns and historical heuristics remain preserved in stored data
and the existing API/CSV contract; no endpoint numeric score was manufactured.
