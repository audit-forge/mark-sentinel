# Host Capacity Maintenance

## Scope

This is approved orphan scratch cleanup and weekly automation, not a general disk
cleaner. The only deletion source is `/opt/arckon/tmp`. The service UID is resolved
from `pwd.getpwnam('arckon')`, never assumed to be a numeric UID. `/` and `/opt`
must be root-owned, nonsymlink directories without group/other write access.
The exact `/opt/arckon` scratch ancestor may instead belong to the actual
service UID, still without group/other write access. Scratch must be owned by that
actual service UID and mode `0700`. When validating the fixed `.field-secrets`
root only, the exact `/opt/sentinel-data` ancestor may belong to root or canonical
signed-admin DB data-root UID 1000, still nonsymlink and without group/other write
access. No other parent gains this UID allowance. Maintenance state, deployment
state/locks, and `.field-secrets` root/tenant directories remain root-owned.

No images, volumes, backups, release artifacts, logs, evidence, or report records
are removed. Apply temporarily **freezes** the active agent service, then thaws it;
it never kills or restarts the agent, and does not pause deployment timers. Reports
never freeze anything. The only subprocess is fixed `/usr/bin/systemctl` control
and inspection of `arckon-agent.service`, with a fixed minimal environment and a
ten-second timeout per command. No network requests, Docker commands, credential
reads, or environment dumps are used. Inventory
contains aggregate byte/inode counts and candidate scratch basenames, not process
paths, maps, environment, file contents, or tenant names.

## Commands

Run from the trusted installed checkout on the host as root:

```sh
sudo /opt/sentinel/venv/bin/python /opt/sentinel/scripts/host_capacity_maintenance.py
sudo /opt/sentinel/venv/bin/python /opt/sentinel/scripts/host_capacity_maintenance.py report
sudo /opt/sentinel/venv/bin/python /opt/sentinel/scripts/host_capacity_maintenance.py cleanup
sudo /opt/sentinel/venv/bin/python /opt/sentinel/scripts/host_capacity_maintenance.py cleanup --apply
sudo /opt/sentinel/venv/bin/python /opt/sentinel/scripts/host_capacity_maintenance.py probe
```

The first three commands do not delete scratch. Reports create root-private audit
state and lock files. Only `cleanup --apply` deletes existing onefile scratch.
There is no arbitrary target,
manifest input, age override, or environment-configured target. Each apply run builds
its own candidate inventory, then requires exactly the same inode/content metadata
and the same or greater age immediately before each move. It never trusts a saved
dry-run manifest. The minimum is fixed at **24 hours**, including the first run.
The earlier inventory of 62 entries older than six hours (most older than 24 hours,
about 7 GB) is context only, not authorization to delete any particular entry.
`probe` only creates, moves in both directions, and removes its own new empty
root-owned `.capacity-rename-probe-<uuid>` directory between scratch and quarantine.
It never inventories/deletes actual onefile trees or freezes the agent. Run it
inside the cleanup filesystem sandbox, not just a normal host shell, as below.

## Required Quiescence

Two process scans are **not** a quiescent interval and cannot prevent FD handoff or
new tasks. Apply requires a functioning systemd cgroup-v2 freezer and an active
`arckon-agent.service`, initially running rather than frozen. Missing/unsupported
freezer properties, inactive units, or unverifiable cgroup state refuse apply.
There is no fallback to process scans alone.

Before any scratch/process inventory, apply records the original active unit's
ControlGroup, InvocationID, MainPID/start and cgroup device/inode identities, issues
`systemctl freeze arckon-agent.service`, and requires both `cgroup.freeze=1` and
`cgroup.events` `frozen 1`. It verifies the original unit identity and frozen state
throughout the phases, including immediately before deletion. Cgroup directories
must remain root-controlled, not service-delegated writable directories.

Every enumerated host task's `/proc/PID/task/TID/status` real, effective, saved and
filesystem UIDs are checked against the **pwd-resolved** service UID (production
may be 998; this is not a constant). Every matching task must belong to the original
frozen service cgroup or a verified frozen child cgroup, in the host user namespace.
Any service-UID task outside that subtree, even an observed task that subsequently
exits, refuses apply. The original main task must be present and service-owned.
UIDs, cgroup membership, task start identities and namespace links are rechecked.
Apply also requires unchanged task census membership across each full scan;
ordinary unrelated process churn gets at most three fresh full-scan attempts,
and persistent churn still aborts maintenance.

Only `TaskCensusChanged`, raised at the final task-set comparison, is retryable.
Each attempt re-enumerates and re-reads the entire process proof, discarding the
failed attempt's data. Frozen state is verified before every attempt and after
both a successful scan and a census-changed scan. A failed freeze verification,
UID/cgroup or namespace check, unreadable/incomplete live metadata, or exhausted
budget is never retried. Census stability is not waived on the last attempt.
Exhaustion fails closed and uses the unchanged pre-delete restore/retain and
ownership-bound finally-thaw paths.

The service owner cannot run, fork, hand off FDs, or mutate its trees during this
verified freeze interval. Full reference scans still protect active/referenced
agent trees, including a live task's root/chroot directory and bind-mount aliases.
This is **not** protection against hostile root, privileged peer daemons, or
uncoordinated trusted-root writers. Operators must interlock root-initiated service
starts/restarts, cgroup changes, independent cleanup, UID changes, and migrations
for the entire maintenance interval. Do not grant other accounts capabilities to
thaw/reconfigure the service or arrange FD handoff outside this operational model.

### Owned Freeze Recovery

Under the same exclusive `run.lock`, before issuing freeze, the helper exclusively
creates `/opt/arckon-maintenance/freeze-owner.json`, root-owned mode `0600`. It
fsyncs the file and state directory before freezing. The marker binds the run ID,
the cleanup unit's root-trusted `INVOCATION_ID` (or `null` for a manual invocation
without that variable), and the original agent unit/cgroup/main-process identities.
The only inherited environment value inspected is `INVOCATION_ID`; no environment
dump or arbitrary recovery target/owner override is accepted. A unit already frozen
by an operator is refused before marker creation and never adopted for thawing.

Normal `finally` release requires its **exact original marker**, matching cleanup
invocation identity, and matching current agent instance before thaw. After thaw
it reconfirms the same instance, running unit state, `cgroup.freeze=0` and
`cgroup.events` `frozen 0`. It durably records confirmation before removing the
marker and fsyncing state. Failure or ambiguous ownership preserves the marker,
records `thaw_failed_manual_intervention`, and fails the run. Recovery has a fresh
validation budget rather than the exhausted inventory budget.

The cleanup unit's stop-post is now ownership-bound, **not** unconditional thaw:

```ini
ExecStopPost=/opt/sentinel/venv/bin/python -I -B /opt/sentinel/scripts/host_capacity_maintenance.py recover-freeze
```

This helper takes the same nonblocking `run.lock`. It thaws only a valid marker
whose cleanup invocation ID matches its own unit-provided `INVOCATION_ID`, and
only the same recorded agent instance. A busy lock, missing invocation/marker,
manual-owner marker, different invocation, invalid marker, or changed agent
instance causes **no thaw**, preserves any marker, durably records the skip, and
returns 0. Thus a lock-refused scheduled run cannot thaw an active manual run,
and delayed stop-post cannot thaw a new owner even after the old lock was released.
Recovery failures after ownership/instance validation return 1 with durable
`owned_freeze_recovery_failed` evidence when state is writable. State/audit I/O
failures can prevent local evidence and require operator investigation.

Successful owned recovery records `owned_recovery_thawed` before marker clearance.
There is no generic manual thaw CLI: `recover-freeze` without the matching
unit-provided identity skips, including for a `null` manual owner. Do not export,
forge, or copy invocation IDs to bypass this binding. Use the reviewed unit for
unattended apply. A manual helper killed before its `finally`, an invalid/partial
marker, or a changed agent instance requires separately approved operator recovery;
do not edit/delete the marker just to unblock cleanup.

Any outstanding or invalid marker blocks new apply/probe operations, never triggers
automatic takeover, and appears as `freeze_gap` in read-only reports. Reports still
collect capacity and scratch inventory with a leftover marker/quarantine; a busy
maintenance lock preserves a capacity/gap observation without enumerating scratch.
Reports do not thaw or clear ownership. Gap/quarantine reports exit nonzero so the
existing failed-unit review route can flag manual intervention.

The stop-post fallback handles helper termination/SIGKILL or managed shutdown, with
60 seconds allowed for bounded bus commands and durable evidence. Sudden power
loss cannot execute any recovery command; a fresh boot recreates cgroups, and stale
markers/quarantine still require review. No agent restart is a recovery action.

## Safety Gates

- Only `onefile_PID_digits_suffix` basenames matching the script's anchored regex
  qualify. The PID must be absent; any existing matching PID, including reuse, skips
  the entry. Age alone never qualifies anything.
- Cleanup supports recursive Nuitka trees. Every candidate directory and nested
  directory must belong to the actual service UID and be mode `0700` or `0755`.
  All entries must be on the candidate's filesystem; files must be service-owned
  regular files with link count one. File modes such as `0644` and `0755` are
  supported. A symlink, hardlink, special file, foreign owner, unsafe directory mode,
  or different-device entry anywhere excludes the whole candidate.
- Snapshots include every directory/file identity, recursive logical/allocated
  bytes, stable descriptor-to-name checks, and directory entry-set checks. Traversal
  uses only single-component descriptor-relative nofollow opens/stats. Child
  descriptors are closed before process scans; only the held candidate-root
  descriptor is exempted from the maintenance process's own FD references.
- Every host process and enumerated thread is checked through `exe`, `cwd`, `root`,
  `maps`, `fd`, UID status, and namespace links, including device/inode identities
  for aliases and deleted open files.
  All live-process unreadable metadata, permission failures, malformed metadata,
  and observed PID changes fail cleanup closed. Disappearing processes, threads,
  and closed descriptors are allowed in reports; apply additionally requires its
  stable task census. Missing `exe`/`cwd`/`root` is accepted only with empty maps
  and no descriptors for an explicitly PF_KTHREAD kernel task or a Z/X dead task.
  A live task's missing root metadata is never silently skipped.
- The scanner requires PID 1 to be `systemd`/`init`, matching host PID/user/cgroup namespaces, and
  an unrestricted `/proc` mount. Run only on the actual host, never in a container
  or a PID namespace. These checks cannot independently prove host identity.
- `/opt/arckon-maintenance` and its `quarantine` child must be root-owned mode
  `0700`. Scratch and quarantine must be on the same filesystem. Linux
  `renameat2(RENAME_NOREPLACE)` is mandatory; no check-then-overwriting fallback.
  A held nofollow directory descriptor anchors identity across the atomic move.
  Only that known descriptor in this maintenance process is exempt from reference
  detection; other descriptors and all other processes are checked normally.
- A second full host scan occurs after quarantine, with both original and
  quarantine paths checked. Metadata is compared again. A failed check restores
  with no-overwrite rename **only before the destructive phase starts**, and only
  if frozen state is still verified, the quarantined root is the known held
  inode and the original scratch directory is still anchored at its configured
  path. An unknown quarantined root, replaced scratch root, or recreated source name
  leaves quarantine for manual review and records that outcome. The entire tree is
  compared after rename, normalizing only the candidate root's rename-induced
  ctime change; nested timestamps and all other metadata must remain unchanged.
  Any leftover quarantine blocks future apply/probe runs, but not read-only
  capacity/gap reporting. Never delete quarantine blindly.
- A restored tree with a directory-fsync failure is recorded as
  `restored_durability_uncertain`; review filesystem health and the actual paths
  before treating recovery as durable.
- Deletion uses only directory-descriptor-relative unlink/rmdir after checking
  `shutil.rmtree.avoids_symlink_attacks`; it does not traverse arbitrary paths or use
  an unsafe rmtree fallback. Each child directory is checked against its saved
  identity before descent, and its name is checked against its held descriptor
  before rmdir. Only mutations caused by our own removal are tolerated during
  removal. Before the first possible unlink/rmdir, a destructive-phase flag is set.
  **Any** error after that point, even a validation error before an actual unlink
  or a post-delete fsync/audit error, records
  `partial_or_uncertain_quarantine_manual_review` and never attempts restoration.
  An incomplete tree is never labeled `restored`.
- Each run selects at most 100 candidate directories and 8 GiB, charging the greater
  of logical and allocated bytes for each. Oversized entries are skipped.
- Traversal has independent structural/read limits and cumulative work limits,
  described below. Exceeding any limit fails with `traversal_budget_exhausted`,
  never silently skips that error. There is no public limit override.

### Bounded Work And Storage

The former 64 MiB `estimated_metadata_bytes` counter was **cumulative weighted
work**, including four times every read and repeated directory visits. It was not
live memory or RSS, and failed the legitimate 64-tree inventory at 16,701 visits.
Historical records are retained unchanged; do not interpret that old field as RSS.

The algorithm deliberately retains the initial full host process scan and **both
full scans per candidate**, before and after quarantine. No process proof is
cached across candidates or replaced with a weaker UID-only scan. Owned freeze,
all-task UID/cgroup validation, root/namespace/FD/maps checks, whole-tree identity
checks and no-overwrite recovery are unchanged. No batches or weekly small-object
limit prevent selecting all 64 eligible trees in one run; age and the existing
8 GiB/100-object deletion caps still apply independently.

| Scope | Bound | Meaning |
| --- | --- | --- |
| Entire run | 2,000,000 directory-entry visits | Cumulative work, including repeated enumeration and task censuses, not unique files |
| Entire run | 8 GiB charged metadata work | Cumulative work, not live memory, file contents, or the separate deletion byte cap |
| Entire work interval | 180 monotonic seconds | Cooperative deadline; includes inventory, snapshots, scans and removal |
| Each metadata read | 16 MiB | Read at most the cap plus one detection byte; oversized data is never decoded |
| Each candidate tree | 10,000 entries, including root | Fresh count for every inventory subtree/snapshot; not a 10,000-entry cap across all 64 trees |
| Each candidate tree | Depth 32 below its root | Descriptor-relative recursive traversal only |
| Scratch root listing | 10,000 immediate entries | Bounds the sorted top-level candidate list separately from recursive totals |
| Each scan attempt | 100,000 entry visits and 128 MiB charged work | Fresh conservative pass limits constrain accumulation; still cumulative within that pass, not an RSS measurement |
| Each requested process proof | At most 3 complete attempts | Retry only the typed final census difference, never other proof failures |

Directory iteration is incremental. Snapshot collection applies its remaining
tree-entry allowance **before** sorting/allocating a directory's full name list;
entry-set revalidation/removal listings are also bounded. Aggregate inventory
streams all trees with independent per-tree counts. Only the current candidate's
snapshots and the initial/current process proof sets are retained, not a cache of
all trees or every prior process scan.

Read payloads are now charged once by actual bytes read. Weighted work additionally
charges directory visits (`1024 + 4 * name_bytes`), mapping rows (512), and link
references (`1024 + 4 * link_bytes`). Those weights limit processing, not Python
object sizes. Per-read/per-tree/per-scan caps remain in force even with most of the
run allowance unused. New audits expose `charged_entry_visits`,
`charged_metadata_work_bytes`, `metadata_read_bytes`, `peak_tree_entries`, the
largest process-scan visit/work counts, configured limits, and a specific
`limit_hit` reason. This makes the next host preview useful for checking the
actual workload, rather than repeatedly guessing from a memory-like field name.

Sizing rationale: 60 eligible objects require 121 full scans. A representative
accounting model of 10,000 visits, 10 MiB reads and 20,000 map rows per scan, plus
all inventory/five snapshots/removal passes for 60 1,000-entry trees, consumes
1,930,000 visits and about 4.2 GiB charged work. It fits without dropping either
scan. Fixture tests separately preview all 64 nested sparse trees (over 7 GiB
logical size) and delete 60 old trees while retaining four recent ones and all
121 proof calls. These are bounded accounting/functional tests, **not** a claim
that the production process census, elapsed time or RSS was measured. Larger
hosts can still hit a limit; review the successful dry-run's actual scan/work
counters before apply. No limit is automatically increased on failure.

Census retries use fresh per-attempt scan scopes but the **same** run `Budget`:
entry visits, read bytes, charged work, and the original 180-second deadline never
reset. The 121-scan sizing model is the no-retry baseline, not a reservation of
extra work; discarded attempts also consume the 2-million-visit/8-GiB allowance.
Frequent churn can therefore exhaust the shared budget before all candidates
finish. Three attempts bound ordinary short process transitions without turning
repeated proof failure into an unbounded loop or accepting stale references.

Prior successful deletions can coexist with a later limit failure. An interrupted
destructive phase retains partial/uncertain quarantine as before. Recovery/thaw/
audit are not blocked by an expired work deadline, though restoration may be
refused when frozen-state validation cannot finish within budget. Blocking kernel
I/O may exceed a cooperative deadline; systemd's five-minute timeout and owned
stop-post recovery are the outer boundary.

## Deployment Coordination

The implementation inspected `scripts/promote_deployment.py` and
`scripts/deploy_images.py`. It takes nonblocking exclusive locks, held throughout
inventory and cleanup, in this order:

1. `/opt/arckon-maintenance/run.lock`
2. `/opt/arckon-deploy/poll.lock`
3. `/opt/arckon-deploy/deploy.lock`

Lock files must be root-owned, regular, single-link, mode `0600`. Active locks fail
the run instead of stopping a deployment. `transaction.json` permits only
`succeeded` and `rolled_back`; any `catalog-transaction.json` blocks maintenance.
If `pending.json` exists it must equal `applied.json`. Migration-named entries in
deploy state and any migration marker under the default
`/opt/sentinel-data/.field-secrets/<tenant>` block maintenance. Missing, unreadable,
malformed, symlinked, or insecure required state fails closed. The secret root and
tenant directories must remain root-owned mode `0700`. The canonical signed-admin
DB data root `/opt/sentinel-data` is legitimately UID 1000, mode `0755`: only while
validating `SECRETS`, that exact ancestor accepts UID 0 or 1000, never UID 999,
group/other write access, or symlinks. All other ancestors remain root-owned
without group/other write access. The scan reads
names, not secrets. This is a code-level check, not a claim that live ownership
was verified during implementation.

The sole non-directory exception directly inside `.field-secrets` is the exact
basename `splunk-source-before-retirement.json`, the pre-existing retirement
evidence from the reviewed October 26 `retire_test_splunk.py` workflow. It must be
root-owned, regular, single-link, and mode `0600`. Only nofollow metadata (`lstat`)
is checked: its JSON contents are never opened/read, modified, or removed. Its
reported historical size of 265 bytes is context, not a content/size parser.
Unknown non-directory entries still fail closed; so do symlinks, hardlinks, unsafe
metadata, or a directory/special file using that evidence basename. Every tenant
directory still receives the unchanged root-`0700` and migration-marker checks;
the exception does not bypass validation of the three existing tenants.

This targets the helpers' **default production paths**. A deployment configured
with a different state directory, `SENTINEL_DATA_ROOT`, or
`SENTINEL_FIELD_SECRET_ROOT`, or an uncoordinated migration tool is not supported.
Do not install these units on such a host without revising and reviewing the fixed
paths and lock coordination. These deployment locks are actual mutexes with the
inspected deployment helpers. **Migration marker reads are observations only, not
mutual exclusion and not proof that a migration is absent.** Scratch safety relies
on verified agent quiescence, not on these marker reads. Until migration helpers
participate in a shared lock, operators must disable both maintenance timers and
wait for any active maintenance oneshots to finish/thaw **before** migration, then
keep maintenance disabled for the entire migration. Wait for manual applies too,
and resolve any outstanding freeze gap before starting a migration. Do not run independent root
migration/maintenance writers concurrently. Re-enable only after terminal/recovery
state is reviewed. Quarantine prevents new access through the source name; open
descriptors/mappings are checked, not forcibly revoked. SIGKILL, power loss, or
timeout escalation can leave quarantine and an intent record for manual recovery.

## Reports And Alerts

Each invocation creates a unique UTC timestamp/UUID `.json` record under the
root-private maintenance directory, mode `0600`, with exclusive creation. Updates
use exclusive temporary files, fsync, atomic replacement, and directory fsync.
Intent is persisted before quarantine/deletion. Safety/I/O errors record a fixed
error code and fail closed; errors before state can be securely opened cannot
produce a local record. A failed audit write stops work; previous durable intent
may be the last available evidence. No automatic audit/temp-file retention cleanup
is implemented or approved.

Records contain `statvfs` free bytes, utilization, free inodes and inode utilization
for the scratch filesystem; recursive read-only scratch regular-file logical and
allocated bytes; excluded/unmeasured entry counts; eligible bytes; and a bounded
candidate manifest with name, inode, ctime and bytes. Inventory never follows links
or crosses filesystems. Hardlinks may be counted more than once in read-only
inventory, while cleanup rejects them. Inventory is not a transactional snapshot;
review unmeasured/excluded counts, rather than assuming reported eligible bytes are
all reclaimable space. Docker `system df` collection is intentionally omitted.
Report eligibility is provisional while the agent runs; only apply performs the
freeze and rebuilds/revalidates its own selection inside that interval.

Capacity severity uses the higher of byte and inode utilization: `warning` at 75%,
`error` at 85%, `critical` at 90%. Available bytes below 10 GiB also give `error`
unless already critical. Warning-only reports exit 0; error/critical or any safety
failure exit 1, causing the oneshot to fail. Logs print only a fixed completion or
failure/alert summary, never raw exceptions or process information.

**Notifications are not configured by these files.** The actual local failure
route is systemd failed-unit state and the service journal. Operators must connect
these two units to their existing monitored systemd-failure collection or an
approved `OnFailure=` handler with a tested destination before relying on unattended
alerts. No webhook, mailbox, paging endpoint, or existing forwarding route has been
verified. Inspect manually with:

```sh
sudo systemctl --failed
sudo systemctl status arckon-capacity-report.service arckon-capacity-cleanup.service
sudo journalctl -u arckon-capacity-report.service -u arckon-capacity-cleanup.service
```

## Installation Review

No live installation or cleanup was performed as part of this change. Before
installation, verify host paths/ownership, default deployment configuration,
complete host `/proc` visibility, Linux renameat2 support, same-device quarantine,
same-mount sandbox rename support, active agent/freezer support, the trusted
root-owned checkout/venv, migration interlocks, and monitoring. Review a report and its
excluded entries first. Do not relax permissions or age checks to make it pass.

The following are installation commands for an authorized operator, not commands
executed by this implementation task. They create only maintenance state and
the two existing deployment lock paths (without truncating lock files), then install
the four new units. Existing lock ownership/modes must already meet the gates.

```sh
sudo install -d -o root -g root -m 0700 /opt/arckon-maintenance
sudo install -d -o root -g root -m 0700 /opt/arckon-maintenance/quarantine
sudo /opt/sentinel/venv/bin/python /opt/sentinel/scripts/host_capacity_maintenance.py report
sudo install -o root -g root -m 0644 deploy/gcp/arckon-capacity-report.service /etc/systemd/system/
sudo install -o root -g root -m 0644 deploy/gcp/arckon-capacity-report.timer /etc/systemd/system/
sudo install -o root -g root -m 0644 deploy/gcp/arckon-capacity-cleanup.service /etc/systemd/system/
sudo install -o root -g root -m 0644 deploy/gcp/arckon-capacity-cleanup.timer /etc/systemd/system/
sudo systemd-analyze verify /etc/systemd/system/arckon-capacity-report.service /etc/systemd/system/arckon-capacity-cleanup.service /etc/systemd/system/arckon-capacity-report.timer /etc/systemd/system/arckon-capacity-cleanup.timer
sudo systemctl daemon-reload
```

The report runs daily at 07:00 UTC; cleanup runs Sunday at 03:30 UTC. Both timers
are persistent, so a missed run can start immediately after enable/boot. Services
are root oneshots with `UMask=0077`, `NoNewPrivileges`, `ProtectSystem=strict`,
`ProtectHome=yes`, and `PrivateTmp=true`. The report has read-only `/opt` except
maintenance state and the two existing deployment lock files; it does not rename
scratch. Cleanup deliberately uses **one writable `/opt` bind**, with read-only
carve-outs for `/opt/sentinel`, `/opt/sentinel-data`, `/opt/sentinel-secrets`,
`/opt/licenses`, and `/opt/arckon-deploy`; only the two existing deployment lock
files are writable inside the last carve-out. Optional absent secret/license
paths use systemd's `-` prefix. Do not add separate writable scratch/state binds:
different bind-mount identities can produce EXDEV even when `st_dev` matches.
This is a **wider writable sandbox**, not an OS-enforced scratch-only allowlist.
The fixed-target helper, trusted root-owned code/venv and root operational interlock
are essential. It must never accept arbitrary target paths or execute untrusted
code. Existing separate host bind mounts can still break rename; the probe below
is mandatory before enabling timers. PrivateTmp does not relocate `/opt/arckon/tmp`.
No `PrivateUsers`, `PrivatePIDs`, `ProtectProc`, or
`ProcSubset` restriction is added. Read-only sandbox mount flags are not an
immutable backup mechanism. `peak_rss_bytes` records the helper process's actual
high-water RSS (`getrusage`, normalized to bytes); it is not the unit/cgroup peak,
which also includes child processes and charged kernel/file-cache memory. No
`MemoryMax=512M` is installed without actual host peak evidence. Review a completed
host report and systemd/cgroup `MemoryPeak` support and measurements before a
separate approval to impose that limit. Fixture RSS or weighted work counters do
not establish that 512 MiB is sufficient on production. Owned stop-post recovery
runs as a separate process after helper termination, including OOM, but is not a
reason to impose an unverified low memory limit.
Timeout is five minutes, nice level 10, I/O class idle.

### Sandbox Rename Probe

An authorized operator must run this harmless probe **before enabling** the timers.
It reproduces the cleanup unit's filesystem and hardening properties in a separate
transient oneshot, but deliberately has no freeze/thaw action. It takes the same
locks and only moves its own newly created empty directory. The command is provided
for host-side review and was **not executed** during implementation:

```sh
sudo systemd-run --unit=arckon-capacity-rename-probe --wait --collect \
  --property=Type=oneshot --property=User=root --property=Group=root \
  --property=UMask=0077 --property=NoNewPrivileges=true \
  --property=ProtectSystem=strict --property=ProtectHome=yes --property=PrivateTmp=true \
  --property='ReadWritePaths=/opt /opt/arckon-deploy/poll.lock /opt/arckon-deploy/deploy.lock' \
  --property='ReadOnlyPaths=/opt/sentinel /opt/sentinel-data -/opt/sentinel-secrets -/opt/licenses /opt/arckon-deploy' \
  --property=TimeoutStartSec=5min --property=TimeoutStopSec=60s \
  --property=Nice=10 --property=IOSchedulingClass=idle \
  /opt/sentinel/venv/bin/python /opt/sentinel/scripts/host_capacity_maintenance.py probe
```

Require exit 0 and `probe_rename_succeeded` in the corresponding root-private JSON.
An EXDEV, incomplete cleanup, or unknown probe identity is a blocker, not permission
to remove anything manually. A successful probe proves only mount rename support,
not actual freezer/proc visibility or permission to delete an existing tree.

Only after the probe, freezer prerequisites, migration interlock, and alert route
have been reviewed, an authorized operator may enable the approved timers:

```sh
sudo systemctl enable --now arckon-capacity-report.timer arckon-capacity-cleanup.timer
sudo systemctl list-timers arckon-capacity-report.timer arckon-capacity-cleanup.timer
```

## Review Cadence

- Daily: review severity, free space/inodes, failed units, incomplete scans, and
  unmeasured counts. Investigate failures rather than treating them as successful
  zero-reclaim runs.
- Weekly: review the Sunday cleanup record, compare selected and deleted bytes,
  inspect any restore/quarantine intent, and confirm the alert route is functioning.
- Monthly: trend daily capacity records, revisit disk sizing and approved scratch
  producers, and review timer/lock compatibility after deployment-helper changes.
  Backups, logs, evidence, release artifacts, and audit/report retention require
  separate approved policies. None are automatically removed here.

## Local Verification

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -q -p no:cacheprovider tests/test_host_capacity_maintenance.py
shasum -a 256 scripts/host_capacity_maintenance.py tests/test_host_capacity_maintenance.py deploy/gcp/arckon-capacity-report.service deploy/gcp/arckon-capacity-report.timer deploy/gcp/arckon-capacity-cleanup.service deploy/gcp/arckon-capacity-cleanup.timer docs/HOST_CAPACITY_MAINTENANCE.md
```

Tests use private temporary roots and mocked process/identity seams; they never
operate on the production target. macOS tests replace Linux renameat2 with a test
seam and therefore do not certify the Linux syscall or real systemd sandbox.
Host kernel/process visibility and live systemd validation remain installation
checks, not claims established by local fixture tests.
