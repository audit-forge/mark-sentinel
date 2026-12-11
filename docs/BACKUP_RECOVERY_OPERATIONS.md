# Backup and Recovery Operations

## Status and Scope

`scripts/recovery_backup.py` is the Python 3.11+ standard-library, root-host local
backup and offline bundle verifier. `scripts/recovery_backup_job.py` adds locked
release checks and generation-pinned GCS upload/download verification using
explicit Docker and gcloud executables, without a shell or cloud SDK library.
Adding these files does not deploy, run, or enable anything. Neither tool restores
into production, creates buckets, changes IAM/lifecycle/retention locks, rotates
secrets, or garbage-collects existing backups. Capacity maintenance is separate
and must not target `/opt/arckon-recovery`.

The approved destination is the dedicated private
`gs://arckon-recovery-infra-analyzer-496922-p0` bucket in project
`infra-analyzer-496922-p0`, location `us-central1`. Parent deployment owners must
verify its actual configuration, IAM, lifecycle and budget monitoring. This
document records software behavior and acceptance gates, not a live test result.

**These are ONLINE per-database snapshots, not cross-database atomic backups.**
Each SQLite snapshot is consistent, but databases and configuration files are
captured at different times. Before restoring, reconcile deletions and credential
revocations across the registry, tenant databases, keys, tokens and policies.
Strict coherent service DR requires separately approved quiesced capture and an
application restore drill. Do not freeze all services for the daily job. Key
decryption, application behavior, RPO/RTO and SOC readiness are not established by
hash, row-count, SQLite or remote-download verification alone. Concurrent key
migrations or deployment/configuration changes are unsupported.

## Exact Coverage

The inventory is fixed, not a recursive copy of `/opt` or all of the data root:

| Source | Coverage |
| --- | --- |
| `/opt/sentinel-data/sentinel.db` | Required canonical admin registry; live WAL included through SQLite backup |
| `/opt/sentinel-data/{mfdynamicsllc,opco,pix}` | All regular single-link files recursively, including required `agents.db`, nested recognized SQLite databases, registry/configuration files and tokens |
| `/opt/sentinel-data/{mfdynamicsllc,opco,pix}/drive-forwarder-state` | Existing business watermarks/state and descendants included through tenant traversal; exact UID 65532 role, directories 0700 and regular files 0600 or 0644 |
| `/opt/sentinel-data/.field-secrets/<fixed-tenant>` | Required actual `master-key`, runtime environment/policy files; never replacement keys |
| `/opt/sentinel-data/.spend-secrets/<fixed-tenant>` | Required directory and existing descendants, including `spend` credentials |
| `/opt/sentinel-secrets` | Required central secret directory and descendants |
| `/opt/sentinel-secrets/<fixed-tenant>/{drive_forwarder_ingest_token,drive-forwarder-ingest-token,drive-forwarder-service-account.json}` | Existing exact forwarder runtime credentials included through central traversal; UID 65532, mode 0400; tenant parent remains root-owned |
| `/opt/licenses` | Required directory and descendants |
| `/etc/arckon/agent_config.json` | Required agent configuration |
| `/opt/sentinel/deploy/gcp/.env` | Required root-owned mode 0600 Compose environment, including SMTP/public-hostname restoration settings; raw bounded bytes, never evaluated or printed |

Missing required directories, databases, keys or agent configuration fail the
run. An empty existing spend/central/license directory is captured as no files;
the tool does not assert that application-required credentials/licenses exist
or decrypt successfully. Review the private manifest against the actual service
mounts before accepting coverage. New tenants and other files immediately under
`/opt/sentinel-data` are **not included**. External symlink targets, release/image
artifacts, nginx configuration, external forwarder deployment configuration, OS configuration,
external services and externally located keys are also omitted. Rebuild these
from independently retained deployment material; this bundle is not a host image.
The fixed Compose `.env` above is the only additionally included deployment
environment file; it does not expand coverage to other infrastructure config.

Directory names containing `quarantine` or `hold` are excluded. Historical
`upgrade-*` directory subtrees under `.field-secrets` are excluded. Each excluded
subtree is named with its reason in the private manifest, without traversal or
modification. Do not treat this backup as preservation of that separate evidence.
The matching is deliberately conservative and may exclude a legitimately named
directory; review exclusions. SQLite `-wal`/`-shm` files are not byte-copied and
are explicitly listed as included through SQLite backup. An inventoried orphan
sidecar fails the run. Other files are not silently ignored.

SQLite recognition uses the 16-byte SQLite header, regardless of filename or
suffix, for validated regular single-link files in the fixed source inventory.
Historical backup filenames and extensionless SQLite files take the same
read-only SQLite backup and integrity/count verification path, never raw copy.
A `.db` or `.sqlite` suffix without a SQLite header still fails, except for the
exact zero-byte legacy placeholders below. Sidecar pairing/exclusion rules above
remain unchanged. Required canonical admin and tenant databases must have positive
SQLite magic and pass SQLite verification; empty canonical databases are rejected.
The only legacy exceptions are exact fixed-tenant-root files
`/opt/sentinel-data/{mfdynamicsllc,opco,pix}/{arckon.db,registry.db,store.db}`
when size is zero and the header read is empty. Each is preserved unchanged as a regular `kind: file`
entry with `reason: empty_legacy_db_placeholder`, empty-file SHA256 and zero
payload bytes (tar/manifest overhead is still budgeted). It is never initialized,
deleted, opened as SQLite or counted as a recoverable database. Offline verification
checks the exact source path, zero size and raw hash, not database integrity for
this placeholder. A nonempty invalid file at any of these names, an unknown/nested empty database,
or empty canonical tenant `agents.db` or admin `sentinel.db` still fails. Ordinary
owner, mode, single-link and nofollow checks also apply to placeholders.
This preserves zero-byte artifacts from prior operations, not recoverable DB data.
The engine uses `mode=ro`, `query_only`, an explicit read transaction and first
schema read before SQLite's backup API. It compares table row counts, runs
`quick_check` and `foreign_key_check` on the source and snapshot, then checks the
reconstituted snapshot again. It does not use `immutable=1` on live databases.
Read-only SQLite may require existing WAL/SHM accessibility or SHM bookkeeping;
it does not intentionally change application records or checkpoint databases.
The supplied service keeps source paths read-only. If required WAL/SHM access is
unavailable, fail and investigate rather than widening writable source mounts or
silently switching to an unsafe raw DB copy.

## Filesystem Boundary

All ancestors are opened from `/` using directory descriptors and `O_NOFOLLOW`.
Directories are root-owned except exact `/opt/sentinel-data` (root or UID 1000),
the fixed tenant data directories and descendants (UID 999, with the explicit
roles below), exact `/opt/sentinel-data/.spend-secrets` and its three immediate
fixed-tenant parents (root or UID 1000), each tenant's exact `spend` directory
(UID 999, mode 0700), directories below that `spend/` boundary (UID 999 or 1000),
exact `/opt/licenses` (root or UID 1000), and its three exact fixed-tenant
directories (UID 999). Only the exact
`/etc/arckon` directory and `/etc/arckon/agent_config.json` use the `arckon` account
UID resolved through `pwd`; that directory must be mode 0700. This is not a
blanket UID 998 allowance. Field-secret directories remain root-owned mode 0700;
the actual master key must be UID 999 mode 0400.
The sole drive-forwarder exception within tenant data is each exact
`/opt/sentinel-data/<fixed-tenant>/drive-forwarder-state` subtree: its directories
and all descendants must be UID 65532, directories mode 0700 and watermark/state
files mode 0600 or 0644. These files are business watermarks, not credentials;
the private directory boundary remains mandatory.
The exception precedes the general tenant UID 999 rule; sibling/lookalike paths,
state nested at another location, and unknown tenants receive no UID 65532
allowance. These state subtrees are included when present, not newly required.
Normal nofollow, single-link, regular-file and size rules still apply. Forwarder
deployment configuration outside tenant data remains omitted.
Only exact `/opt/sentinel-data/<fixed-tenant>/baseline_profile.json` regular files
permit root or UID 999; nested copies, other root-owned tenant data and unrelated
paths do not inherit this provisioned-baseline exception. Admin database/sidecars
must be UID 1000. Other tenant data files must be UID 999, except the forwarder
role above. Files strictly below each fixed tenant's `spend/` boundary permit
root, UID 999 or UID 1000 and require mode 0600. UID 1000 is not allowed for spend
files outside that boundary or unrelated tenant data. Other existing spend-secret
files retain their root/UID 999 owner rule and private permissions.
The five deployed central admin/deployer/SMTP
secrets permit UID 1000; the central tunnel token requires UID 65532. Remaining
central files and operator configs require root ownership except the three exact
forwarder credential basenames listed above immediately under each fixed tenant
in `/opt/sentinel-secrets`: only UID 65532, mode 0400. This does not grant UID
65532 to their root-owned tenant parents, other filenames, nested copies, unknown
tenants or the entire secret root. The Compose `.env` requires root ownership and
exact mode 0600; it remains plaintext only inside root-private working material
and the private bundle. Never print or source it in the backup process.
Only the three exact
`/opt/licenses/<fixed-tenant>/license.json` files permit root or UID 999; unrelated
paths and deeper license directories do not inherit these exceptions. No source
may be group/other-writable. Secret files may not be group/other-readable.
Regular files must have one link; symlinks, devices, sockets, FIFOs and hardlinks
fail closed. Nothing is chmodded/chowned to repair a source.
Group-writable databases, including historical mode 0664 tenant databases, still
fail. Any separately approved source permission repair belongs to the operator;
this tool does not weaken that gate or alter database contents.

Non-database copies compare inode identity and metadata before/after copying
and re-opening the source. Database identity/owner/mode are rechecked but normal
SQLite content updates are allowed. SQLite requires pathname access to find WAL:
the standard-library binding cannot pin its internal opens to our validated
file descriptor. Therefore the namespace must be cooperative, with **no concurrent
renames, symlink swaps or hostile filesystem writers**. Initial nofollow checks
and postchecks are not a custom race-proof SQLite VFS. Quiesce tenant processes
for the stronger hostile-writer/security recovery boundary.

## Operator Approval

Before creation, an operator must provision root-owned mode 0700
`/etc/arckon-recovery` and root-owned mode 0600 `backup.json` within it, with
root-owned non-writable ancestors. Do not put approval in the service-account-owned
`/etc/arckon`. No default approval is generated. Required JSON has exactly these
keys:

```json
{
  "enabled": true,
  "version": "OPERATOR-VERIFIED-RELEASE",
  "applied_manifest": "REPLACE_WITH_40_LOWERCASE_HEX_REVISION",
  "components": {
    "admin": "sha256:REPLACE_WITH_64_LOWERCASE_HEX_DIGITS",
    "mfdynamicsllc": "sha256:REPLACE_WITH_64_LOWERCASE_HEX_DIGITS",
    "opco": "sha256:REPLACE_WITH_64_LOWERCASE_HEX_DIGITS",
    "pix": "sha256:REPLACE_WITH_64_LOWERCASE_HEX_DIGITS"
  },
  "bucket": "gs://arckon-recovery-infra-analyzer-496922-p0",
  "project": "infra-analyzer-496922-p0",
  "location": "us-central1",
  "retention_days": {"daily": 35, "weekly": 84, "monthly": 366},
  "release_policy": "require-reviewed-config-per-release"
}
```

The placeholder example intentionally fails validation. Populate identities from
the verified signed applied release. `applied_manifest` is the applied 40-hex
revision, not a pathname. The job compares version, revision and image identities
against root-owned `/opt/arckon-deploy/applied.json`, checks pending/transaction
state, and inspects each running container's image ID and running flag only.
Docker environment variables are never collected. It also rejects deployment/key
migration markers and an outstanding maintenance freeze-owner marker.

**Review and update approval after every release.** A new applied version,
revision or image fails the job until an operator reviews and updates the config;
there is no automatic approval advancement or silent stale attestation. Route
these failures to the operator. The engine's manifest field remains named
`operator_attested_release`; the daily job checks that attestation against applied
state and running identities, whereas standalone engine creation does not.
Neither path independently re-verifies the release signature. Keep the signed
manifest, verified images and trust chain separately. Put no credentials or
credential hashes in approval.

After explicit deployment approval, the daily job command is:

```sh
/opt/sentinel/venv/bin/python -I -B /opt/sentinel/scripts/recovery_backup_job.py
```

The wrapper takes no arguments. It locks maintenance `run.lock`, deployment
`poll.lock`, deployment `deploy.lock`, then the recovery engine lock. It never
freezes services. Busy locks fail rather than wait. Separately, the local engine
retains its mutually exclusive modes:

```sh
python3 /opt/sentinel/scripts/recovery_backup.py --create
python3 /opt/sentinel/scripts/recovery_backup.py --verify /opt/arckon-recovery/RUN-ID/bundle.tar
```

Standalone `--create` retains a local bundle and does not upload or perform the
wrapper's release checks. `--verify` does not need create approval and never
restores to source paths.
Each run has a fresh UTC timestamp plus random identifier under the fixed
root-owned mode 0700 `/opt/arckon-recovery`. Runs are serialized with a private
nonblocking advisory lock. Existing insecure state or a busy lock fails, not
repairs or waits. New staging/verification directories are mode 0700; files,
including the manifest, archive and evidence, are mode 0600. SQLite destinations
are pre-created exclusively in private staging, since sqlite3 cannot accept an
already-open output descriptor. No outside unprivileged writers have access.

The uncompressed `bundle.tar` is published exclusively after local offline
verification. Only the just-created partial publication link is removed during
publication. Standalone engine runs retain their private working material.
The daily job's narrowly controlled current-run cleanup is described below;
previous backups, previous failed runs and evidence are never garbage-collected.

The private manifest records source filenames, sizes, SHA256, source inode/owner/
group/mode/timestamps, per-table row counts, release attestation and exclusions.
Source metadata is restore guidance, not blindly applied by verification.
SHA256 establishes internal integrity, **not authenticity against a party that
can rewrite both manifest and payload**. This is a private plaintext archive,
not client-side encryption. The GCS deployment must retain approved server-side
encryption. Engine console output and `evidence.json` contain only success,
file/DB counts and aggregate bytes; the job console adds only an object count.
Job receipts and command stdout/stderr remain private mode 0600 and may contain
object names, metadata and operational output, but downloads never flow into a
command log. Failures return nonzero with only `success: false`; exception text,
SQL, object names and secret digests are never printed.

## Limits and Scheduling

Per-database planning/snapshot/check and offline-check deadlines are 60 seconds;
capture has a 15-minute alarm. The job has a 19-minute alarm, each child command
has a 180-second timeout, and the service has a 20-minute external timeout.
Python alarms are not a kernel I/O watchdog; uninterruptible filesystem calls
may outlast them. SQLite progress callbacks also bound long SQL and backup work.
Non-database files are at most 10 MiB. Inventory has bounded recursion and at
most 10,000 objects, with an 8 GiB completed archive/payload cap.

Admission uses safely inventoried non-DB sizes and SQLite logical page counts,
including committed WAL content without counting raw WAL/SHM again. The payload
budget is logical bytes plus a full rounded-up 25% growth allowance. Planned
bytes add 10 MiB manifest allowance, 10,240 bytes tar padding, and 1,024 bytes per
inventoried file. Plans exceeding the hard cap fail; the growth allowance is not
silently reduced. Standalone creation requires `3 * planned + 1 GiB` free. The
job requires **`5 * planned + 1 GiB`**, regardless of prefix count: local staging,
archive and local reconstruction, plus one prefix's download and reconstruction.
Verified prefix scratch is removed only after durable acknowledgments, before
processing the next prefix. Receipt/log overhead is small and the runtime free
space gates remain active. Never assume 25% growth is guaranteed sufficient:
oversized, growing, disk-full, timed-out or interrupted runs fail closed. Failed
state and retained private logs/receipts still consume cumulative disk space.
Do not infer success from staging, `bundle.partial`, or a remote object alone.

The supplied `deploy/gcp/arckon-recovery-backup.service` uses root, `UMask=0077`,
`ProtectSystem=strict`, read-only sources, and only recovery state and exact
maintenance/deployment lock-file writable paths. `ProtectHome=yes` blocks ambient
root-home configuration. The timer specifies `02:00:00 UTC`, up to five minutes
random delay, and `Persistent=true`. Prefix selection uses the actual UTC run
date, not a missed scheduled date; downtime can therefore leave weekly/monthly
gaps that operators must detect rather than claim continuous coverage.

Before installation/start, parent deployment owners must provision root-private
recovery state and maintenance/deployment state with root mode 0600 lock files,
verify installed script and executable paths, validate the units on Linux, and
update the maintenance notifier whitelist for this service. `OnFailure` uses
`arckon-maintenance-notify@%n.service`; delivery must be tested by its owner.
There is no `ConditionPathExists` or silent shell guard: missing, disabled or
stale approval fails after explicit enablement. Enable the timer **only after**
the first separately approved live job has verified every expected object and
receipt, and alert routing has been checked. No enablement is implied here.

## GCS and Cleanup

The gcloud executable is explicitly `/snap/google-cloud-cli/current/bin/gcloud`;
Docker is explicitly `/usr/bin/docker`. The SDK `current` ancestor is an
OS-managed update symlink, not an executable PATH search. There is no executable
PATH fallback or snap launcher invocation. Parent must verify the direct SDK
under the service sandbox before first live use. Each run uses a
fresh private `CLOUDSDK_CONFIG` under its own recovery directory and a sanitized
environment. No inherited credential files, token variables or root-home gcloud
config are used. The intended identity is the parent-provisioned VM metadata
identity, with explicitly approved least-privilege storage access.

Every run uploads `daily/RUN-ID/bundle.tar`; Sunday also uploads `weekly/`, and
the first day of a month also uploads `monthly/`. Each upload uses
`gcloud storage cp --if-generation-match=0`, describes its size/generation, then
downloads the exact generation using `gcloud storage cat` directly into a fresh
private file. The download must match the local archive's size and SHA256, and
the existing offline verifier must reconstitute it and pass all SQLite checks.
Upload exit status or unrelated MD5/CRC32C values do not substitute for this.

For each prefix, the job fsyncs a local `<prefix>-manifest-receipt.json`, uploads
it as that prefix's `RUN-ID/manifest-receipt.json` with generation-zero semantics,
downloads its pinned generation, and verifies its size/hash. It then fsyncs a
local `<prefix>-verified.json` containing both archive and receipt generations.
Only after these steps may the job discard **that fresh prefix's** download and
reconstruction directories. If a later prefix fails, previously acknowledged
prefix scratch may already be gone, but its durable local receipts and verified
remote objects remain. The failed prefix's remaining workspace and original
local archive/staging are retained. Receipt-acknowledgment failure does not permit
eager prefix cleanup. No existing run is selected for cleanup.

After all expected prefixes succeed, the job saves a local aggregate
`manifest-receipt.json` and fsynced `success.json`, then removes only this run's
staging, local reconstruction, temporary gcloud cache and archive. Already
discarded prefix scratch is not removed twice. Small local JSON receipts,
`success.json` and private mode 0600 command logs remain. A cleanup error still
returns failure; `success.json` records completed remote verification, not proof
that subsequent local cleanup finished. Inspect the service result as well.

Approved lifecycle baseline: daily 35 days, weekly 84 days (12 weeks), monthly
366 days (12-month baseline). Parent owns prefix lifecycle configuration, object
holds, retention review and $5-10/month budget alerts in `us-central1`. Holds
remain authoritative and may delay deletion/cost reduction. The scripts do not
configure lifecycle/IAM, remove remote objects, set an irreversible retention
lock, enforce a monetary ceiling or guarantee a monthly bill.

## Remaining Recovery Gates

First-live upload/download verification, Linux/snap sandbox compatibility, actual
retention configuration and notification delivery remain deployment acceptance
checks, not claims made by fixture tests or this document.

Before accepting strict service DR, independently retain a quiesced coherent
bundle off-host, verify it offline, and perform an isolated restore exercise:
review manifest source mapping; rebuild directories and ownership deliberately;
restore all coupled databases, original keys, tokens, configs and licenses;
retain the original evidence; rebuild the exact verified release; validate
registry/tenant relationships, encrypted-field decryption, authentication,
revocation, deletion reconciliation, ingestion and service behavior. Never start
restored services against production integrations during the exercise. Measure backup age, actual lost
writes and recovery duration before making any RPO/RTO claim. This tool does not
automate that restore, perform cross-database semantic checks, or assert readiness
of application credentials. Those remain blocking acceptance gates.
