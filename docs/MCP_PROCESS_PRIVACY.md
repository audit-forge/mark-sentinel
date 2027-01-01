# Legacy MCP process information

The updated MCP process discovery does not put command-line text in
`process_info`. Updated servers ignore that field from all clients and sources,
return it empty for compatibility, suppress legacy process-discovery rows on
read, and clear existing values on database initialization, including dismissed
findings. Other finding fields are not scrubbed by this change. These protections apply only where the updated code is
running; they do not prevent an old agent from transmitting the field or an old
server from storing or exposing it.

## Production operational gate

The following are deployment requirements, not guarantees provided by this
change. Rehearse and coordinate the procedure before production use:

1. Inventory agents, server instances, databases, read replicas, failover
   targets and intermediaries. Until an agent is upgraded and verified, disable
   its MCP discovery using the deployment's supported controls; if that cannot
   be ensured, isolate or stop the agent. Old agents can otherwise transmit raw
   command lines even to an updated server.
2. Disable request and response body logging and capture for MCP traffic at
   gateways, proxies, load balancers, observability agents, tracing, debugging
   tools and other intermediaries. Review access to and retention of existing
   captures. Server-side discarding occurs after traffic reaches these systems.
3. Stop or isolate **all** old server instances, including workers, standby and
   failover instances, before considering the scrub complete. Mixed versions can
   reinsert or expose secrets after an updated instance has scrubbed a database.
   Ensure only updated instances can serve traffic or write to the data stores.
4. After old writers are stopped, run the updated initialization against every
   affected writable database and verify, without printing values, that no rows
   have nonempty `process_info`, including dismissed rows and every source.
   Check migration failures and retry before serving. Ensure replicas and
   failover copies have received the scrub, and verify them before enabling
   reads or promotion. A replica or separate restored database may need its own
   appropriate migration; coordinate with its replication and recovery design.
5. Upgrade and verify agents before re-enabling discovery, and verify the whole
   fleet and routing configuration remain on updated versions. Treat a rollback
   to an old server or agent as renewed exposure: stop or isolate it, assess
   intervening writes and captures, and repeat the gate and scrub before
   reopening access. Old server reads can expose any reintroduced or restored
   values even if newer servers suppress them.

Do not log raw values while verifying. A successful logical scrub is not proof
that transmitted data or other copies have been erased.

## Unbound legacy database gate

These are operational requirements, not a claim that the application implements
or enforces them. Keep MCP disabled for an unbound legacy database whenever its
tenant ownership is ambiguous. Never automatically bind it to a tenant, including
on startup, migration, restore or first use. An authorized operator must verify
ownership using reliable evidence before any binding is considered; if ownership
cannot be verified, leave MCP disabled and the database unbound.

Before enabling MCP or changing a binding, require an operator-reviewed and
tested migration and restore procedure appropriate to the deployment, including
verification of tenant ownership and isolation after migration or restore. Apply
the privacy scrub and verification gate above as well; a successful restore or
scrub alone does not establish ownership.

Disabling MCP or changing a binding cannot revoke scans already claimed by an
agent. Block reassignment while claimed or other in-flight work is unmanaged or
its completion and effects cannot be accounted for. Resolve that uncertainty
through an operator-reviewed process before reassignment; do not assume a disable
operation cancels work or makes prior results safe to associate with a new tenant.

This is a logical database update, not a guarantee of physical erasure. Old
SQLite pages, WAL or journal files, snapshots, replicas, exports, logs and backups
may still contain historical values. Backups made before or during rollout can
reintroduce values on restore; quarantine restored data and run and verify the
updated migration before serving or promoting it. Inventory and handle historical copies under the
applicable retention, legal-hold and secure disposal policies; do not delete or
rewrite backups or WAL files while a database is live. Any physical cleanup or
backup replacement requires an operator-reviewed offline procedure appropriate
to the storage system. Secrets previously exposed should be rotated as needed.
