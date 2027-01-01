# MCP discovery cutoff

MCP discovery is disabled in this version. The server rejects new discovery
requests and MCP reports, and skips queued discovery commands without consuming
them. Updated agents ignore discovery commands. Existing inventory remains
readable but can be stale; existing reassignment and deletion behavior still
applies. Other command types are unaffected. There is no enable switch.
This cutoff covers the application's MCP command and report routes; it is not a
sandbox. The discovery and storage helper functions remain callable by local or
custom code, direct database writers are not fenced, and other discovery paths
may independently inspect the environment. Restrict such access operationally.
The privacy rollout procedure in `MCP_PROCESS_PRIVACY.md` is an additional
requirement and must not be read as an instruction to re-enable this cutoff.

This is a containment measure, not proof that the reassignment race is solved.
The cutoff is effective only after all serving and standby server processes and
all agents capable of acting on commands have been updated or isolated. Old
servers can still issue commands and accept reports. Old agents can still run a
command delivered before cutoff, including a response already in transit, and
can transmit results even when the new server rejects them. An updated agent
cannot interrupt a scan already running in an older process. Intermediaries can
capture reports before rejection.

Before reassignment, operators must inventory and isolate old servers and agents,
identify all already claimed, in-transit or executing discovery work, and account
for its completion and effects. Claimed rows do not prove delivery or completion;
absence of a row does not prove absence of in-flight work. If completion cannot
be established, keep the device isolated and do not reassign it. Handle queued
legacy commands, logs, findings, backups and replicas under a reviewed procedure;
do not treat a database deletion or timeout as cancellation. Prevent old versions
from returning via rollback, failover or restore without repeating the cutoff.

Legacy reports carry no scan identity or assignment epoch. In particular, a
delayed report after an A-to-B-to-A reassignment cannot be distinguished from a
current report by matching the current organization or credentials alone. The
updated server rejects all such reports; previously accepted findings and copies
are not retroactively validated. Investigate historical data separately.

Re-enabling requires a separately designed and tested end-to-end protocol and
operational migration, including assignment-generation fencing at execution and
ingestion, handling of already delivered work, and proof under concurrent
reassignment, delayed messages, restarts, rollback and mixed versions. Do not
claim the race is solved based on this cutoff alone.
