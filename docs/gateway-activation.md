# Shared Gateway Activation

Customer provisioning and restarts use `deploy/gcp/activate_customer_gateway.sh`.
An absent shared configuration is installed from `deploy/gcp/nginx/arckon.conf`.
An identical installed configuration is left untouched. A differing installed
configuration stops activation before changing the vhost or token map. Review
the fleet-wide diff and explicitly set `GATEWAY_INSTALL_SHARED_CONFIG=1` for a
reviewed source installation. This opt-in also propagates through provisioning
and restart scripts; do not set it permanently for ordinary customer restarts.

Only regular, non-symlink customer vhosts matching the historical dedicated-port
signatures are retired. Unknown files, directories, FIFOs and symlinks at the
customer filename cause a failure without deleting them. Inspect and migrate
these manually, then retry. Reserved `admin`, `direct`, `default` and `arckon`
names are never treated as customer-owned vhosts. Existing reserved paths emit
a warning requiring operator verification that no legacy customer route remains.
The shared `arckon.conf` itself remains subject to the installation checks above.
Failure does not disable an already-running legacy route: operators must inspect
and close such routes before declaring migration complete.

Activation and standalone token-map regeneration use the same map-path `.lock`
directory. A competing writer fails rather than risking a stale-map rollback.
Normal failures and handled signals release the lock after rollback; uncatchable
termination can leave a lock behind. Verify no writer is running and inspect
the installed configuration/map before manually removing a stale lock and retrying.
Use the same map path for every writer; do not bypass the scripts during activation.

`configure_tunnel_login_route.sh` now refuses the legacy dedicated-vhost workflow
without edits or reloads, even if a customer vhost still exists. Configure public
HTTPS app/admin URLs in the customer/admin services and route Cloudflare Tunnel
hosts to the shared gateway/admin service. Review the shared gateway's host and
authentication routing before activation. Do not recreate retired customer
vhosts or point the legacy Python editor at `arckon.conf`.
