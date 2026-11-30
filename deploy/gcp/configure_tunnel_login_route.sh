#!/usr/bin/env bash
# The legacy dedicated-vhost editor is unsafe for the shared gateway architecture.
set -euo pipefail

CUSTOMER_ID="${1:?usage: $0 <customer_id> <app-host> <admin-host>}"
APP_HOST="${2:?usage: $0 <customer_id> <app-host> <admin-host>}"
ADMIN_HOST="${3:?usage: $0 <customer_id> <app-host> <admin-host>}"
echo "ERROR: legacy dedicated-vhost tunnel configuration is no longer supported; no configuration changed." >&2
echo "See docs/gateway-activation.md for the shared-gateway migration and reviewed source-install workflow." >&2
echo "Migrate to the authenticated shared gateway (arckon.conf): configure the public app/admin HTTPS URLs in the customer and admin services, route the Cloudflare Tunnel hosts to the shared gateway/admin service, and review the fleet-wide nginx configuration before using activate_customer_gateway.sh. Do not recreate a customer vhost or run configure_tunnel_login_route.py on the shared config." >&2
exit 1
