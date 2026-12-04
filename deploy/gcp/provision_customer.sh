#!/usr/bin/env bash
# Provision a new customer container for the shared-hostname gateway.
#
# All customers share arckon.riskraven.ai on port 80. This script creates the
# customer's Docker container, writes its proxy token, regenerates the gateway
# proxy-token map, and reloads nginx. No dedicated nginx vhost is needed.
#
# Usage: provision_customer.sh <customer_id> [public_ip] [tier] [expires] [max_seats] [customer_name] [port] [agent_token] [baseline_profile]
set -euo pipefail

CUSTOMER_ID="${1:-}"
if [[ ! "$CUSTOMER_ID" =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]]; then
  echo "ERROR: invalid customer ID" >&2
  exit 1
fi
PUBLIC_IP="${2:-$(curl -sf http://metadata.google.internal/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip -H 'Metadata-Flavor: Google' || echo '34.58.90.147')}"
PUBLIC_ADMIN_URL="${PUBLIC_ADMIN_URL:-https://admin.riskraven.ai}"
PUBLIC_DASHBOARD_URL="${PUBLIC_DASHBOARD_URL:-https://arckon.riskraven.ai}"
PUBLIC_DASHBOARD_PORT="${PUBLIC_DASHBOARD_PORT:-80}"
TIER="${3:-standard}"
EXPIRES="${4:-}"
MAX_SEATS="${5:-5}"
CUSTOMER_NAME="${6:-$CUSTOMER_ID}"
PORT="${7:-80}"
if [ "$PORT" = "$PUBLIC_DASHBOARD_PORT" ]; then
  CUSTOMER_DASHBOARD_URL="$PUBLIC_DASHBOARD_URL"
else
  CUSTOMER_DASHBOARD_URL="http://${PUBLIC_IP}:${PORT}"
fi
CONTAINER_NAME="sentinel-${CUSTOMER_ID}"
NGINX_CONF_DIR="${NGINX_CONF_DIR:-/opt/sentinel-nginx/conf.d}"
NGINX_PROXY_TOKEN_DIR="${NGINX_PROXY_TOKEN_DIR:-/opt/sentinel-nginx/proxy-tokens}"
HOST_LICENSES_DIR="${HOST_LICENSES_DIR:-/opt/licenses}"
LICENSE_FILE="${HOST_LICENSES_DIR}/${CUSTOMER_ID}/license.json"
DATA_DIR="${SENTINEL_DATA_ROOT:-/opt/sentinel-data}/${CUSTOMER_ID}"
SPEND_SECRET_DIR="${SENTINEL_SPEND_SECRET_ROOT:-${SENTINEL_DATA_ROOT:-/opt/sentinel-data}/.spend-secrets}/${CUSTOMER_ID}/spend"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FIELD_SECRET_DIR="${SENTINEL_FIELD_SECRET_ROOT:-${SENTINEL_DATA_ROOT:-/opt/sentinel-data}/.field-secrets}/${CUSTOMER_ID}"

# Must run before creating tokens/config: only an empty new tenant may get a key.
python3 "$SCRIPT_DIR/prepare_customer_security.py" "$CUSTOMER_ID" --provision

mkdir -p "$DATA_DIR"
chown -R 999:999 "$DATA_DIR"
install -d -o 999 -g 999 -m 0700 "$SPEND_SECRET_DIR"

AGENT_TOKEN="${8:-}"
BASELINE_PROFILE="${9:-default}"
case "$BASELINE_PROFILE" in
  default|iso42001|atlas|financial|fedramp|fedramp_20x|cmmc|biotech|healthcare|lifesciences|owasp_agentic|eu_ai_act|professional_services) ;;
  *) BASELINE_PROFILE="default" ;;
esac
printf '{"profile":"%s"}\n' "$BASELINE_PROFILE" > "${DATA_DIR}/baseline_profile.json"
if [ -z "$AGENT_TOKEN" ]; then
  if [ -f "${DATA_DIR}/agent_token.txt" ]; then
    AGENT_TOKEN=$(cat "${DATA_DIR}/agent_token.txt")
  else
    AGENT_TOKEN=$(python3 -c "import secrets; print(secrets.token_urlsafe(32))")
  fi
fi
umask 077
printf '%s\n' "$AGENT_TOKEN" > "${DATA_DIR}/agent_token.txt"
chown 999:999 "${DATA_DIR}/agent_token.txt"
chmod 0400 "${DATA_DIR}/agent_token.txt"

# This capability is known only to nginx and its backend. The backend must not
# accept caller-supplied identity headers merely because a proxy marker exists.
PROXY_TOKEN_FILE="${DATA_DIR}/proxy_token.txt"
if [ -f "$PROXY_TOKEN_FILE" ]; then
  PROXY_TOKEN=$(cat "$PROXY_TOKEN_FILE")
else
  PROXY_TOKEN=$(python3 -c "import secrets; print(secrets.token_urlsafe(32))")
  umask 077
  printf '%s\n' "$PROXY_TOKEN" > "$PROXY_TOKEN_FILE"
fi
chown 999:999 "$PROXY_TOKEN_FILE"
chmod 0400 "$PROXY_TOKEN_FILE"
install -d -o 101 -g 101 -m 0750 "$NGINX_PROXY_TOKEN_DIR"
umask 077
# Keep the per-customer file for restart_customer.sh and migrate scripts.
printf 'proxy_set_header X-Sentinel-Proxy-Token %s;\n' "$PROXY_TOKEN" \
  > "${NGINX_PROXY_TOKEN_DIR}/${CUSTOMER_ID}.conf"
chown 101:101 "${NGINX_PROXY_TOKEN_DIR}/${CUSTOMER_ID}.conf"
chmod 0400 "${NGINX_PROXY_TOKEN_DIR}/${CUSTOMER_ID}.conf"
# Build docker run args — conditionally mount license.json only if it exists
LICENSE_MOUNT=""
if [ -f "$LICENSE_FILE" ]; then
  LICENSE_MOUNT="-v ${LICENSE_FILE}:/app/license.json:ro"
fi

docker run -d \
  --name "$CONTAINER_NAME" \
  --network sentinel-net \
  --restart always \
  --label "sentinel.customer=${CUSTOMER_ID}" \
  --label "sentinel.tier=${TIER}" \
   --read-only \
   --tmpfs /tmp:rw,noexec,nosuid,nodev \
   --tmpfs /run/arckon-runtime:rw,exec,nosuid,nodev,mode=0700,uid=999,gid=999,size=512m \
   -e TMPDIR=/run/arckon-runtime \
   --memory 2g --memory-swap 2g \
   --cpus 1.0 \
   -e "SENTINEL_AGENT_TOKEN_FILE=/app/data/agent_token.txt" \
   -e "SENTINEL_CUSTOMER_ID=${CUSTOMER_ID}" \
   -v "${PROXY_TOKEN_FILE}:/run/secrets/proxy_token:ro" \
   -e "SENTINEL_TRUSTED_PROXY_TOKEN_FILE=/run/secrets/proxy_token" \
   -e "SENTINEL_ADMIN_LOGOUT_URL=${PUBLIC_ADMIN_URL}/logout" \
   -e "PUBLIC_ADMIN_URL=${PUBLIC_ADMIN_URL}" \
   -e "PUBLIC_DASHBOARD_URL=${PUBLIC_DASHBOARD_URL}" \
   --env-file "${FIELD_SECRET_DIR}/runtime.env" \
   --mount "type=bind,src=${FIELD_SECRET_DIR}/master-key,dst=/run/secrets/arckon_master_key,readonly" \
   -e "ARCKON_MASTER_KEY_FILE=/run/secrets/arckon_master_key" \
   ${LICENSE_MOUNT} \
   -v "${DATA_DIR}:/app/data" \
   -v "${SPEND_SECRET_DIR}:/opt/sentinel-secrets/spend" \
   -v /opt/sentinel/releases:/app/releases:ro \
   mark-sentinel:latest \
  python3 server.py --no-browser --port 7331

# Connect to arckon-net so nginx can reach sentinel-admin for auth_request
docker network connect arckon-net "$CONTAINER_NAME"

# Install/validate the shared gateway before retiring a stale dedicated vhost.
bash "$SCRIPT_DIR/activate_customer_gateway.sh" "$CUSTOMER_ID"

# Enable the Google Workspace Drive forwarder timer for every customer.
# The service has ConditionPathExists=/etc/arckon-drive-forwarder/%i.env,
# so the timer is a no-op until the customer creates that env file with
# their ADMIN_EMAIL, WORKSPACE_DOMAIN, and ARCKON_URL. When they do,
# polling starts automatically without any further systemd action.
mkdir -p /etc/arckon-drive-forwarder
# Write a template env file if one does not already exist. The customer
# fills in ADMIN_EMAIL and WORKSPACE_DOMAIN; ARCKON_URL is pre-filled.
ENV_FILE="/etc/arckon-drive-forwarder/${CUSTOMER_ID}.env"
if [ ! -f "$ENV_FILE" ]; then
    cat > "$ENV_FILE" <<EOF
# Google Workspace Drive audit forwarder for ${CUSTOMER_ID}
# Fill in these values, then the timer will start automatically.
ADMIN_EMAIL=
WORKSPACE_DOMAIN=
ARCKON_URL=http://sentinel-${CUSTOMER_ID}:7331
EOF
    chmod 600 "$ENV_FILE"
fi
systemctl enable arckon-gworkspace-drive-forwarder@${CUSTOMER_ID}.timer
systemctl start arckon-gworkspace-drive-forwarder@${CUSTOMER_ID}.timer

echo "Provisioned: ${CUSTOMER_ID} on ${PUBLIC_DASHBOARD_URL} (${TIER})"
