#!/usr/bin/env bash
# Shared gateway must be usable before retiring a legacy dedicated vhost.
set -euo pipefail
CUSTOMER_ID="${1:-}"
[[ "$CUSTOMER_ID" =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]] || exit 1
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NGINX_CONF_DIR="${NGINX_CONF_DIR:-/opt/sentinel-nginx/conf.d}"
NGINX_PROXY_TOKEN_DIR="${NGINX_PROXY_TOKEN_DIR:-/opt/sentinel-nginx/proxy-tokens}"
MAP_FILE="${NGINX_PROXY_TOKEN_MAP:-${NGINX_PROXY_TOKEN_DIR}/gateway-map.conf}"
stale="$NGINX_CONF_DIR/$CUSTOMER_ID.conf"
umask 077
# Share the map writer's lock for the entire snapshot/validation/rollback window.
mkdir -p "$(dirname "$MAP_FILE")"
lock="${MAP_FILE}.lock"
if ! mkdir "$lock" 2>/dev/null; then
  echo "ERROR: gateway map is locked ($lock); retry after the writer finishes. If interrupted, verify no writer is running before removing the lock." >&2
  exit 1
fi
trap 'rmdir "$lock"' EXIT
# These filenames belong to infrastructure, even if a registry ID matches.
case "$CUSTOMER_ID" in arckon|admin|direct|default)
  if [ -e "$stale" ] || [ -L "$stale" ]; then
    echo "WARNING: reserved infrastructure vhost $stale will not be retired; operator must verify it exposes no legacy customer route." >&2
  fi
  stale=""
esac
# The historical dedicated-port template used all three signatures. A filename
# alone (or a commented-out signature) is not evidence of tenant ownership.
if [ -n "$stale" ] && { [ -e "$stale" ] || [ -L "$stale" ]; }; then
  if [ ! -f "$stale" ] || [ -L "$stale" ] ||
     ! grep -Eq '^[[:space:]]*server_name[[:space:]]+_[[:space:]]*;' "$stale" ||
     ! grep -Eq "^[[:space:]]*proxy_pass[[:space:]]+http://sentinel-${CUSTOMER_ID}:7331[[:space:]]*;" "$stale" ||
     ! grep -Eq "^[[:space:]]*proxy_set_header[[:space:]]+X-Customer-ID[[:space:]]+${CUSTOMER_ID}[[:space:]]*;" "$stale"; then
     echo "ERROR: cannot safely retire customer vhost $stale; inspect and migrate it to the authenticated shared gateway before retrying. No configuration changed." >&2
     exit 1
   fi
else
  stale=""
fi

# Ordinary customer restarts must not overwrite fleet-wide operator changes.
if [ -f "$NGINX_CONF_DIR/arckon.conf" ] &&
   ! cmp -s "$SCRIPT_DIR/nginx/arckon.conf" "$NGINX_CONF_DIR/arckon.conf" &&
   [ "${GATEWAY_INSTALL_SHARED_CONFIG:-0}" != 1 ]; then
  echo "ERROR: installed shared gateway differs from source; review the fleet-wide diff, then explicitly set GATEWAY_INSTALL_SHARED_CONFIG=1 to install it." >&2
  exit 1
fi
backup=$(mktemp -d "$NGINX_CONF_DIR/.gateway-activation.XXXXXX")
files=("$NGINX_CONF_DIR/arckon.conf" "$MAP_FILE")
[ -z "$stale" ] || files+=("$stale")
mutated=0
committed=0
map_candidate=""
stage="snapshot"
finish() {
  status=$?
  trap - EXIT
  # A repeated termination signal must not interrupt restoration.
  trap '' HUP INT TERM
  if [ "$committed" = 0 ] && [ "$mutated" = 1 ]; then
    for i in "${!files[@]}"; do
      if [ -e "$backup/$i" ]; then
        # cp -p preserves the old mode/owner; rename within the target directory
        # avoids exposing a partially restored map to nginx.
        restore_file=$(mktemp "${files[$i]}.restore.XXXXXX")
        if ! cp -p "$backup/$i" "$restore_file" || ! mv -f "$restore_file" "${files[$i]}"; then
          rm -f "$restore_file"
          echo "ERROR: gateway rollback failed; protected snapshots retained" >&2
          rmdir "$lock"
          exit 1
        fi
      else
        rm -f "${files[$i]}"
      fi
    done
  fi
  rm -rf "$backup"
  [ -z "$map_candidate" ] || rm -f "$map_candidate"
  rmdir "$lock"
  if [ "$status" != 0 ]; then
    echo "ERROR: gateway activation failed during $stage" >&2
  fi
  exit "$status"
}
trap finish EXIT
trap 'exit 1' HUP INT TERM
for i in "${!files[@]}"; do
  # Refuse special files and symlinks rather than following them during install
  # or rollback. Missing artifacts are recorded by the absence of a snapshot.
  if [ -L "${files[$i]}" ] || { [ -e "${files[$i]}" ] && [ ! -f "${files[$i]}" ]; }; then
    exit 1
  fi
  if [ -f "${files[$i]}" ]; then
    cp -p "${files[$i]}" "$backup/$i"
  fi
done
mutated=1
stage="shared configuration install"
if ! cmp -s "$SCRIPT_DIR/nginx/arckon.conf" "$NGINX_CONF_DIR/arckon.conf"; then
  install -m 0644 "$SCRIPT_DIR/nginx/arckon.conf" "$backup/candidate"
  mv -f "$backup/candidate" "$NGINX_CONF_DIR/arckon.conf"
fi
stage="token map generation"
# These tools may echo a token-bearing nginx directive on failure. Do not
# persist or forward their diagnostics, even in temporary log files.
# Generate privately while holding the live map lock; the standalone generator
# locks its own output, so it cannot race this transaction's live map restore.
# The generator sets ownership/mode on its output directory, never the snapshot root.
mkdir "$backup/map"
NGINX_PROXY_TOKEN_MAP="$backup/map/gateway-map.conf" bash "$SCRIPT_DIR/regenerate_proxy_token_map.sh" >/dev/null 2>&1
map_candidate=$(mktemp "${MAP_FILE}.candidate.XXXXXX")
cp -p "$backup/map/gateway-map.conf" "$map_candidate"
mv -f "$map_candidate" "$MAP_FILE"
map_candidate=""
stage="shared configuration validation"
docker exec sentinel-nginx nginx -t >/dev/null 2>&1
[ -z "$stale" ] || rm -f "$stale"
# Do not signal nginx unless the complete candidate configuration validates.
stage="final configuration validation"
docker exec sentinel-nginx nginx -t >/dev/null 2>&1
stage="reload"
docker exec sentinel-nginx nginx -s reload >/dev/null 2>&1
committed=1
