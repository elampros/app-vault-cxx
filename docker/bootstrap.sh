#!/usr/bin/env bash
# Configures the dev Vault the way a real deployment would be configured:
# a KV v2 mount, a least-privilege policy, and an AppRole bound to it.
#
# Prints the credentials as shell exports. Writes the secret_id to a file,
# because VAULT_SECRET_ID_FILE is the safer of the two ways to pass it.
set -euo pipefail

VAULT_ADDR="${VAULT_ADDR:-http://127.0.0.1:8200}"
VAULT_TOKEN="${VAULT_TOKEN:-root}"
MOUNT="${VAULT_KV_MOUNT:-secret}"
ROLE="${VAULT_APPROLE_NAME:-app-vault-cxx}"
OUT_DIR="${OUT_DIR:-$(cd "$(dirname "$0")/.." && pwd)/.local}"

api() {
  local method="$1" path="$2" data="${3:-}"
  if [[ -n "$data" ]]; then
    curl -sS -f -X "$method" \
      -H "X-Vault-Token: ${VAULT_TOKEN}" \
      -H "Content-Type: application/json" \
      --data "$data" \
      "${VAULT_ADDR}/v1/${path}"
  else
    curl -sS -f -X "$method" -H "X-Vault-Token: ${VAULT_TOKEN}" "${VAULT_ADDR}/v1/${path}"
  fi
}

echo "waiting for ${VAULT_ADDR} ..."
for _ in $(seq 1 30); do
  if curl -sS -o /dev/null "${VAULT_ADDR}/v1/sys/health"; then break; fi
  sleep 1
done

echo "--> KV v2 at ${MOUNT}/"
# Dev mode already mounts secret/ as KV v2; tolerate it already existing.
api POST "sys/mounts/${MOUNT}" '{"type":"kv","options":{"version":"2"}}' >/dev/null 2>&1 || true

echo "--> policy app-vault-cxx"
# Note the data/ and metadata/ segments: KV v2 paths in policies are not the
# paths you pass to the API client.
POLICY=$(cat <<POL
path "${MOUNT}/data/app/*" {
  capabilities = ["create", "read", "update", "patch", "delete"]
}
path "${MOUNT}/metadata/app/*" {
  capabilities = ["list", "read", "delete"]
}
path "${MOUNT}/destroy/app/*" {
  capabilities = ["update"]
}
path "auth/token/lookup-self" {
  capabilities = ["read"]
}
path "auth/token/renew-self" {
  capabilities = ["update"]
}
path "auth/token/revoke-self" {
  capabilities = ["update"]
}
POL
)
api PUT "sys/policies/acl/app-vault-cxx" \
  "$(python3 -c 'import json,sys; print(json.dumps({"policy": sys.stdin.read()}))' <<<"$POLICY")" \
  >/dev/null

echo "--> approle auth method"
api POST "sys/auth/approle" '{"type":"approle"}' >/dev/null 2>&1 || true

echo "--> role ${ROLE}"
# A deliberately short token TTL, so token renewal actually gets exercised.
api POST "auth/approle/role/${ROLE}" '{
  "token_policies": ["app-vault-cxx"],
  "token_ttl": "60s",
  "token_max_ttl": "600s",
  "secret_id_ttl": "24h",
  "secret_id_num_uses": 0
}' >/dev/null

ROLE_ID=$(api GET "auth/approle/role/${ROLE}/role-id" | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["role_id"])')
SECRET_ID=$(api POST "auth/approle/role/${ROLE}/secret-id" '{}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["secret_id"])')

mkdir -p "$OUT_DIR"
umask 077
printf '%s' "$SECRET_ID" > "${OUT_DIR}/secret_id"
printf '%s' "$ROLE_ID" > "${OUT_DIR}/role_id"

cat <<ENV

Done. Credentials written to ${OUT_DIR}/ (gitignored).

  export VAULT_ADDR=${VAULT_ADDR}
  export VAULT_ROLE_ID=${ROLE_ID}
  export VAULT_SECRET_ID_FILE=${OUT_DIR}/secret_id

Then:  ./build/examples/kv_demo app/payments
ENV
