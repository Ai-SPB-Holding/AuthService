#!/usr/bin/env bash
# Bootstrap admin (if DB empty) and import OAuth clients for Python iframe demos.
#
# Usage (from repo root):
#   make -f Makefile.docker migrate
#   make -f Makefile.docker seed-examples
#
# Env (optional):
#   API_URL=http://127.0.0.1:8080
#   AUTH__BOOTSTRAP_ADMIN_TOKEN=dev-bootstrap-secret
#   DOCKER_DEMO_TENANT_ID=00000000-0000-0000-0000-000000000001
#   DOCKER_DEMO_ADMIN_EMAIL=admin@docker.local
#   DOCKER_DEMO_ADMIN_PASSWORD=AdminDocker123!

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
API_URL="${API_URL:-http://127.0.0.1:8080}"
BOOTSTRAP_TOKEN="${AUTH__BOOTSTRAP_ADMIN_TOKEN:-}"
if [[ -z "${BOOTSTRAP_TOKEN}" && -f "${ROOT}/.env" ]]; then
  BOOTSTRAP_TOKEN="$(grep -E '^AUTH__BOOTSTRAP_ADMIN_TOKEN=' "${ROOT}/.env" | head -1 | cut -d= -f2- | tr -d '"' | tr -d "'")"
fi
BOOTSTRAP_TOKEN="${BOOTSTRAP_TOKEN:-dev-bootstrap-secret}"
TENANT_ID="${DOCKER_DEMO_TENANT_ID:-00000000-0000-0000-0000-000000000001}"
ADMIN_EMAIL="${DOCKER_DEMO_ADMIN_EMAIL:-admin@docker.local}"
ADMIN_PASSWORD="${DOCKER_DEMO_ADMIN_PASSWORD:-AdminDocker123!}"
AUDIENCE="${AUTH__ADMIN_API_AUDIENCE:-auth-service}"
IMPORT_JSON="${ROOT}/examples/python/config/demo-oauth-clients.json"

if [[ ! -f "${IMPORT_JSON}" ]]; then
  echo "Missing ${IMPORT_JSON}" >&2
  exit 1
fi

if ! command -v curl >/dev/null 2>&1; then
  echo "curl is required" >&2
  exit 1
fi
if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required" >&2
  exit 1
fi

echo "Waiting for Auth Service at ${API_URL}/health ..."
for _ in $(seq 1 90); do
  if curl -fsS --max-time 3 "${API_URL}/health" >/dev/null 2>&1; then
    break
  fi
  sleep 2
done
curl -fsS "${API_URL}/health" >/dev/null || {
  echo "Auth Service not ready at ${API_URL}" >&2
  exit 1
}

echo "Bootstrap admin (ignored if users already exist) ..."
bootstrap_resp="$(mktemp)"
bootstrap_code="$(curl -sS -o "${bootstrap_resp}" -w "%{http_code}" \
  -X POST "${API_URL}/bootstrap/admin" \
  -H "Authorization: Bearer ${BOOTSTRAP_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"${ADMIN_EMAIL}\",\"password\":\"${ADMIN_PASSWORD}\",\"tenant_id\":\"${TENANT_ID}\"}")"
if [[ "${bootstrap_code}" == "201" ]]; then
  echo "Created bootstrap admin tenant=${TENANT_ID} email=${ADMIN_EMAIL}"
elif [[ "${bootstrap_code}" == "409" ]]; then
  echo "Users already exist — skipping bootstrap"
else
  echo "Bootstrap failed HTTP ${bootstrap_code}:" >&2
  cat "${bootstrap_resp}" >&2
  rm -f "${bootstrap_resp}"
  exit 1
fi
rm -f "${bootstrap_resp}"

echo "Admin login ..."
ACCESS_TOKEN="${ADMIN_BEARER:-}"
if [[ -z "${ACCESS_TOKEN}" ]]; then
  login_resp="$(mktemp)"
  login_code="$(curl -sS -o "${login_resp}" -w "%{http_code}" \
    -X POST "${API_URL}/auth/login" \
    -H "Content-Type: application/json" \
    -d "{\"tenant_id\":\"${TENANT_ID}\",\"email\":\"${ADMIN_EMAIL}\",\"password\":\"${ADMIN_PASSWORD}\",\"audience\":\"${AUDIENCE}\"}")"
  if [[ "${login_code}" != "200" ]]; then
    echo "Login failed HTTP ${login_code} (users may already exist with different credentials)." >&2
    cat "${login_resp}" >&2
    rm -f "${login_resp}"
    echo "" >&2
    echo "Options:" >&2
    echo "  1. Set ADMIN_BEARER='<admin jwt from dashboard>' and re-run seed-examples" >&2
    echo "  2. Set DOCKER_DEMO_ADMIN_EMAIL / DOCKER_DEMO_ADMIN_PASSWORD to an existing admin" >&2
    exit 1
  fi
  ACCESS_TOKEN="$(jq -r '.access_token // empty' "${login_resp}")"
  rm -f "${login_resp}"
fi
if [[ -z "${ACCESS_TOKEN}" ]]; then
  echo "No access token (set ADMIN_BEARER or fix login credentials)" >&2
  exit 1
fi

echo "Import demo OAuth clients from ${IMPORT_JSON} ..."
import_body="$(jq --arg tid "${TENANT_ID}" '{clients: [.clients[] | . + {tenant_id: $tid}]}' "${IMPORT_JSON}")"
import_resp="$(mktemp)"
import_code="$(curl -sS -o "${import_resp}" -w "%{http_code}" \
  -X POST "${API_URL}/admin/clients/import" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "${import_body}")"
if [[ "${import_code}" != "200" ]]; then
  echo "Import failed HTTP ${import_code}:" >&2
  cat "${import_resp}" >&2
  rm -f "${import_resp}"
  exit 1
fi

created="$(jq -r '.created | length' "${import_resp}")"
errors="$(jq -r '.errors | length' "${import_resp}")"
echo "Import done: created=${created}, errors=${errors}"
if [[ "${errors}" -gt 0 ]]; then
  jq -r '.errors[] | "  \(.client_id): \(.error)"' "${import_resp}"
fi
if [[ "${created}" -gt 0 ]]; then
  jq -r '.created[] | "  created \(.client_id) id=\(.id)\(if .client_secret then " secret=<shown-once>" else "" end)"' "${import_resp}"
  echo ""
  echo "Confidential client iframe9999 secret (if newly created): dev-docker-confidential-secret-9999"
fi
rm -f "${import_resp}"

echo ""
echo "Demo URLs (use localhost consistently in the browser):"
echo "  http://localhost:7010  login only"
echo "  http://localhost:7011  register + email"
echo "  http://localhost:7012  register + email + client TOTP"
echo "  http://localhost:9898  public iframe demo"
echo "  http://localhost:9999  confidential iframe demo"
echo "  http://localhost:5174  admin dashboard (${ADMIN_EMAIL} / ${ADMIN_PASSWORD})"
