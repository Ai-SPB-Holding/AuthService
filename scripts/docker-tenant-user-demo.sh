#!/usr/bin/env bash
# Seed demo tenant, confidential service client, tenant manager, and verify user-admin API.
#
# Prerequisites:
#   make -f Makefile.docker up
#   make -f Makefile.docker migrate
#   make -f Makefile.docker seed-local-admin
#
set -euo pipefail

API_URL="${API_URL:-http://127.0.0.1:8080}"
ADMIN_EMAIL="${LOCAL_ADMIN_EMAIL:-admin@local.dev}"
ADMIN_PASSWORD="${LOCAL_ADMIN_PASSWORD:-LocalAdmin123!}"
ADMIN_TENANT="${LOCAL_ADMIN_TENANT_ID:-00000000-0000-0000-0000-000000000001}"

DEMO_TENANT_NAME="${DEMO_TENANT_NAME:-mail-service-demo}"
SERVICE_CLIENT_ID="${SERVICE_CLIENT_ID:-mailsvc01}"
MANAGER_EMAIL="${MANAGER_EMAIL:-manager@demo.local}"
MANAGER_PASSWORD="${MANAGER_PASSWORD:-ManagerDemo123!}"
END_USER_EMAIL="${END_USER_EMAIL:-user@demo.local}"
END_USER_PASSWORD="${END_USER_PASSWORD:-EndUserDemo123!}"

OUT_FILE="${OUT_FILE:-/tmp/auth-tenant-demo-credentials.txt}"

json_get() {
  python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('$1',''))"
}

login_admin() {
  curl -fsS -X POST "${API_URL}/auth/login" \
    -H "Content-Type: application/json" \
    -d "{\"tenant_id\":\"${ADMIN_TENANT}\",\"email\":\"${ADMIN_EMAIL}\",\"password\":\"${ADMIN_PASSWORD}\",\"audience\":\"auth-service\"}"
}

echo "==> Admin login"
ADMIN_JSON="$(login_admin)"
ADMIN_TOKEN="$(printf '%s' "${ADMIN_JSON}" | json_get access_token)"
if [[ -z "${ADMIN_TOKEN}" ]]; then
  echo "Admin login failed" >&2
  exit 1
fi

echo "==> Create tenant group"
TENANT_JSON="$(curl -fsS -X POST "${API_URL}/admin/tenants" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{\"name\":\"${DEMO_TENANT_NAME}\"}")"
DEMO_TENANT_ID="$(printf '%s' "${TENANT_JSON}" | json_get id)"
echo "    tenant_id=${DEMO_TENANT_ID}"

echo "==> Create manager user in tenant"
MANAGER_JSON="$(curl -fsS -X POST "${API_URL}/admin/users" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{\"tenant_id\":\"${DEMO_TENANT_ID}\",\"email\":\"${MANAGER_EMAIL}\",\"password\":\"${MANAGER_PASSWORD}\",\"email_verified\":true}")"
MANAGER_USER_ID="$(printf '%s' "${MANAGER_JSON}" | json_get id)"

echo "==> Assign tenant manager"
curl -fsS -X PUT "${API_URL}/admin/tenants/${DEMO_TENANT_ID}/managers" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{\"user_ids\":[\"${MANAGER_USER_ID}\"]}" >/dev/null

echo "==> Create confidential service client (users.manage)"
CLIENT_JSON="$(curl -fsS -X POST "${API_URL}/admin/clients" \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{
    \"tenant_id\":\"${DEMO_TENANT_ID}\",
    \"client_id\":\"${SERVICE_CLIENT_ID}\",
    \"client_type\":\"confidential\",
    \"redirect_uri\":\"http://localhost:8080/callback\",
    \"scopes\":\"openid profile email users.manage\",
    \"token_endpoint_auth_method\":\"client_secret_basic\",
    \"allow_user_registration\":true
  }")"
CLIENT_SECRET="$(printf '%s' "${CLIENT_JSON}" | json_get client_secret)"
echo "    client_id=${SERVICE_CLIENT_ID}"

echo "==> SDK-style user create via Basic auth (/api/service/v1/users)"
CREATED_JSON="$(curl -fsS -X POST "${API_URL}/api/service/v1/users" \
  -u "${SERVICE_CLIENT_ID}:${CLIENT_SECRET}" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"${END_USER_EMAIL}\",\"password\":\"${END_USER_PASSWORD}\",\"email_verified\":true}")"
CREATED_USER_ID="$(printf '%s' "${CREATED_JSON}" | json_get id)"
echo "    created user_id=${CREATED_USER_ID}"

echo "==> List users via service API"
LIST_COUNT="$(curl -fsS "${API_URL}/api/service/v1/users" \
  -u "${SERVICE_CLIENT_ID}:${CLIENT_SECRET}" | python3 -c "import json,sys; print(len(json.load(sys.stdin)))")"
echo "    users in tenant (for this client): ${LIST_COUNT}"

echo "==> Tenant manager login"
TM_JSON="$(curl -fsS -X POST "${API_URL}/tenant-manager/v1/session" \
  -H "Content-Type: application/json" \
  -d "{\"tenant_id\":\"${DEMO_TENANT_ID}\",\"email\":\"${MANAGER_EMAIL}\",\"password\":\"${MANAGER_PASSWORD}\"}")"
TM_TOKEN="$(printf '%s' "${TM_JSON}" | json_get access_token)"

echo "==> Tenant manager lists users"
TM_COUNT="$(curl -fsS "${API_URL}/tenant-manager/v1/users" \
  -H "Authorization: Bearer ${TM_TOKEN}" | python3 -c "import json,sys; print(len(json.load(sys.stdin)))")"
echo "    users visible to manager: ${TM_COUNT}"

echo "==> Negative check: service API without secret -> 401"
HTTP_NO_SECRET="$(curl -s -o /dev/null -w '%{http_code}' "${API_URL}/api/service/v1/users")"
if [[ "${HTTP_NO_SECRET}" != "401" ]]; then
  echo "Expected 401 without secret, got ${HTTP_NO_SECRET}" >&2
  exit 1
fi

cat >"${OUT_FILE}" <<EOF
# AuthService local demo — $(date -u +"%Y-%m-%dT%H:%M:%SZ")

## Admin Dashboard
URL:      http://localhost:5174/login
Tenant:   ${ADMIN_TENANT}
Email:    ${ADMIN_EMAIL}
Password: ${ADMIN_PASSWORD}

## Tenant Manager Panel
URL:      http://localhost:5176/tenant-manager/
Tenant:   ${DEMO_TENANT_ID}
Email:    ${MANAGER_EMAIL}
Password: ${MANAGER_PASSWORD}

## Demo tenant group
Name:     ${DEMO_TENANT_NAME}
ID:       ${DEMO_TENANT_ID}

## Service client (SDK / machine API)
client_id:     ${SERVICE_CLIENT_ID}
client_secret: ${CLIENT_SECRET}
scopes:        openid profile email users.manage
API:           ${API_URL}/api/service/v1/users
Auth:          HTTP Basic or client_credentials Bearer

## End user (created via service API)
Email:    ${END_USER_EMAIL}
Password: ${END_USER_PASSWORD}
User ID:  ${CREATED_USER_ID}

## Dev Portal (optional)
URL: http://localhost:5175/dashboard/
EOF

cat "${OUT_FILE}"
echo
echo "Credentials saved to ${OUT_FILE}"
