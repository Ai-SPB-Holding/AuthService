#!/usr/bin/env bash
# Create or update a local Docker admin (when bootstrap returns 409).
#
# Usage (AuthService repo root, stack running):
#   make -f Makefile.docker migrate
#   make -f Makefile.docker up
#   make -f Makefile.docker seed-local-admin
#
# Env (optional):
#   LOCAL_ADMIN_EMAIL=admin@local.dev
#   LOCAL_ADMIN_PASSWORD=LocalAdmin123!
#   LOCAL_ADMIN_TENANT_ID=00000000-0000-0000-0000-000000000001

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
API_URL="${API_URL:-http://127.0.0.1:8080}"
EMAIL="${LOCAL_ADMIN_EMAIL:-admin@local.dev}"
PASSWORD="${LOCAL_ADMIN_PASSWORD:-LocalAdmin123!}"
TENANT_ID="${LOCAL_ADMIN_TENANT_ID:-00000000-0000-0000-0000-000000000001}"
COMPOSE_FILE="${COMPOSE_FILE:-${ROOT}/deploy/docker/docker-compose.yml}"

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required" >&2
  exit 1
fi

HASH="$(python3 -c "
from argon2 import PasswordHasher
ph = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1, hash_len=32, salt_len=16)
print(ph.hash('${PASSWORD}'))
")"

USER_ID="$(docker compose -f "${COMPOSE_FILE}" exec -T postgres psql -U auth -d auth -t -A -v ON_ERROR_STOP=1 <<EOSQL
SET search_path TO auth, public;
DO \$\$
DECLARE
  uid uuid := gen_random_uuid();
  tid uuid := '${TENANT_ID}'::uuid;
BEGIN
  SELECT id INTO uid FROM users WHERE tenant_id = tid AND lower(trim(email)) = lower(trim('${EMAIL}')) LIMIT 1;
  IF uid IS NULL THEN
    uid := gen_random_uuid();
    INSERT INTO users (id, tenant_id, email, is_active, is_locked, email_verified, registration_source)
    VALUES (uid, tid, '${EMAIL}', true, false, true, 'local-docker');
  ELSE
    UPDATE users SET email_verified = true, is_active = true, is_locked = false WHERE id = uid;
  END IF;
  INSERT INTO credentials (user_id, tenant_id, password_hash)
  VALUES (uid, tid, '${HASH}')
  ON CONFLICT (user_id, tenant_id) DO UPDATE SET password_hash = EXCLUDED.password_hash;
  INSERT INTO roles (id, tenant_id, name)
  SELECT gen_random_uuid(), tid, 'admin'
  WHERE NOT EXISTS (SELECT 1 FROM roles WHERE tenant_id = tid AND name = 'admin');
  INSERT INTO user_roles (tenant_id, user_id, role_id)
  SELECT tid, uid, r.id FROM roles r WHERE r.tenant_id = tid AND r.name = 'admin'
  ON CONFLICT DO NOTHING;
  RAISE NOTICE '%', uid::text;
END \$\$;
EOSQL
)"
USER_ID="$(printf '%s\n' "${USER_ID}" | grep -E '^[0-9a-f-]{36}$' | tail -1)"

echo "Local admin ready:"
echo "  TENANT_ID=${TENANT_ID}"
echo "  EMAIL=${EMAIL}"
echo "  PASSWORD=${PASSWORD}"
echo "  USER_ID=${USER_ID}"
echo "  Dashboard: http://localhost:5174/login"

if curl -fsS -X POST "${API_URL}/auth/login" \
  -H "Content-Type: application/json" \
  -d "{\"tenant_id\":\"${TENANT_ID}\",\"email\":\"${EMAIL}\",\"password\":\"${PASSWORD}\",\"audience\":\"auth-service\"}" \
  | grep -q access_token; then
  echo "Login check: OK"
else
  echo "Login check failed — open ${API_URL}/health and dashboard" >&2
  exit 1
fi
