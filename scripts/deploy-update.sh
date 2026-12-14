#!/usr/bin/env bash
# Apply SQL migrations, restart AuthService (optional), run local health checks.
#
# Run from the release directory on the server (parent of bin/, migrations/, scripts/).
#
#   ./scripts/deploy-update.sh
#
# Environment overrides:
#   ENV_FILE          — path to .env (default: $ROOT/.env)
#   MIGRATIONS_DIR    — default: $ROOT/migrations
#   BACKEND_URL       — override health check URL (default from SERVER__PORT in .env)
#   DASHBOARD_URL     — dashboard origin for checks (default http://127.0.0.1:5173)
#   CHECK_DASHBOARD=0 — only check API /health + OIDC (no static dashboard)
#   SKIP_MIGRATE=1    — skip database migrations
#   SKIP_RESTART=1    — do not restart the service
#   SKIP_CHECKS=1     — skip server-check.sh
#   SYSTEMD_UNIT      — e.g. authservice.service (auto-restart if unit is active)
#   RESTART_CMD       — custom restart shell command (runs instead of systemd when set)
#   WAIT_HEALTH=0     — skip post-restart /health wait
#   DRY_RUN=1         — print actions only
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/deploy-common.sh
source "$SCRIPT_DIR/lib/deploy-common.sh"

ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

ENV_FILE="${ENV_FILE:-$ROOT_DIR/.env}"
MIGRATIONS_DIR="${MIGRATIONS_DIR:-$ROOT_DIR/migrations}"
BIN_PATH="${BIN_PATH:-$ROOT_DIR/bin/auth_service}"
SERVER_CHECK="${SERVER_CHECK:-$ROOT_DIR/scripts/server-check.sh}"

DRY_RUN="${DRY_RUN:-0}"
SKIP_MIGRATE="${SKIP_MIGRATE:-0}"
SKIP_RESTART="${SKIP_RESTART:-0}"
SKIP_CHECKS="${SKIP_CHECKS:-0}"
WAIT_HEALTH="${WAIT_HEALTH:-1}"
CHECK_DASHBOARD="${CHECK_DASHBOARD:-1}"
SYSTEMD_UNIT="${SYSTEMD_UNIT:-}"
RESTART_CMD="${RESTART_CMD:-}"

step_migrate() {
  [[ "$SKIP_MIGRATE" == "1" ]] && { deploy_log "SKIP_MIGRATE=1 — skipping migrations"; return 0; }

  deploy_require_cmd psql
  [[ -d "$MIGRATIONS_DIR" ]] || deploy_fail "migrations directory not found: $MIGRATIONS_DIR"
  [[ -f "$ENV_FILE" ]] || deploy_fail "env file not found: $ENV_FILE (set ENV_FILE=)"

  local db_url
  db_url="$(deploy_env_get "$ENV_FILE" DATABASE__URL)" || deploy_fail "DATABASE__URL missing in $ENV_FILE"

  local files=()
  local f
  shopt -s nullglob
  for f in "$MIGRATIONS_DIR"/*.sql; do
    files+=("$f")
  done
  shopt -u nullglob
  ((${#files[@]} > 0)) || deploy_fail "no .sql files in $MIGRATIONS_DIR"

  IFS=$'\n' files=($(printf '%s\n' "${files[@]}" | sort))
  unset IFS

  deploy_log "Applying ${#files[@]} migration(s) to database…"
  for f in "${files[@]}"; do
    if [[ "$DRY_RUN" == "1" ]]; then
      deploy_log "[dry-run] psql < $(basename "$f")"
      continue
    fi
    deploy_log "  → $(basename "$f")"
    {
      echo "SET search_path TO auth, public;"
      cat "$f"
    } | psql "$db_url" -v ON_ERROR_STOP=1 -q
  done
  deploy_ok "migrations applied"
}

step_restart() {
  [[ "$SKIP_RESTART" == "1" ]] && { deploy_log "SKIP_RESTART=1 — skipping restart"; return 0; }

  if [[ -n "$RESTART_CMD" ]]; then
    if [[ "$DRY_RUN" == "1" ]]; then
      deploy_log "[dry-run] RESTART_CMD: $RESTART_CMD"
    else
      deploy_log "RESTART_CMD: $RESTART_CMD"
      bash -c "$RESTART_CMD"
    fi
    deploy_ok "custom restart completed"
    return 0
  fi

  if [[ -n "$SYSTEMD_UNIT" ]] && command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet "$SYSTEMD_UNIT" 2>/dev/null; then
      if [[ "$DRY_RUN" == "1" ]]; then
        deploy_log "[dry-run] systemctl restart $SYSTEMD_UNIT"
      else
        deploy_log "systemctl restart $SYSTEMD_UNIT"
        systemctl restart "$SYSTEMD_UNIT"
      fi
      deploy_ok "restarted systemd unit $SYSTEMD_UNIT"
      return 0
    fi
    deploy_log "systemd unit $SYSTEMD_UNIT not active — trying start"
    if [[ "$DRY_RUN" != "1" ]]; then
      systemctl start "$SYSTEMD_UNIT" || deploy_fail "systemctl start $SYSTEMD_UNIT failed"
    fi
    deploy_ok "started $SYSTEMD_UNIT"
    return 0
  fi

  # Auto-detect common unit names
  if command -v systemctl >/dev/null 2>&1; then
    local unit
    for unit in authservice.service auth-service.service auth_service.service; do
      if systemctl list-unit-files --type=service "$unit" 2>/dev/null | grep -qF "$unit"; then
        if systemctl is-enabled --quiet "$unit" 2>/dev/null || systemctl is-active --quiet "$unit" 2>/dev/null; then
          SYSTEMD_UNIT="$unit"
          step_restart
          return 0
        fi
      fi
    done
  fi

  deploy_log "No RESTART_CMD / SYSTEMD_UNIT — reload binary manually if needed"
  deploy_log "  binary: $BIN_PATH"
}

step_wait_health() {
  [[ "$WAIT_HEALTH" == "0" ]] && return 0
  deploy_require_cmd curl
  local backend_url="${BACKEND_URL:-}"
  if [[ -z "$backend_url" && -f "$ENV_FILE" ]]; then
    backend_url="$(deploy_backend_url_from_env "$ENV_FILE")"
  fi
  backend_url="${backend_url:-http://127.0.0.1:8080}"
  if [[ "$DRY_RUN" == "1" ]]; then
    deploy_log "[dry-run] wait for $backend_url/health"
    return 0
  fi
  deploy_wait_health "$backend_url" 45
}

step_checks() {
  [[ "$SKIP_CHECKS" == "1" ]] && { deploy_log "SKIP_CHECKS=1 — skipping checks"; return 0; }

  local backend_url="${BACKEND_URL:-}"
  if [[ -z "$backend_url" && -f "$ENV_FILE" ]]; then
    backend_url="$(deploy_backend_url_from_env "$ENV_FILE")"
  fi
  backend_url="${backend_url:-http://127.0.0.1:8080}"

  if [[ "$DRY_RUN" == "1" ]]; then
    deploy_log "[dry-run] health checks against $backend_url"
    return 0
  fi

  deploy_require_cmd curl
  deploy_log "API checks…"
  curl -fsS "${backend_url%/}/health" >/dev/null || deploy_fail "GET /health"
  deploy_ok "/health"
  curl -fsS "${backend_url%/}/.well-known/openid-configuration" >/dev/null \
    || deploy_fail "GET /.well-known/openid-configuration"
  deploy_ok "OIDC discovery"

  if [[ "$CHECK_DASHBOARD" == "1" ]]; then
    [[ -x "$SERVER_CHECK" ]] || deploy_fail "server-check not executable: $SERVER_CHECK"
    export ENV_FILE BACKEND_URL="${backend_url}"
    export DASHBOARD_URL="${DASHBOARD_URL:-http://127.0.0.1:5173}"
    deploy_log "Dashboard checks ($DASHBOARD_URL)…"
    "$SERVER_CHECK"
  else
    deploy_log "CHECK_DASHBOARD=0 — skipped dashboard checks"
  fi

  deploy_ok "all checks passed"
}

main() {
  deploy_log "AuthService deploy-update (root=$ROOT_DIR)"
  [[ -f "$ENV_FILE" ]] || deploy_fail "missing $ENV_FILE — copy .env.prod or run init-env.sh"

  step_migrate
  step_restart
  step_wait_health
  step_checks

  deploy_ok "deploy-update finished"
}

main "$@"
