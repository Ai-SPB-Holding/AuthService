# Shared helpers for AuthService deploy scripts.
# shellcheck shell=bash

deploy_log() { echo "[deploy] $*"; }
deploy_ok() { echo "[deploy] OK: $*"; }
deploy_fail() { echo "[deploy] FAIL: $*" >&2; exit 1; }

deploy_require_cmd() {
  command -v "$1" >/dev/null 2>&1 || deploy_fail "required command not found: $1"
}

# Read a single KEY=value from .env (no shell sourcing).
deploy_env_get() {
  local file="$1" key="$2"
  python3 - "$file" "$key" <<'PY'
import re, sys
path, want = sys.argv[1], sys.argv[2]
line_re = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$')

def unquote(v: str) -> str:
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        return v[1:-1]
    return v

with open(path, "r", encoding="utf-8") as f:
    for raw in f:
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        m = line_re.match(raw)
        if not m:
            continue
        k, v = m.group(1), m.group(2).strip()
        if k == want:
            sys.stdout.write(unquote(v))
            sys.exit(0)
sys.exit(1)
PY
}

deploy_backend_url_from_env() {
  local env_file="$1"
  local port host
  port="$(deploy_env_get "$env_file" SERVER__PORT 2>/dev/null || true)"
  [[ -n "${port:-}" ]] || port="8080"
  host="$(deploy_env_get "$env_file" SERVER__HOST 2>/dev/null || true)"
  if [[ "$host" == "0.0.0.0" || -z "${host:-}" ]]; then
    host="127.0.0.1"
  fi
  echo "http://${host}:${port}"
}

deploy_wait_health() {
  local url="$1"
  local attempts="${2:-45}"
  local i=1
  while (( i <= attempts )); do
    if curl -fsS "${url%/}/health" >/dev/null 2>&1; then
      deploy_ok "health ready (${url%/}/health)"
      return 0
    fi
    sleep 1
    (( i++ )) || true
  done
  deploy_fail "backend not healthy after ${attempts}s at ${url%/}/health"
}
