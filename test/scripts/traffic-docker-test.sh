#!/usr/bin/env sh
# Integration test: Docker Compose stack + ip_access_stats + access log files.
# Requires: Docker, docker compose, curl, make; repo root `.env` for compose.
#
# Usage (from AuthService repo root):
#   make -f Makefile.test traffic-docker-test
# Optional:
#   TRAFFIC_TEST_NO_TEARDOWN=1   — leave containers running after success
#   COMPOSE_OVERRIDE=...         — default docker-compose.traffic-test.yml

set -eu
. "$(dirname "$0")/common.sh"

OVERRIDE="${COMPOSE_OVERRIDE:-docker-compose.traffic-test.yml}"

compose() {
	$COMPOSE -f "$COMPOSE_FILE" -f "$COMPOSE_DIR/$OVERRIDE" "$@"
}

teardown() {
	if [ "${TRAFFIC_TEST_NO_TEARDOWN:-}" = "1" ]; then
		echo "TRAFFIC_TEST_NO_TEARDOWN=1 — leaving stack running."
		return 0
	fi
	echo "Stopping compose stack..."
	compose down --remove-orphans 2>/dev/null || true
}

trap 'rc=$?; teardown; exit $rc' EXIT INT TERM

cd "$AUTH_ROOT" || exit 1
if [ ! -f .env ]; then
	echo >&2 "Missing .env in $AUTH_ROOT (copy from .env.example)."
	exit 2
fi

echo "=== traffic-docker-test: up (override: $OVERRIDE) ==="
make -f "$AUTH_ROOT/Makefile.docker" COMPOSE_OVERRIDE="$OVERRIDE" up

echo "=== migrate ==="
make -f "$AUTH_ROOT/Makefile.docker" COMPOSE_OVERRIDE="$OVERRIDE" migrate

echo "=== restart backend (ensure migrations visible) ==="
compose restart backend

sh "$SCRIPT_DIR/wait-for-http.sh" "$BACKEND_EXTERNAL_URL/health" 180

sum_total_requests() {
	compose exec -T postgres psql -U auth -d auth -t -A -c \
		"SELECT COALESCE(SUM(total_requests),0)::bigint FROM auth.ip_access_stats;" | tr -d ' \r\n'
}

echo "=== 1) /health must not bump ip_access_stats (skip list) ==="
S0="$(sum_total_requests)"
i=0
while [ "$i" -lt 25 ]; do
	curl -fsS --max-time 5 "$BACKEND_EXTERNAL_URL/health" >/dev/null
	i=$((i + 1))
done
S1="$(sum_total_requests)"
if [ "$S1" != "$S0" ]; then
	echo >&2 "FAIL: SUM(total_requests) changed after /health only ($S0 -> $S1)."
	exit 1
fi
echo "OK: sum unchanged after /health burst ($S0)."

echo "=== 2) Non-skipped 404 paths must bump ip_access_stats ==="
PROBE="__traffic_probe_$(date +%s)_$$"
S2="$(sum_total_requests)"
N=8
j=0
while [ "$j" -lt "$N" ]; do
	curl -sS --max-time 5 -o /dev/null "$BACKEND_EXTERNAL_URL/$PROBE" || true
	j=$((j + 1))
done
S3="$(sum_total_requests)"
# Delta must be at least N (same client IP aggregates on one row).
delta=$((S3 - S2))
if [ "$delta" -lt "$N" ]; then
	echo >&2 "FAIL: expected SUM to grow by at least $N after probes ($S2 -> $S3, delta=$delta)."
	exit 1
fi
echo "OK: sum grew from $S2 to $S3 (>= $N)."

echo "=== 3) Access log files under default ACCESS_LOG dir (/app/var/log/authservice in image) ==="
if ! compose exec -T backend test -d /app/var/log/authservice; then
	echo >&2 "FAIL: /app/var/log/authservice missing in backend container."
	exit 1
fi
LOG_HITS="$(compose exec -T backend sh -c "grep -r \"$PROBE\" /app/var/log/authservice 2>/dev/null | wc -l" | tr -d ' \r\n')"
if [ "$LOG_HITS" -lt "$N" ]; then
	echo >&2 "FAIL: expected at least $N access log lines mentioning $PROBE (got $LOG_HITS)."
	exit 1
fi
echo "OK: access log contains probe ($LOG_HITS lines >= $N)."

echo "=== traffic-docker-test: PASSED ==="
exit 0
