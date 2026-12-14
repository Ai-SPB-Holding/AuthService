#!/usr/bin/env sh
# Tear down stack started with docker-compose.traffic-test.yml override.
set -e
. "$(dirname "$0")/common.sh"
OVERRIDE="${COMPOSE_OVERRIDE:-docker-compose.traffic-test.yml}"
echo "docker compose down ($OVERRIDE)..."
$COMPOSE -f "$COMPOSE_FILE" -f "$COMPOSE_DIR/$OVERRIDE" down --remove-orphans
