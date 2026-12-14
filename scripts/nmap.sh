#!/usr/bin/env bash
# Scan open TCP ports on a host using nmap.
set -euo pipefail

CONNECT_TIMEOUT="${NMAP_SH_CONNECT_TIMEOUT:-2}"
HTTP_TIMEOUT="${NMAP_SH_HTTP_TIMEOUT:-4}"

usage() {
  cat <<'EOF'
Usage: nmap.sh [options] <host>

Show open TCP ports on the given IP address or hostname.

Options:
  -p PORTS    Port list (nmap syntax: 22,80,443 or 1-1024)
  -F          Fast scan (~100 most common ports)
  -6          Prefer IPv6 (-6 passed to nmap)ч
  -l          List only open ports: one line per port (PORT/tcp SERVICE)
  -q          Same as -l (alias)
  -w          After scan: probe HTTP/HTTPS on likely web ports (80, 443, 8080, …)
  -W          Probe HTTP/HTTPS on every open port (slow on CDN hosts)
  -h          This help

Environment:
  NMAP_OPTS                  Extra nmap arguments
  NMAP_SH_CONNECT_TIMEOUT    curl connect timeout seconds (default 2)
  NMAP_SH_HTTP_TIMEOUT       curl total timeout seconds (default 4)

Note:
  nmap "open" on CDN/anycast (151.101.x.x) often means TCP accept only, not a real service.
  Use -w to see where HTTP actually answers; use -p 80,443 to narrow the scan.

Examples:
  ./scripts/nmap.sh -l -w -p 80,443,8080 151.101.2.137
  ./scripts/nmap.sh -l -F 10.0.0.5
  ./scripts/nmap.sh -w -F 192.168.1.1
EOF
}

die() {
  echo "error: $*" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "'$1' not found. Install nmap (macOS: brew install nmap)."
}

looks_like_host() {
  local h="$1"
  [[ -n "$h" ]] || return 1
  [[ "$h" =~ ^[a-zA-Z0-9]([a-zA-Z0-9._-]*[a-zA-Z0-9])?$ ]] && return 0
  [[ "$h" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] && return 0
  [[ "$h" =~ ^[0-9a-fA-F:]+$ ]] && return 0
  return 1
}

parse_grepable_ports() {
  awk '
    /Host:/ && /Ports:/ {
      sub(/^.*Ports: /, "")
      n = split($0, ports, ", ")
      for (i = 1; i <= n; i++) {
        split(ports[i], f, "/")
        if (f[2] == "open") {
          svc = f[5]
          if (svc == "") svc = "-"
          printf "%s/%s\t%s\n", f[1], f[3], svc
        }
      }
    }
  '
}

# Should we try HTTP/HTTPS on this port? (nmap service guess is often wrong on CDN.)
is_likely_web_port() {
  local port="$1" svc="$2"
  case "$port" in
    80|443|591|800|8000|8008|8009|8080|8081|8088|8443|8888|9000|9443|3000|5000|7001|8180|8880|10443)
      return 0
      ;;
  esac
  case "$svc" in
    http|https|ssl|http-proxy|https-alt|http-alt|squid-http|ajp12|ajp13|rtsp|upnp|sun-answerbook|wsman|wsmans)
      return 0
      ;;
  esac
  [[ "$svc" == *http* ]] && return 0
  return 1
}

# Probe http and https; print one summary line to stdout.
probe_http() {
  local host="$1" port="$2"
  local scheme code server title

  for scheme in http https; do
    local -a curl_args=(
      -sS -o /dev/null
      -w "%{http_code}"
      --connect-timeout "$CONNECT_TIMEOUT"
      --max-time "$HTTP_TIMEOUT"
      -k
    )
    code="$(curl "${curl_args[@]}" "${scheme}://${host}:${port}" 2>/dev/null)" || code="000"
    if [[ "$code" != "000" && "$code" != "" ]]; then
      server="$(curl -sS -I --connect-timeout "$CONNECT_TIMEOUT" --max-time "$HTTP_TIMEOUT" -k \
        "${scheme}://${host}:${port}" 2>/dev/null | awk -F': ' 'tolower($1)=="server"{print $2; exit}' | tr -d '\r')"
      title="$(curl -sS --connect-timeout "$CONNECT_TIMEOUT" --max-time "$HTTP_TIMEOUT" -k \
        "${scheme}://${host}:${port}" 2>/dev/null | sed -n 's/.*<title[^>]*>\([^<]*\)<\/title>.*/\1/ip' | head -1 | tr -d '\r')"
      [[ -z "$server" ]] && server="-"
      [[ -z "$title" ]] && title="-"
      # Truncate long title
      if [[ ${#title} -gt 60 ]]; then
        title="${title:0:57}..."
      fi
      printf "%s %s  server=%s  title=%s\n" "$scheme" "$code" "$server" "$title"
      return 0
    fi
  done
  return 1
}

run_web_probes() {
  local host="$1" probe_all="$2"
  local port_proto service portnum probed=0 hits=0

  echo ""
  echo "# HTTP/HTTPS probe — where a web UI or API actually responds"
  echo "# (TCP open from nmap alone is not enough on CDN hosts)"
  printf "%-12s %-6s %s\n" "PORT" "LAYER" "DETAILS"
  printf "%-12s %-6s %s\n" "------------" "------" "-------"

  while IFS=$'\t' read -r port_proto service; do
    portnum="${port_proto%%/*}"
    if [[ "$probe_all" -eq 0 ]] && ! is_likely_web_port "$portnum" "$service"; then
      continue
    fi
    probed=$((probed + 1))
    if details="$(probe_http "$host" "$portnum")"; then
      hits=$((hits + 1))
      printf "%-12s %-6s %s\n" "${portnum}/tcp" "web" "$details"
    else
      printf "%-12s %-6s %s\n" "${portnum}/tcp" "-" "no HTTP response (TCP may still be open)"
    fi
  done <<<"$PORTS"

  echo "# probed: $probed, web response: $hits" >&2
  if [[ "$hits" -eq 0 && "$probed" -gt 0 ]]; then
    echo "# tip: try a hostname instead of IP, or -p 80,443 only" >&2
  fi
}

PORT_SPEC=""
FAST=0
IPV6=0
LIST_ONLY=0
WEB_PROBE=0
PROBE_ALL=0
TARGET=""

while getopts ":p:F6lqhwWh" opt; do
  case "$opt" in
    p) PORT_SPEC="$OPTARG" ;;
    F) FAST=1 ;;
    6) IPV6=1 ;;
    l | q) LIST_ONLY=1 ;;
    w) WEB_PROBE=1 ;;
    W)
      WEB_PROBE=1
      PROBE_ALL=1
      ;;
    h)
      usage
      exit 0
      ;;
    \?) die "unknown option: -$OPTARG (use -h for help)" ;;
    :) die "option -$OPTARG requires an argument" ;;
  esac
done
shift $((OPTIND - 1))

[[ $# -eq 1 ]] || {
  usage >&2
  die "exactly one host required"
}

TARGET="$1"
looks_like_host "$TARGET" || die "invalid host: $TARGET"

need_cmd nmap
need_cmd awk
if [[ "$WEB_PROBE" -eq 1 ]]; then
  need_cmd curl
fi

NMAP_ARGS=(-Pn -T4 --open)
if [[ -n "${NMAP_OPTS:-}" ]]; then
  # shellcheck disable=SC2206
  NMAP_ARGS+=(${NMAP_OPTS})
fi
[[ "$IPV6" -eq 1 ]] && NMAP_ARGS+=(-6)

if [[ -n "$PORT_SPEC" ]]; then
  NMAP_ARGS+=(-p "$PORT_SPEC")
elif [[ "$FAST" -eq 1 ]]; then
  NMAP_ARGS+=(-F)
else
  NMAP_ARGS+=(--top-ports 1000)
fi

TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

if ! nmap "${NMAP_ARGS[@]}" -oG - "$TARGET" >"$TMP" 2>/dev/null; then
  die "nmap failed for $TARGET"
fi

PORTS="$(parse_grepable_ports <"$TMP")"
if [[ -z "$PORTS" ]]; then
  if [[ "$LIST_ONLY" -eq 1 || "$WEB_PROBE" -eq 1 ]]; then
    die "no open TCP ports on $TARGET (or host unreachable)"
  fi
  echo "Target:  $TARGET"
  echo "Scan:    nmap ${NMAP_ARGS[*]}"
  echo "----------------------------------------"
  echo "No open TCP ports found (or host unreachable)."
  exit 0
fi

if [[ "$LIST_ONLY" -eq 1 ]]; then
  echo "$PORTS" | awk -F'\t' '{ printf "%-12s %s\n", $1, $2 }'
  count="$(echo "$PORTS" | wc -l | tr -d ' ')"
  echo "# $count TCP open (nmap) — not all are real services" >&2
  if [[ "$WEB_PROBE" -eq 1 ]]; then
    run_web_probes "$TARGET" "$PROBE_ALL"
  fi
  exit 0
fi

echo "Target:  $TARGET"
echo "Scan:    nmap ${NMAP_ARGS[*]}"
echo "----------------------------------------"
printf "%-14s %-8s %s\n" "PORT" "STATE" "SERVICE"
printf "%-14s %-8s %s\n" "--------------" "--------" "-------"
while IFS=$'\t' read -r port_proto service; do
  printf "%-14s %-8s %s\n" "$port_proto" "open" "$service"
done <<<"$PORTS"
echo "----------------------------------------"
count="$(echo "$PORTS" | wc -l | tr -d ' ')"
echo "Open ports: $count (TCP level)"
echo "Tip: -l compact list; -w checks which ports answer HTTP/HTTPS."

if [[ "$WEB_PROBE" -eq 1 ]]; then
  run_web_probes "$TARGET" "$PROBE_ALL"
fi
