#!/usr/bin/env bash
# Checks that the live site serves this build. Usage:
# site/scripts/smoke-check.sh BASE_URL [SECONDS]
#
# wisp.place answers every path with 503 "Site is updating" for a minute or
# so after a deploy, and when a download fails it keeps the last build live
# until a retry hours later. So the checks are retried every 15 seconds for
# up to SECONDS (default 300), and with BUILD_ID set, / must name it in its
# hv-build meta tag.
set -uo pipefail

base="${1:?usage: smoke-check.sh BASE_URL [SECONDS]}"
base="${base%/}"
limit="${2:-300}"

# Each check is "path|text the page must contain", after redirects, with a 200.
checks=(
  "/|<title>Spaces conformance, by HappyProto</title>"
  "/spec/|<title>Spec coverage · Spaces conformance</title>"
  "/about/|<title>About · Spaces conformance</title>"
)
if [ -n "${BUILD_ID:-}" ]; then
  checks+=("/|<meta name=\"hv-build\" content=\"$BUILD_ID\">")
fi

updating=0
stale=0

run_checks() {
  local failed=0 entry path expected body status live
  updating=0
  stale=0
  for entry in "${checks[@]}"; do
    path="${entry%%|*}"
    expected="${entry#*|}"
    body=$(mktemp)
    status=$(curl -sS -L --max-redirs 3 -H 'Cache-Control: no-cache' -o "$body" -w '%{http_code}' --max-time 15 "$base$path" 2>&1 || true)
    if [ "$status" = "503" ] || grep -qF 'Site is updating' "$body"; then
      echo "  wait $path: wisp is still updating the site (HTTP $status)"
      updating=1
      failed=1
    elif [ "$status" = "200" ] && grep -qF -- "$expected" "$body"; then
      echo "  ok   $path -> 200"
    elif [ "$status" = "200" ] && [[ "$expected" == '<meta name="hv-build"'* ]]; then
      live=$(grep -o '<meta name="hv-build" content="[^"]*"' "$body" | sed 's/.*content="//; s/"$//' || true)
      echo "  wait $path: serves build ${live:-(none)}, not $BUILD_ID"
      stale=1
      failed=1
    elif [ "$status" = "200" ]; then
      echo "  FAIL $path: 200, but the page doesn't contain \"$expected\""
      failed=1
    else
      echo "  FAIL $path: HTTP $status"
      failed=1
    fi
    rm -f "$body"
  done
  return $failed
}

attempt=0
while true; do
  attempt=$((attempt + 1))
  echo "Attempt $attempt at ${SECONDS}s against $base"
  if run_checks; then
    exit 0
  fi
  [ $((SECONDS + 15)) -le "$limit" ] || break
  sleep 15
done

if [ "$stale" = 1 ]; then
  echo "::error::wisp is still serving the previous build at $base after ${SECONDS}s (expected hv-build $BUILD_ID)"
elif [ "$updating" = 1 ]; then
  echo "::error::$base still says the site is updating after ${SECONDS}s"
else
  echo "::error::$base failed the smoke check after ${SECONDS}s"
fi
exit 1
