#!/bin/sh
# Writes the worker's vars from the environment, then serves it with
# wrangler dev. Storage is local to the container and dies with it.
set -eu
cd /worker
PASSWORD_HASH=$(node -e 'console.log(require("bcryptjs").hashSync(process.argv[1], 10))' "$PDS_PASSWORD")
{
  for k in DID HANDLE PDS_HOSTNAME AUTH_TOKEN SIGNING_KEY SIGNING_KEY_PUBLIC JWT_SECRET SPACES_ENABLED SPACES_KEM_KEY SPACES_KEM_KEY_PUBLIC RELAYS INITIAL_ACTIVE; do
    eval "v=\${$k:-}"
    [ -n "$v" ] && printf '%s=%s\n' "$k" "$v"
  done
  printf 'PASSWORD_HASH=%s\n' "$PASSWORD_HASH"
} > .dev.vars
exec npx wrangler dev --ip 0.0.0.0 --port 3000 --persist-to /data --show-interactive-dev-session=false --log-level "${WRANGLER_LOG:-info}"
