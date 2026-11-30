#!/bin/sh
# Wait for Caddy's internal root CA, add it to the system trust store, then
# exec the given command. Needs root: Caddy's pki/ tree is mode 0700.
# Debian images rebuild the store with update-ca-certificates. Distroless
# images (ZDS from e487aca6) have no such tool, so the CA is appended to the
# bundle their TLS client reads.
set -e
CA_CERT=/caddy-data/caddy/pki/authorities/local/root.crt
while [ ! -f "$CA_CERT" ]; do sleep 0.5; done
if command -v update-ca-certificates >/dev/null 2>&1; then
  cp "$CA_CERT" /usr/local/share/ca-certificates/caddy-local.crt
  update-ca-certificates >/dev/null 2>&1
else
  BUNDLE="${SSL_CERT_FILE:-/etc/ssl/certs/ca-certificates.crt}"
  grep -qF "$(sed -n 2p "$CA_CERT")" "$BUNDLE" 2>/dev/null || cat "$CA_CERT" >> "$BUNDLE"
fi
exec "$@"
