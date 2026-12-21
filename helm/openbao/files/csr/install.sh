#!/bin/sh
# Phase 2 (kubectl container): adds the verified PUBLIC certificate to the Secret that holds the private key.
# patch needs no read of the Secret; the ServiceAccount may only patch that one Secret.
# Env: SECRET_NAME CERT_KEY NAMESPACE
set -eu
W=${WORK_DIR:-/work}
: "${SECRET_NAME:?}" "${CERT_KEY:?}" "${NAMESPACE:?}"
b64=$(base64 < "$W/cert.pem" | tr -d '\n')
if ! kubectl patch secret "$SECRET_NAME" -n "$NAMESPACE" --type merge -p "{\"data\":{\"$CERT_KEY\":\"$b64\"}}" >/dev/null 2>"$W/patch.err"; then
  cat "$W/patch.err" >&2
  echo "Secret $SECRET_NAME could not be patched. If it does not exist, the request phase has not run in this namespace." >&2
  exit 1
fi
echo "certificate stored in Secret $SECRET_NAME, key $CERT_KEY"
