#!/bin/sh
# Phase 2 (kubectl container): adds the verified PUBLIC certificate to the Secret that holds the private key.
# kubectl patch reads the object first, which this ServiceAccount may not do (it may only patch that one Secret), so the
# merge patch is sent as a raw API request. The API answers a patch with the whole object, key included: that answer goes
# to a file that is deleted unread, and is never printed (only the status code and, on failure, the error status).
# Env: SECRET_NAME CERT_KEY NAMESPACE; optional KUBE_API, SA_DIR
set -eu
W=${WORK_DIR:-/work}
: "${SECRET_NAME:?}" "${CERT_KEY:?}" "${NAMESPACE:?}"
SA_DIR=${SA_DIR:-/var/run/secrets/kubernetes.io/serviceaccount}
API=${KUBE_API:-https://kubernetes.default.svc}
b64=$(base64 < "$W/cert.pem" | tr -d '\n')
printf '{"data":{"%s":"%s"}}' "$CERT_KEY" "$b64" > "$W/patch.json"
code=$(printf 'Authorization: Bearer %s\n' "$(cat "$SA_DIR/token")" | curl -sS -o "$W/patch.out" -w '%{http_code}' \
  --cacert "$SA_DIR/ca.crt" -X PATCH -H @- -H 'Content-Type: application/merge-patch+json' \
  --data-binary @"$W/patch.json" "$API/api/v1/namespaces/$NAMESPACE/secrets/$SECRET_NAME") || code=000
if [ "$code" = 200 ]; then
  rm -f "$W/patch.out"
  echo "certificate stored in Secret $SECRET_NAME, key $CERT_KEY"
  exit 0
fi
echo "Secret $SECRET_NAME could not be patched (HTTP $code)." >&2
# a failure answer is an error status, never the object
case "$code" in 4??|5??) head -c 600 "$W/patch.out" >&2 || true; echo >&2;; esac
rm -f "$W/patch.out"
[ "$code" = 404 ] && echo "The Secret does not exist: the request phase has not run in this namespace." >&2
exit 1
