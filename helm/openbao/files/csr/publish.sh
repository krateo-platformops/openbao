#!/bin/sh
# Phase 1, step 2 (kubectl container): stores the private key as the Secret and publishes the request in a ConfigMap.
# This ServiceAccount may only create Secrets (it cannot read, list or watch them), and the admission policy lets it
# create only the one named Secret. The Secret is created FIRST and never replaced: if it exists, a key may be in use,
# so nothing is touched. The key file is removed as soon as it is stored.
# Env: SECRET_NAME KEY_KEY CM_NAME KEY_TYPE NAMESPACE
set -eu
W=${WORK_DIR:-/work}
: "${SECRET_NAME:?}" "${KEY_KEY:?}" "${CM_NAME:?}" "${KEY_TYPE:?}" "${NAMESPACE:?}"
err="$W/create.err"
# The Secret goes through a pipe as a manifest and is created with `create -f`: its errors carry the API reason in brackets, for
# example "(AlreadyExists)", which is what is matched (not kubectl's own wording, which differs between commands and versions).
if kubectl create secret generic "$SECRET_NAME" -n "$NAMESPACE" --from-file="$KEY_KEY=$W/key.pem" --dry-run=client -o yaml \
    | kubectl create -n "$NAMESPACE" -f - >/dev/null 2>"$err"; then
  rm -f "$W/key.pem"
  kubectl create configmap "$CM_NAME" -n "$NAMESPACE" \
    --from-file=request.csr="$W/request.csr" \
    --from-literal=keyType="$KEY_TYPE" \
    --from-literal=publicKeySha256="$(cat "$W/pubkey.sha256")" \
    --dry-run=client -o yaml | kubectl apply -n "$NAMESPACE" -f - >/dev/null
  echo "Secret $SECRET_NAME holds the new private key (key $KEY_KEY); the certificate request is in ConfigMap $CM_NAME, key request.csr"
  exit 0
fi
if grep -q "(AlreadyExists)" "$err"; then
  rm -f "$W/key.pem"
  if kubectl get configmap "$CM_NAME" -n "$NAMESPACE" >/dev/null 2>&1; then
    echo "Secret $SECRET_NAME already exists: nothing was changed (a key that is in use is never replaced). Its request is in ConfigMap $CM_NAME."
    exit 0
  fi
  {
    echo "Secret $SECRET_NAME already exists but ConfigMap $CM_NAME (its request) is missing."
    echo "Nothing was changed. The request cannot be rebuilt from the Secret: this Job cannot read Secrets, by design."
    echo "To start over: make sure nothing uses that key, delete the Secret $SECRET_NAME, then run this phase again."
  } >&2
  exit 1
fi
cat "$err" >&2
rm -f "$W/key.pem"
exit 1
