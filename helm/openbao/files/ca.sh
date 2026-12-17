#!/bin/sh
# Publishes the issuer's CA certificate (public) as a ConfigMap into every namespace that hosts a consumer.
set -eu
: "${CM_NAME:?}" "${NAMESPACES:?}"
[ -s /ca/ca.crt ] || { echo "ca: /ca/ca.crt is empty (does the issuer put ca.crt in the secret?)" >&2; exit 1; }
for ns in $NAMESPACES; do
  kubectl create configmap "$CM_NAME" -n "$ns" --from-file=ca.crt=/ca/ca.crt --dry-run=client -o yaml \
    | kubectl label --local -f - app.kubernetes.io/name=openbao app.kubernetes.io/component=ca -o yaml \
    | kubectl apply -n "$ns" -f -
  echo "ca: published $CM_NAME to $ns"
done
