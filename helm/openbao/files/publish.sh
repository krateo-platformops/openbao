#!/bin/sh
# Runs next to init.sh in the same pod. Publishes the PGP encrypted init output as a ConfigMap, the moment it
# exists. It never sees a token or a plaintext share: it only moves a file that is already ciphertext.
set -eu
: "${CM_NAME:?}" "${NS:?}"
kubectl auth can-i create configmaps -n "$NS" >/dev/null || { echo "publisher: cannot create ConfigMaps in $NS" >&2; exit 1; }
touch /out/ready
_t=0
while :; do
  if [ -f /out/init-output.json ] && [ ! -f /out/published ]; then
    name="$CM_NAME"
    # never overwrite an earlier init output
    if kubectl get configmap "$name" -n "$NS" >/dev/null 2>&1; then name="$CM_NAME-$(date -u +%Y%m%d%H%M%S)"; fi
    kubectl create configmap "$name" -n "$NS" --from-file=init-output.json=/out/init-output.json
    kubectl label configmap "$name" -n "$NS" app.kubernetes.io/name=openbao app.kubernetes.io/component=init-output --overwrite
    kubectl annotate configmap "$name" -n "$NS" --overwrite \
      openbao.krateo.io/contents="PGP encrypted shares only; decrypt with the private keys matching init.pgpPublicKeys"
    echo "publisher: wrote ConfigMap $name"
    touch /out/published
  fi
  [ -f /out/done ] && exit 0
  _t=$((_t+1)); [ "$_t" -gt 3000 ] && { echo "publisher: timed out" >&2; exit 1; }
  sleep 1
done
