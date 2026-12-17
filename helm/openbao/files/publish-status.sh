#!/bin/sh
# Turns /out/status.env (written by status.sh) into the status ConfigMap.
set -eu
: "${CM_NAME:?}" "${NS:?}" "${KMS_MODE:?}"
case "$KMS_MODE" in
  disabled) kms=disabled ;;
  external) kms=unmanaged ;;   # static pods on the control plane are not observable from here
  daemonset)
    r=$(kubectl get daemonset "$KMS_DS" -n "$NS" -o jsonpath='{.status.numberReady}/{.status.desiredNumberScheduled}' 2>/dev/null || echo "0/0")
    if [ "${r%/*}" = "${r#*/}" ] && [ "${r%/*}" != "0" ]; then kms=true; else kms=false; fi ;;
esac
echo "kmsPluginReady=$kms" >> /out/status.env
kubectl create configmap "$CM_NAME" -n "$NS" --from-env-file=/out/status.env --dry-run=client -o yaml \
  | kubectl label --local -f - app.kubernetes.io/name=openbao app.kubernetes.io/component=status -o yaml \
  | kubectl apply -f -
