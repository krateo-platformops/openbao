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
# mode kmip: when the client certificate expires. Only the certificate file is mounted here, never the key.
verdict=0
if [ -n "${KMIP_CERT_FILE:-}" ]; then
  # shellcheck disable=SC1091,SC2154  # CERT_* are set by kmip_cert_report from the sourced file
  . /scripts/kmip-cert.sh
  kmip_cert_report "$KMIP_CERT_FILE" || true
  echo "kmipClientCertNotAfter=$CERT_NOT_AFTER" >> /out/status.env
  echo "kmipClientCertDaysLeft=$CERT_DAYS_LEFT" >> /out/status.env
  kmip_cert_verdict "${KMIP_WARN_DAYS:?}" > /out/kmip-verdict || verdict=1
fi
kubectl create configmap "$CM_NAME" -n "$NS" --from-env-file=/out/status.env --dry-run=client -o yaml \
  | kubectl label --local -f - app.kubernetes.io/name=openbao app.kubernetes.io/component=status -o yaml \
  | kubectl apply -f -
# fail the Job (never the cluster: the servers are not touched) once the status is written
if [ "$verdict" -ne 0 ]; then cat /out/kmip-verdict >&2; exit 1; fi
