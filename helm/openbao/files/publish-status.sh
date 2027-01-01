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
  kmip_cert_line "${KMIP_WARN_DAYS:?}"
  kmip_cert_verdict "$KMIP_WARN_DAYS" > /out/kmip-verdict || verdict=1
fi
# the second administration sign-in pins the cluster's ServiceAccount signing public keys: say when they no longer match
pin=off
if [ "${JWT_PINNED:-false}" = true ]; then
  pin=unknown
  b64u_hex() { v=$(printf '%s' "$1" | tr -- '-_' '+/'); case $(( ${#v} % 4 )) in 2) v="$v==";; 3) v="$v=";; esac; printf '%s' "$v" | base64 -d | od -An -v -tx1 | tr -d ' \n'; }
  if [ -s /out/jwt-config.json ] && jwks=$(kubectl get --raw /openid/v1/jwks 2>/dev/null) && [ -n "$jwks" ]; then
    : > /out/pinned.hex
    jq -r '.data.jwt_validation_pubkeys[]?' /out/jwt-config.json | awk '/-----BEGIN/{if(f)print f; f=""; next} /-----END/{next} {f=f $0} END{if(f)print f}' | while read -r b; do printf '%s' "$b" | base64 -d | od -An -v -tx1 | tr -d ' \n'; echo; done > /out/pinned.hex 2>/dev/null || true
    pin=ok
    for k in $(printf '%s' "$jwks" | jq -r '.keys[] | if .kty == "RSA" then .n elif .kty == "EC" then (.x + "|" + .y) else "" end'); do
      [ -n "$k" ] || continue
      case "$k" in *"|"*) id="$(b64u_hex "${k%%|*}")$(b64u_hex "${k#*|}")";; *) id=$(b64u_hex "$k");; esac
      [ -n "$id" ] && grep -q "$id" /out/pinned.hex || pin=differs
    done
  fi
fi
[ "$pin" = off ] || echo "adminSignInKeyPinned=$pin" >> /out/status.env
if [ "$pin" = differs ]; then
  echo "the public keys pinned for the administration sign-in (auth/jwt/config) do not contain every key the cluster signs ServiceAccount tokens with: update them with the administration role (see the README)" > /out/pin-verdict
  verdict=1
fi
kubectl create configmap "$CM_NAME" -n "$NS" --from-env-file=/out/status.env --dry-run=client -o yaml \
  | kubectl label --local -f - app.kubernetes.io/name=openbao app.kubernetes.io/component=status -o yaml \
  | kubectl apply -f -
# fail the Job (never the cluster: the servers are not touched) once the status is written
if [ "$verdict" -ne 0 ]; then cat /out/kmip-verdict /out/pin-verdict >&2 2>/dev/null; exit 1; fi
