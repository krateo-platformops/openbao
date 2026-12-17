#!/bin/sh
# helm test. ROLE_KIND=consumer: must sign and verify through the probe key and must be refused elsewhere.
# ROLE_KIND=outsider: a ServiceAccount that is NOT a consumer must be refused (the planted control: if it
# is let in, the probe fails).
set -eu
. /scripts/common.sh
: "${BAO_ADDR:?}" "${ROLE_KIND:?}" "${KEY:?}"
export BAO_CACERT=/openbao/tls/ca.crt
role=consumer-conformance-probe
if [ "$ROLE_KIND" = outsider ]; then
  if t=$(k8s_login "$role" 2>/dev/null); then
    BAO_TOKEN="$t" bao token revoke -self >/dev/null 2>&1 || true
    log "FAIL: a ServiceAccount that is not a consumer obtained a token"; exit 1
  fi
  log "PASS: the non-consumer ServiceAccount was refused at login"
  exit 0
fi
t=$(k8s_login "$role") || { log "FAIL: the consumer could not log in"; exit 1; }
export BAO_TOKEN="$t"; unset t
trap 'bao token revoke -self >/dev/null 2>&1 || true' EXIT
msg=$(printf 'conformance-probe' | base64)
sig=$(bao write -field=signature "transit/sign/$KEY" input="$msg")
[ "$(bao write -field=valid "transit/verify/$KEY" input="$msg" signature="$sig")" = true ] || { log "FAIL: a good signature did not verify"; exit 1; }
bad=$(printf 'tampered' | base64)
[ "$(bao write -field=valid "transit/verify/$KEY" input="$bad" signature="$sig")" = false ] || { log "FAIL: a tampered message verified"; exit 1; }
log "PASS: sign and verify round trip, tampered message rejected"
if bao write -field=signature "transit/sign/${KEY}-not-granted" input="$msg" >/dev/null 2>&1; then
  log "FAIL: the consumer signed with a key outside its policy"; exit 1
fi
log "PASS: signing outside the granted keys is refused"
if bao read "sys/policies/acl" >/dev/null 2>&1; then log "FAIL: the consumer can read policies"; exit 1; fi
log "PASS: no access to sys paths"
