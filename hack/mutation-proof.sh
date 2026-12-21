#!/bin/sh
# Mutation proof for the render-time rules of the seal profiles: for every rule below, a copy of the chart gets the
# rule's check disabled (one exact string replaced) and the unit-test suite that covers the rule MUST then fail.
# A rule whose mutation leaves its suite green is not tested. The unmutated copy must pass first (the control).
# Needs helm, the helm-unittest plugin and python3; no cluster.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
base=$("$here/hack/stamp.sh")
work=$(mktemp -d)
fail=0

# run SUITE-FILE CHART: exit status of helm unittest for one suite
suite() { helm unittest -f "tests/$1" "$2" </dev/null >/dev/null 2>&1; }

echo "== control: the unmutated chart passes every covering suite"
for s in kmip_refusals_test.yaml custom_refusals_test.yaml identity_test.yaml identity_backup_refusal_test.yaml networkpolicy_test.yaml kmip_test.yaml custom_test.yaml; do
  suite "$s" "$base" || { echo "FAIL control: $s"; exit 1; }
done
echo "ok"

n=0
# mutate NAME SUITE FILE OLD NEW
mutate() {
  name=$1; sfile=$2; file=$3; old=$4; new=$5
  n=$((n + 1))
  c="$work/m$n"; mkdir -p "$c"; cp -R "$base" "$c/openbao"
  OLD=$old NEW=$new python3 - "$c/openbao/$file" <<'PY' || { echo "FAIL $name: mutation did not apply exactly once"; fail=1; return 0; }
import os, sys
p = sys.argv[1]
s = open(p).read()
old, new = os.environ["OLD"], os.environ["NEW"]
if s.count(old) != 1:
    sys.exit(1)
open(p, "w").write(s.replace(old, new))
PY
  if suite "$sfile" "$c/openbao"; then echo "FAIL $name: suite $sfile still passes with the rule disabled"; fail=1; else echo "killed: $name"; fi
}

H=templates/_helpers.tpl
mutate "kmip: endpoint required"            kmip_refusals_test.yaml $H '{{- if not $u.endpoint -}}' '{{- if false -}}'
mutate "kmip: kmsKeyId required"            kmip_refusals_test.yaml $H '{{- if not $u.kmsKeyId -}}' '{{- if false -}}'
mutate "kmip: client Secret required"       kmip_refusals_test.yaml $H '{{- if not $u.clientSecretRef.name -}}' '{{- if false -}}'
mutate "kmip: cert and key names"           kmip_refusals_test.yaml $H '{{- if not (and $u.clientSecretRef.certKey $u.clientSecretRef.keyKey) -}}' '{{- if false -}}'
mutate "kmip: one CA source"                kmip_refusals_test.yaml $H '{{- if and $u.caSecretRef.name $u.caConfigMapRef.name -}}' '{{- if false -}}'
mutate "kmip: CA Secret needs a key"        kmip_refusals_test.yaml $H '{{- if and $u.caSecretRef.name (not $u.caSecretRef.key) -}}' '{{- if false -}}'
mutate "kmip: schema is closed"             kmip_refusals_test.yaml values.schema.json '"additionalProperties": false,
          "description": "Built-in KMIP seal' '"additionalProperties": true,
          "description": "Built-in KMIP seal'
mutate "custom: type required"              custom_refusals_test.yaml $H '{{- if not $u.type -}}' '{{- if false -}}'
mutate "custom: typed modes keep their rules" custom_refusals_test.yaml $H '(list "gcpckms" "awskms" "azurekeyvault" "pkcs11" "transit" "kmip" "shamir")' '(list "none")'
mutate "custom: plugin image xor command"   custom_refusals_test.yaml $H '{{- if and $u.plugin.image $u.plugin.command -}}' '{{- if false -}}'
mutate "custom: credential-like names"      custom_refusals_test.yaml $H '{{- if regexMatch (include "openbao.credentialLikeName" $) $k -}}' '{{- if false -}}'
mutate "custom: key material in a value"    custom_refusals_test.yaml $H '(?i)BEGIN [A-Z ]*PRIVATE KEY|' '(?i)NOMATCH|'
mutate "custom: setting set twice"          custom_refusals_test.yaml $H '{{- if hasKey $set .setting -}}' '{{- if false -}}'
mutate "custom: chart-owned env names"      custom_refusals_test.yaml $H '{{- if has .name $reserved -}}' '{{- if false -}}'
mutate "gcpckms: explicit identity"         identity_test.yaml $H '{{- if not (or $u.credentialsSecretRef.name $u.gcpServiceAccount $u.ambientIdentity) -}}' '{{- if false -}}'
mutate "awskms: explicit identity"          identity_test.yaml $H '{{- if not (or $u.credentialsSecretRef.name $u.roleArn $u.ambientIdentity) -}}' '{{- if false -}}'
mutate "azurekeyvault: explicit identity"   identity_test.yaml $H '{{- if not (or $u.clientSecretRef.name $u.clientId $u.ambientIdentity) -}}' '{{- if false -}}'
mutate "backup: explicit identity"          identity_backup_refusal_test.yaml $H '{{- if not (or $s3.credentialsSecretName .Values.backup.serviceAccountAnnotations $s3.ambientIdentity) -}}' '{{- if false -}}'
mutate "gcpckms: a credential counts"       identity_test.yaml $H '(or $u.credentialsSecretRef.name $u.gcpServiceAccount $u.ambientIdentity)' '(or $u.gcpServiceAccount $u.ambientIdentity)'
mutate "egress: policy type follows the switch" networkpolicy_test.yaml templates/networkpolicy.yaml 'policyTypes: [Ingress{{ if .Values.networkPolicy.egress.enabled }}, Egress{{ end }}]' 'policyTypes: [Ingress]'
mutate "egress: KMIP port from the endpoint" networkpolicy_test.yaml templates/networkpolicy.yaml '(regexFind ":[0-9]+$" .Values.unseal.kmip.endpoint)' '(regexFind ":5696$" .Values.unseal.kmip.endpoint)'
mutate "kmip: stanza carries the key id"    kmip_test.yaml templates/_unseal.tpl '  kms_key_id  = {{ $u.kmsKeyId | quote }}' '  kms_key_id  = "0"'
mutate "kmip: client key is a mounted file" kmip_test.yaml templates/_unseal.tpl '  client_key  = "/openbao/unseal/kmip/client/{{ $u.clientSecretRef.keyKey }}"' '  client_key  = "/openbao/unseal/kmip/client/none"'

# the expiry check itself: disabling the threshold, or reading the wrong value, must fail hack/test-certcheck.sh
control_lib="$here/helm/openbao/files/kmip-cert.sh"
sh "$here/hack/test-certcheck.sh" >/dev/null 2>&1 || { echo "FAIL control: test-certcheck.sh"; exit 1; }
cert_mutate() {
  m="$work/cert-$1.sh"
  OLD=$2 NEW=$3 python3 - "$control_lib" "$m" <<'PY' || { echo "FAIL $1: mutation did not apply exactly once"; fail=1; return 0; }
import os, sys
s = open(sys.argv[1]).read()
old, new = os.environ["OLD"], os.environ["NEW"]
if s.count(old) != 1:
    sys.exit(1)
open(sys.argv[2], "w").write(s.replace(old, new))
PY
  if KMIP_CERT_LIB="$m" sh "$here/hack/test-certcheck.sh" >/dev/null 2>&1; then echo "FAIL $1: test-certcheck.sh still passes"; fail=1; else echo "killed: $1"; fi
}
cert_mutate "cert: warning threshold" '[ "$CERT_DAYS_LEFT" -lt "$1" ]' '[ "$CERT_DAYS_LEFT" -lt 0 ]'
cert_mutate "cert: the date is named" 'expires at $CERT_NOT_AFTER (' 'expires at soon ('
cert_mutate "cert: unreadable is a failure" 'could not be read (expiry unknown)' 'could not be read (expiry unknown)"; return 0; echo "'
mutate "cert: status job mounts the certificate only" kmip_test.yaml templates/status-cronjob.yaml 'items: [{key: {{ .Values.unseal.kmip.clientSecretRef.certKey | quote }}, path:' 'items: [{key: {{ .Values.unseal.kmip.clientSecretRef.keyKey | quote }}, path:'

rm -rf "$work"
[ "$fail" -eq 0 ] && echo "every rule is killed by its mutation" || { echo "SOME RULE IS NOT PROVEN"; exit 1; }
