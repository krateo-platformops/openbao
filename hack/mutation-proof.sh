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
for s in signing_keys_test.yaml kmip_refusals_test.yaml custom_refusals_test.yaml identity_test.yaml identity_backup_refusal_test.yaml networkpolicy_test.yaml kmip_test.yaml custom_test.yaml kmip_csr_test.yaml kmip_csr_refusals_test.yaml jobs_test.yaml ha_test.yaml selfinit_statefulset_test.yaml selfinit_csr_test.yaml alerts_test.yaml last_backup_test.yaml keep_store_test.yaml; do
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
mutate "kmip: client Secret required"       kmip_refusals_test.yaml $H '{{- if not $u.clientSecretRef.name -}}{{ fail "unseal.kmip.clientSecretRef.name is required' '{{- if false -}}{{ fail "unseal.kmip.clientSecretRef.name is required'
mutate "kmip: cert and key names"           kmip_refusals_test.yaml $H '{{- if not (and $u.clientSecretRef.certKey $u.clientSecretRef.keyKey) -}}{{ fail "unseal.kmip.clientSecretRef.certKey' '{{- if false -}}{{ fail "unseal.kmip.clientSecretRef.certKey'
mutate "kmip: one CA source"                kmip_refusals_test.yaml $H '{{- if and $u.caSecretRef.name $u.caConfigMapRef.name -}}' '{{- if false -}}'
mutate "kmip: CA Secret needs a key"        kmip_refusals_test.yaml $H '{{- if and $u.caSecretRef.name (not $u.caSecretRef.key) -}}' '{{- if false -}}'
mutate "kmip: schema is closed"             kmip_refusals_test.yaml values.schema.json '"additionalProperties": false,
          "description": "Built-in KMIP seal' '"additionalProperties": true,
          "description": "Built-in KMIP seal'
mutate "custom: type required"              custom_refusals_test.yaml $H '{{- if not $u.type -}}' '{{- if false -}}'
mutate "custom: typed modes keep their rules" custom_refusals_test.yaml $H '(list "gcpckms" "awskms" "azurekeyvault" "pkcs11" "transit" "kmip" "shamir")' '(list "none")'
mutate "custom: plugin image xor command"   custom_refusals_test.yaml $H '{{- if and $u.plugin.image $u.plugin.command -}}' '{{- if false -}}'
mutate "custom: secretFiles prefix is rendered" custom_test.yaml templates/_unseal.tpl '"{{ default "" $f.prefix }}/openbao/unseal/custom' '"/openbao/unseal/custom'
mutate "custom: credential-like names"      custom_refusals_test.yaml $H '{{- if regexMatch (include "openbao.credentialLikeName" $) $k -}}' '{{- if false -}}'
mutate "custom: key material in a value"    custom_refusals_test.yaml $H '(?i)BEGIN [A-Z ]*PRIVATE KEY|' '(?i)NOMATCH|'
mutate "custom: setting set twice"          custom_refusals_test.yaml $H '{{- if hasKey $set .setting -}}' '{{- if false -}}'
mutate "custom: chart-owned env names"      custom_refusals_test.yaml $H '{{- if has .name $reserved -}}' '{{- if false -}}'
mutate "gcpckms: explicit identity"         identity_test.yaml $H '{{- if not (or $u.credentialsSecretRef.name $u.gcpServiceAccount $u.ambientIdentity) -}}' '{{- if false -}}'
mutate "awskms: explicit identity"          identity_test.yaml $H '{{- if not (or $u.credentialsSecretRef.name $u.roleArn $u.ambientIdentity) -}}' '{{- if false -}}'
mutate "azurekeyvault: explicit identity"   identity_test.yaml $H '{{- if not (or $u.clientSecretRef.name $u.clientId $u.ambientIdentity) -}}' '{{- if false -}}'
mutate "backup: explicit identity"          identity_backup_refusal_test.yaml $H '{{- if not (or $s3.credentialsSecretName $s3.login.enabled .Values.backup.serviceAccountAnnotations $s3.ambientIdentity) -}}' '{{- if false -}}'
mutate "gcpckms: a credential counts"       identity_test.yaml $H '(or $u.credentialsSecretRef.name $u.gcpServiceAccount $u.ambientIdentity)' '(or $u.gcpServiceAccount $u.ambientIdentity)'
mutate "egress: policy type follows the switch" networkpolicy_test.yaml templates/networkpolicy.yaml 'policyTypes: [Ingress{{ if .Values.networkPolicy.egress.enabled }}, Egress{{ end }}]' 'policyTypes: [Ingress]'
mutate "egress: KMIP port from the endpoint" networkpolicy_test.yaml templates/networkpolicy.yaml '(regexFind ":[0-9]+$" .Values.unseal.kmip.endpoint)' '(regexFind ":5696$" .Values.unseal.kmip.endpoint)'
mutate "break glass: generate-root is off by default" signing_keys_test.yaml templates/configmap.yaml '{{- if .Values.listener.unauthedGenerateRoot }}' '{{- if true }}'
mutate "schema: the global values are taken" schema_test.yaml values.schema.json '    "global": {' '    "globals": {'
mutate "schema: closed next to the global values" schema_test.yaml values.schema.json '  "title": "openbao chart values",
  "type": "object",
  "additionalProperties": false,' '  "title": "openbao chart values",
  "type": "object",'
mutate "consumer podLabels: dropped from the rule" signing_keys_test.yaml templates/networkpolicy.yaml '{{- if and .ns .podLabels }}' '{{- if false }}'
mutate "consumer podLabels: labelled namespace stays closed" signing_keys_test.yaml templates/networkpolicy.yaml '{{- if and .ns (not .podLabels) }}' '{{- if .ns }}'
mutate "consumer podLabels: mixed namespace refused" signing_keys_test.yaml $H '{{- if hasKey $unl $ns -}}' '{{- if false -}}'
mutate "audience: back on the chart's own roles" signing_keys_test.yaml files/init.sh 'token_policies="$r" token_ttl="$TOKEN_TTL" token_max_ttl=30m' 'token_policies="$r" token_ttl="$TOKEN_TTL" token_max_ttl=30m $AUD'
mutate "audience: the probe has a token for it" jobs_test.yaml templates/tests/conformance.yaml 'audience: {{ . | quote }}' 'audience: "another"'
mutate "audience: the probe uses that token" jobs_test.yaml templates/tests/conformance.yaml 'mountPath: /var/run/secrets/kubernetes.io/serviceaccount' 'mountPath: /var/run/secrets/unused'
mutate "audience: none set, no such token" jobs_test.yaml templates/tests/conformance.yaml '{{- with $.Values.auth.kubernetes.audience }}' '{{- with $.Values.auth.kubernetes.audience | default "x" }}'
mutate "signing keys: ecdsa accepted for sign and verify" signing_keys_test.yaml $H '(list "ed25519" "ecdsa-p256" "ecdsa-p384")' '(list "ed25519")'
mutate "egress api: a mode is required" networkpolicy_refusals_test.yaml templates/_helpers.tpl '{{- if not $a.mode -}}' '{{- if and false (not $a.mode) -}}'
mutate "egress api: address needs cidrs" networkpolicy_refusals_test.yaml templates/_helpers.tpl '{{- if not $a.cidrs -}}' '{{- if and false (not $a.cidrs) -}}'
mutate "egress api: address defaults to 443" networkpolicy_test.yaml templates/_helpers.tpl '$a.ports | default (list 443)' '$a.ports | default (list 80)'
mutate "egress api: port needs ports" networkpolicy_refusals_test.yaml templates/_helpers.tpl '{{- if not $a.ports -}}' '{{- if and false (not $a.ports) -}}'
mutate "egress api: port refuses 443" networkpolicy_refusals_test.yaml templates/_helpers.tpl '{{- if has "443" ($a.ports | toStrings) -}}' '{{- if and false (has "443" ($a.ports | toStrings)) -}}'
mutate "egress api: port refuses cidrs" networkpolicy_refusals_test.yaml templates/_helpers.tpl '{{- if $a.cidrs -}}' '{{- if and false $a.cidrs -}}'
mutate "egress extra: no destination refuses 443" networkpolicy_refusals_test.yaml templates/networkpolicy.yaml '{{- if has "443" (.ports | toStrings) }}' '{{- if and false (has "443" (.ports | toStrings)) }}'
mutate "kmip: stanza carries the key id"    kmip_test.yaml templates/_unseal.tpl '  kms_key_id  = {{ $u.kmsKeyId | quote }}' '  kms_key_id  = "0"'
mutate "kmip: client key is a mounted file" kmip_test.yaml templates/_unseal.tpl '  client_key  = "/openbao/unseal/kmip/client/{{ $u.clientSecretRef.keyKey }}"' '  client_key  = "/openbao/unseal/kmip/client/none"'

# unseal.kmip.csr: the two phases, the RBAC, the admission policy, the pinned image, the memory volume
CR=kmip_csr_refusals_test.yaml; CT=kmip_csr_test.yaml
mutate "csr: needs mode kmip"                $CR $H '{{- if ne .Values.unseal.mode "kmip" -}}' '{{- if false -}}'
mutate "csr: Secret name required"           $CR $H '{{- if not $u.clientSecretRef.name -}}{{ fail "unseal.kmip.csr.enabled' '{{- if false -}}{{ fail "unseal.kmip.csr.enabled'
mutate "csr: Secret name must be a name"     $CR $H '{{- if not (regexMatch "^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$" $u.clientSecretRef.name) -}}' '{{- if false -}}'
mutate "csr: certKey and keyKey are named" $CR $H '{{- if not (and $u.clientSecretRef.certKey $u.clientSecretRef.keyKey) -}}{{ fail "unseal.kmip.csr.enabled: ' '{{- if false -}}{{ fail "unseal.kmip.csr.enabled: '
mutate "csr: certKey and keyKey differ"      $CR $H '{{- if eq $u.clientSecretRef.certKey $u.clientSecretRef.keyKey -}}' '{{- if false -}}'
mutate "csr: certificate needs the flow on"  $CR $H '{{- if and $c.certificate (not $c.enabled) -}}' '{{- if false -}}'
mutate "csr: a private key is refused"       $CR $H '{{- if regexMatch "PRIVATE KEY" $c.certificate -}}' '{{- if regexMatch "NOMATCH" $c.certificate -}}'
mutate "csr: the value must be a certificate" $CR $H '{{- if not (regexMatch "-----BEGIN CERTIFICATE-----" $c.certificate) -}}' '{{- if false -}}'
mutate "csr: schema is closed"               $CR values.schema.json '"additionalProperties": false,
              "description": "Two phase request' '"additionalProperties": true,
              "description": "Two phase request'
mutate "csr: subject cannot inject fields"   $CR values.schema.json '"commonName": {
                      "type": "string",
                      "pattern": "^[A-Za-z0-9._ -]{0,64}$"' '"commonName": {
                      "type": "string",
                      "pattern": ".*"'
mutate "csr: phase 1 renders only the request" $CT $H '{{- if and (eq .Values.unseal.mode "kmip") .Values.unseal.kmip.csr.enabled (not .Values.unseal.kmip.csr.certificate) -}}true' '{{- if false -}}true'
mutate "csr: phase 2 installs the hook"      $CT $H '{{- if and (eq .Values.unseal.mode "kmip") .Values.unseal.kmip.csr.enabled .Values.unseal.kmip.csr.certificate -}}true' '{{- if false -}}true'
mutate "csr: Secret name is the one source"  $CT $H '{{- printf "%s-csr" .Values.unseal.kmip.clientSecretRef.name -}}' '{{- printf "%s-csr" "fixed" -}}'
mutate "csr: Job may not read Secrets"       $CT templates/csr-request.yaml '    resources: [secrets]
    verbs: [create]' '    resources: [secrets]
    verbs: [create, get]'
mutate "csr: ConfigMap rights name one object" $CT templates/csr-request.yaml '    resourceNames: [{{ $cm | quote }}]
' ''
mutate "csr: key lives in memory only"       $CT templates/csr-request.yaml 'emptyDir: {medium: Memory, sizeLimit: 1Mi}' 'emptyDir: {sizeLimit: 1Mi}'
mutate "csr: policy allows one Secret name"  $CT $H "\"request.resource.resource != 'secrets' || object.metadata.name == '%s'\"" "\"request.resource.resource != 'secrets' || true || '%s' == ''\""
mutate "csr: policy allows one ConfigMap name" $CT $H "\"request.resource.resource != 'configmaps' || object.metadata.name == '%s'\"" "\"request.resource.resource != 'configmaps' || true || '%s' == ''\""
mutate "csr: policy matches the ServiceAccount" $CT $H '"request.userInfo.username in [%s]"' '"true || request.userInfo.username in [%s]"'
mutate "csr: policy denies"                  $CT $H 'validationActions: ["Deny"]' 'validationActions: ["Audit"]'
mutate "csr: image is pinned by digest"      $CT values.yaml '  digest: "sha256:72ac6c059a033219aa3360ed623af5f77e875f03e8ed652c6a122b40c940e272"' '  digest: ""'
mutate "csr: the check runs before install"  $CT templates/csr-install.yaml 'helm.sh/hook: pre-install,pre-upgrade' 'helm.sh/hook: post-install,post-upgrade'
mutate "csr: the check job has no API token" $CT templates/csr-install.yaml 'automountServiceAccountToken: false' 'automountServiceAccountToken: true'
mutate "csr: the certificate is in its ConfigMap" $CT templates/csr-install.yaml '{{- $u.csr.certificate | trim | nindent 4 }}' '{{- "x" | nindent 4 }}'
mutate "csr: pods mount the certificate from the ConfigMap" $CT templates/_unseal.tpl '- configMap: {name: {{ include "openbao.csrCertConfigMap" . | quote }}' '- configMap: {name: "wrong"'
mutate "csr: the key stays in the Secret"    $CT templates/_unseal.tpl '- secret: {name: {{ $u.clientSecretRef.name | quote }}, items: [{key: {{ $u.clientSecretRef.keyKey | quote }}' '- secret: {name: {{ $u.clientSecretRef.name | quote }}, items: [{key: "wrong"'
mutate "csr: a new certificate restarts the pods" $CT templates/statefulset.yaml 'checksum/kmip-client-cert: {{ .Values.unseal.kmip.csr.certificate | trim | sha256sum }}' 'checksum/kmip-client-cert: constant'
mutate "csr: the status job reads the ConfigMap" $CT templates/status-cronjob.yaml '{{- if include "openbao.csrInstall" . }}
              configMap:' '{{- if false }}
              configMap:'
mutate "csr: a long policy name is cut"      $CR $H 'trunc 38' 'trunc 380'
mutate "csr: the policy has the shared name" $CR templates/csr-request.yaml '(list . (include "openbao.sharedName" (list . "kmip-csr")) (list $sa) $secret $cm)' '(list . (printf "%s-%s-kmip-csr" $fn $ns) (list $sa) $secret $cm)'

# ready means open, and what depends on it
mutate "ready: a sealed server is not"       ha_test.yaml templates/statefulset.yaml 'sealedcode=503&uninitcode=200' 'sealedcode=200&uninitcode=200'
mutate "ready: one not initialised yet is"   ha_test.yaml templates/statefulset.yaml 'sealedcode=503&uninitcode=200' 'sealedcode=503&uninitcode=503'
mutate "alive: a sealed server is"           ha_test.yaml templates/statefulset.yaml 'livenessProbe:
            httpGet: {path: "/v1/sys/health?standbyok=true&sealedcode=200' 'livenessProbe:
            httpGet: {path: "/v1/sys/health?standbyok=true&sealedcode=503'
mutate "started: a sealed server is"         selfinit_statefulset_test.yaml templates/statefulset.yaml 'startupProbe:
            httpGet: {path: "/v1/sys/health?standbyok=true&sealedcode=200' 'startupProbe:
            httpGet: {path: "/v1/sys/health?standbyok=true&sealedcode=503'
mutate "ready: a sealed server keeps its name" ha_test.yaml templates/services.yaml 'publishNotReadyAddresses: true' 'publishNotReadyAddresses: false'
mutate "budget: a sealed server may be evicted" ha_test.yaml templates/pdb.yaml 'unhealthyPodEvictionPolicy: AlwaysAllow' 'unhealthyPodEvictionPolicy: IfHealthyBudget'
mutate "selfInit and csr: phase 1 writes no mark" selfinit_csr_test.yaml templates/mark-job.yaml '{{- if not (include "openbao.csrOnly" .) }}' '{{- if true }}'

# the last backup, and the rule that keeps the store
K=keep_store_test.yaml; KT=templates/keep-store.yaml; LB=last_backup_test.yaml
mutate "backup: an unreadable time is too old" alerts_test.yaml templates/alerts.yaml "'last_backup'))), toDateTime(0)) <" "'last_backup'))), now()) <"
mutate "backup: never counts from the CronJob" alerts_test.yaml templates/alerts.yaml "= 'never', 'backup_cronjob_created'" "= 'never', 'last_backup'"
mutate "backup: the age is the value's"      alerts_test.yaml templates/alerts.yaml 'SECOND" $line (int .Values.alerts.backupMaxAgeSeconds)' 'SECOND" $line 46800'
mutate "alerts: the status job must be on"   alerts_test.yaml templates/alerts.yaml '{{- if not .Values.status.enabled -}}' '{{- if false -}}'
mutate "alerts: another schedule is refused" alerts_test.yaml templates/alerts.yaml '{{- if ne (toString .Values.status.schedule) "*/5 * * * *" -}}' '{{- if false -}}'
mutate "alerts: a certificate that is fine"  alerts_test.yaml templates/alerts.yaml "= 'openbao client certificate' AND JSONExtractString(Body, 'level') = 'WARN'" "= 'openbao client certificate'"
mutate "login: no second source"             backup_login_test.yaml templates/_helpers.tpl '{{- if $s3.credentialsSecretName -}}{{ fail "backup.s3: set' '{{- if false -}}{{ fail "backup.s3: set'
mutate "login: the check is before the store" backup_login_test.yaml templates/backup-login-check.yaml 'pre-install,pre-upgrade' 'post-install,post-upgrade'
mutate "alerts: the window is the value's"   alerts_test.yaml templates/alerts.yaml 'div (int .Values.alerts.silentAfterSeconds) 60' 'div 900 60'
mutate "backup: the right names one CronJob" $LB templates/rbac.yaml 'resourceNames: [{{ printf "%s-snapshot" $fn | quote }}]' 'resourceNames: []'
mutate "backup: no right without backups"    $LB templates/rbac.yaml '{{- if .Values.backup.enabled }}
  # the time' '{{- if true }}
  # the time'
mutate "keep: off by default"                $K $KT 'and .Values.storage.protectFromDeletion' 'and true'
mutate "keep: one namespace only"            $K $KT 'matchLabels: {"kubernetes.io/metadata.name": {{ $ns | quote }}}' 'matchLabels: {}'
mutate "keep: every server's claim"          $K $KT 'until (int .Values.replicas)' 'until 3'
mutate "keep: the namespace too"             $K $KT 'resources: ["persistentvolumeclaims", "namespaces"]' 'resources: ["persistentvolumeclaims"]'
mutate "keep: a rule of its own per namespace" $K $KT 'include "openbao.sharedName" (list . "keep-store")' 'printf "%s-keep-store" $fn'
mutate "names: the hash keeps them apart"    $K templates/_helpers.tpl '(printf "%s/%s" $ns $fn | sha256sum | trunc 8)' '"00000000"'
mutate "names: the cluster-wide binding"     jobs_test.yaml templates/rbac.yaml 'include "openbao.sharedName" (list . "auth-delegator")' 'printf "%s-auth-delegator" $fn'
mutate "names: the Role at the consumers"    jobs_test.yaml templates/ca-job.yaml 'include "openbao.sharedName" (list . "ca")' 'printf "%s-ca" $fn'
mutate "keep: the policy stays"              $K $KT '    helm.sh/resource-policy: keep
spec:
  failurePolicy' '    helm.sh/resource-policy: delete
spec:
  failurePolicy'
mutate "keep: the binding stays"             $K $KT '    helm.sh/resource-policy: keep
spec:
  policyName' '    helm.sh/resource-policy: delete
spec:
  policyName'

# the scripts: hack/test-csr.sh must fail when a rule of a script is disabled
csr_scripts="$here/helm/openbao/files/csr"
sh "$here/hack/test-csr.sh" >/dev/null 2>&1 || { echo "FAIL control: test-csr.sh"; exit 1; }
# csr_mutate NAME FILE OLD NEW
csr_mutate() {
  d="$work/csr-$1"; mkdir -p "$d"; cp "$csr_scripts"/*.sh "$d/"
  OLD=$3 NEW=$4 python3 - "$d/$2" <<'PYEND' || { echo "FAIL $1: mutation did not apply exactly once"; fail=1; return 0; }
import os, sys
s = open(sys.argv[1]).read()
old, new = os.environ["OLD"], os.environ["NEW"]
if s.count(old) != 1:
    sys.exit(1)
open(sys.argv[1], "w").write(s.replace(old, new))
PYEND
  if CSR_SCRIPTS="$d" sh "$here/hack/test-csr.sh" >/dev/null 2>&1; then echo "FAIL $1: test-csr.sh still passes"; fail=1; else echo "killed: $1"; fi
}
csr_mutate "csr script: key must match the request" verify.sh '[ "$want" != "$have" ]' '[ "$want" = "" ]'
csr_mutate "csr script: expired is refused"        verify.sh 'if ! openssl x509 -in "$W/leaf.pem" -noout -checkend 0 >/dev/null; then' 'if false; then'
csr_mutate "csr script: private key is refused"    verify.sh '*"PRIVATE KEY"*)' '*"NOPE"*)'
csr_mutate "csr script: an existing Secret is kept" publish.sh 'if grep -q "(AlreadyExists)" "$err"; then' 'if false; then'
csr_mutate "csr script: the key file is removed"   publish.sh '  rm -f "$W/key.pem"
  kubectl create configmap' '  kubectl create configmap'

# the check for the backup login
sh "$here/hack/test-backup-login.sh" >/dev/null 2>&1 || { echo "FAIL control: test-backup-login.sh"; exit 1; }
login_mutate() {
  m="$work/login.sh"
  OLD=$2 NEW=$3 python3 - "$here/helm/openbao/files/backup-login.sh" "$m" <<'PY' || { echo "FAIL $1: mutation did not apply exactly once"; fail=1; return 0; }
import os, sys
s = open(sys.argv[1]).read()
old, new = os.environ["OLD"], os.environ["NEW"]
if s.count(old) != 1:
    sys.exit(1)
open(sys.argv[2], "w").write(s.replace(old, new))
PY
  if BACKUP_LOGIN="$m" sh "$here/hack/test-backup-login.sh" >/dev/null 2>&1; then echo "FAIL $1: test-backup-login.sh still passes"; fail=1; else echo "killed: $1"; fi
}
login_mutate "login: an empty value is missing" '[ -s "$LOGIN_DIR/$k" ]' '[ -e "$LOGIN_DIR/$k" ]'
login_mutate "login: a running store goes on"   '[ -n "$(ls "$MARK_DIR" 2>/dev/null)" ]' 'false'
login_mutate "login: a new store waits"         'exit 1' 'exit 0'

# the time of the last backup: with this option kubectl does not reach the cluster from a pod, so the time would always be unknown
sh "$here/hack/test-status.sh" >/dev/null 2>&1 || { echo "FAIL control: test-status.sh"; exit 1; }
sed 's/get cronjob "$CRONJOB"/& --request-timeout=10s/' "$here/helm/openbao/files/last-backup.sh" > "$work/last.sh"
if cmp -s "$work/last.sh" "$here/helm/openbao/files/last-backup.sh"; then echo "FAIL last backup: mutation did not apply"; fail=1
elif LAST_BACKUP="$work/last.sh" sh "$here/hack/test-status.sh" >/dev/null 2>&1; then echo "FAIL last backup: test-status.sh still passes"; fail=1
else echo "killed: last backup: asks the cluster, not localhost"; fi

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
mutate "cert: status job mounts the certificate only" kmip_test.yaml templates/status-cronjob.yaml 'secretName: {{ .Values.unseal.kmip.clientSecretRef.name | quote }}
                items: [{key: {{ .Values.unseal.kmip.clientSecretRef.certKey | quote }}, path:' 'secretName: {{ .Values.unseal.kmip.clientSecretRef.name | quote }}
                items: [{key: {{ .Values.unseal.kmip.clientSecretRef.keyKey | quote }}, path:'

rm -rf "$work"
[ "$fail" -eq 0 ] && echo "every rule is killed by its mutation" || { echo "SOME RULE IS NOT PROVEN"; exit 1; }
