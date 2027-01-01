{{/* Object name: the release name when it already says openbao, otherwise <release>-openbao. */}}
{{- define "openbao.fullname" -}}
{{- if .Values.fullnameOverride -}}{{ .Values.fullnameOverride }}
{{- else if contains "openbao" .Release.Name -}}{{ .Release.Name | trunc 40 | trimSuffix "-" }}
{{- else -}}{{ printf "%s-openbao" .Release.Name | trunc 40 | trimSuffix "-" }}
{{- end -}}
{{- end -}}

{{/* Name of an object that other releases can meet: a cluster-wide one, or one in another namespace. args: root, suffix.
<namespace>-<fullname>, cut to length, then a hash of both. The hash is always there: joined with "-" alone, a/b-c and a-b/c would be
one name. Two releases must never share such an object: a controller that installs with helm's take-ownership lets each of them
take it from the other. At most 63 characters with a suffix of up to 15. */}}
{{- define "openbao.sharedName" -}}
{{- $root := index . 0 -}}{{- $fn := include "openbao.fullname" $root -}}{{- $ns := $root.Release.Namespace -}}
{{- printf "%s-%s-%s" (printf "%s-%s" $ns $fn | trunc 38 | trimSuffix "-") (printf "%s/%s" $ns $fn | sha256sum | trunc 8) (index . 1) -}}
{{- end -}}

{{- define "openbao.labels" -}}
app.kubernetes.io/name: openbao
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{/* Labels selecting the server pods. */}}
{{- define "openbao.serverSelector" -}}
app.kubernetes.io/name: openbao
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: server
{{- end -}}

{{/* Labels of the chart's own client pods (init, reconcile, status, backup, tests): the NetworkPolicy admits them. */}}
{{- define "openbao.clientLabels" -}}
app.kubernetes.io/name: openbao
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "openbao.image" -}}
{{- $i := .Values.image -}}
{{- if $i.digest -}}{{ printf "%s/%s:%s@%s" $i.registry $i.repository $i.tag $i.digest }}{{- else -}}{{ printf "%s/%s:%s" $i.registry $i.repository $i.tag }}{{- end -}}
{{- end -}}

{{- define "openbao.toolsImage" -}}
{{- $i := .Values.toolsImage -}}
{{- if $i.digest -}}{{ printf "%s/%s:%s@%s" $i.registry $i.repository $i.tag $i.digest }}{{- else -}}{{ printf "%s/%s:%s" $i.registry $i.repository $i.tag }}{{- end -}}
{{- end -}}

{{- define "openbao.opensslImage" -}}
{{- $i := .Values.opensslImage -}}
{{- if $i.digest -}}{{ printf "%s/%s:%s@%s" $i.registry $i.repository $i.tag $i.digest }}{{- else -}}{{ printf "%s/%s:%s" $i.registry $i.repository $i.tag }}{{- end -}}
{{- end -}}

{{/* "true" while unseal.kmip.csr is in its first phase (requested, no certificate yet): then ONLY the request Job and its
RBAC render. Empty otherwise. Every other template starts with `if not (include "openbao.csrOnly" .)`. */}}
{{- define "openbao.csrOnly" -}}
{{- if and (eq .Values.unseal.mode "kmip") .Values.unseal.kmip.csr.enabled (not .Values.unseal.kmip.csr.certificate) -}}true{{- end -}}
{{- end -}}

{{/* "true" in the second phase: the certificate is given, the platform renders and a hook checks and installs it. */}}
{{- define "openbao.csrInstall" -}}
{{- if and (eq .Values.unseal.mode "kmip") .Values.unseal.kmip.csr.enabled .Values.unseal.kmip.csr.certificate -}}true{{- end -}}
{{- end -}}

{{/* The ConfigMap that carries the (public) certificate request. Named after the Secret: one source for the name. */}}
{{- define "openbao.csrConfigMap" -}}
{{- printf "%s-csr" .Values.unseal.kmip.clientSecretRef.name -}}
{{- end -}}

{{/* The ConfigMap that carries the (public) signed certificate in phase 2. */}}
{{- define "openbao.csrCertConfigMap" -}}
{{- printf "%s-cert" .Values.unseal.kmip.clientSecretRef.name -}}
{{- end -}}

{{/* Rules of unseal.kmip.csr. Called from csr-request.yaml, which renders in every phase. */}}
{{- define "openbao.validateCsr" -}}
{{- $c := .Values.unseal.kmip.csr -}}
{{- if and $c.certificate (not $c.enabled) -}}{{ fail "unseal.kmip.csr.certificate is set but unseal.kmip.csr.enabled is false: the certificate is only checked and installed by the request flow" }}{{- end -}}
{{- if $c.enabled -}}
{{- if ne .Values.unseal.mode "kmip" -}}{{ fail "unseal.kmip.csr.enabled needs unseal.mode=kmip" }}{{- end -}}
{{- $u := .Values.unseal.kmip -}}
{{- if not $u.clientSecretRef.name -}}{{ fail "unseal.kmip.csr.enabled needs unseal.kmip.clientSecretRef.name: it names the Secret the request Job creates (the private key) and the request ConfigMap <name>-csr" }}{{- end -}}
{{- if not (regexMatch "^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$" $u.clientSecretRef.name) -}}{{ fail "unseal.kmip.clientSecretRef.name must be a valid Secret name (lower case letters, digits, - and .)" }}{{- end -}}
{{- if gt (len $u.clientSecretRef.name) 240 -}}{{ fail "unseal.kmip.clientSecretRef.name is too long: the request ConfigMap adds -csr" }}{{- end -}}
{{- if not (and $u.clientSecretRef.certKey $u.clientSecretRef.keyKey) -}}{{ fail "unseal.kmip.csr.enabled: unseal.kmip.clientSecretRef.certKey and keyKey must name the Secret keys of the certificate and the private key" }}{{- end -}}
{{- if eq $u.clientSecretRef.certKey $u.clientSecretRef.keyKey -}}{{ fail "unseal.kmip.clientSecretRef.certKey and keyKey must differ" }}{{- end -}}
{{- if $c.certificate -}}
{{- if regexMatch "PRIVATE KEY" $c.certificate -}}{{ fail "unseal.kmip.csr.certificate holds a private key block. Give the signed CERTIFICATE only: the private key stays in the cluster and is never a value" }}{{- end -}}
{{- if not (regexMatch "-----BEGIN CERTIFICATE-----" $c.certificate) -}}{{ fail "unseal.kmip.csr.certificate is not a PEM certificate (no BEGIN CERTIFICATE line)" }}{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* The admission policy that lets the listed ServiceAccounts create or change exactly one Secret and one ConfigMap in the
release namespace (RBAC cannot limit `create` to a name). args: root, policy name, ServiceAccount names, Secret, ConfigMap. */}}
{{- define "openbao.csrPolicy" -}}
{{- $root := index . 0 -}}{{- $name := index . 1 -}}{{- $sas := index . 2 -}}{{- $secret := index . 3 -}}{{- $cm := index . 4 -}}
{{- $ns := $root.Release.Namespace -}}
{{- $users := list -}}
{{- range $sas -}}{{- $users = append $users (printf "'system:serviceaccount:%s:%s'" $ns .) -}}{{- end -}}
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: {{ $name }}
  labels: {{- include "openbao.labels" $root | nindent 4 }}
spec:
  failurePolicy: Fail
  matchConstraints:
    namespaceSelector:
      matchLabels: {"kubernetes.io/metadata.name": {{ $ns | quote }}}
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["secrets", "configmaps"]
  matchConditions:
    - name: this-service-account
      expression: {{ printf "request.userInfo.username in [%s]" (join ", " $users) | quote }}
  validations:
    - expression: {{ printf "request.resource.resource != 'secrets' || object.metadata.name == '%s'" $secret | quote }}
      message: {{ printf "this ServiceAccount may only write the Secret %s" $secret | quote }}
    - expression: {{ printf "request.resource.resource != 'configmaps' || object.metadata.name == '%s'" $cm | quote }}
      message: {{ printf "this ServiceAccount may only write the ConfigMap %s" $cm | quote }}
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: {{ $name }}
  labels: {{- include "openbao.labels" $root | nindent 4 }}
spec:
  policyName: {{ $name }}
  validationActions: ["Deny"]
{{- end -}}

{{- define "openbao.imagePullSecrets" -}}
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
{{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{- define "openbao.tlsSecret" -}}
{{- default (printf "%s-tls" (include "openbao.fullname" .)) .Values.tls.certManager.secretName -}}
{{- end -}}

{{/* In-cluster addresses. */}}
{{- define "openbao.activeAddr" -}}
https://{{ include "openbao.fullname" . }}-active.{{ .Release.Namespace }}.svc:8200
{{- end -}}
{{- define "openbao.podAddr" -}}
{{- $root := index . 0 -}}{{- $i := index . 1 -}}
https://{{ include "openbao.fullname" $root }}-{{ $i }}.{{ include "openbao.fullname" $root }}-internal.{{ $root.Release.Namespace }}.svc:8200
{{- end -}}

{{/* Service account names of the chart's own jobs. */}}
{{- define "openbao.sa" -}}
{{- $root := index . 0 -}}{{- $role := index . 1 -}}
{{- printf "%s-%s" (include "openbao.fullname" $root) $role -}}
{{- end -}}

{{/* The seal plugin name for the chosen mode, or empty when the seal is built in (shamir, transit, kmip) or a custom seal without plugin. */}}
{{- define "openbao.sealPlugin" -}}
{{- $m := .Values.unseal.mode -}}
{{- if has $m (list "gcpckms" "awskms" "azurekeyvault" "pkcs11") -}}{{ $m }}
{{- else if and (eq $m "custom") (or .Values.unseal.custom.plugin.image .Values.unseal.custom.plugin.command) -}}{{ .Values.unseal.custom.type }}
{{- end -}}
{{- end -}}

{{/* The plugin block (image, command) of the chosen mode as JSON; only meaningful when openbao.sealPlugin is not empty. */}}
{{- define "openbao.sealPluginSpec" -}}
{{- $m := .Values.unseal.mode -}}
{{- toJson (index .Values.unseal $m).plugin -}}
{{- end -}}

{{/* Setting names that look like credentials: refused in unseal.custom.settings, which only holds plain text. */}}
{{- define "openbao.credentialLikeName" -}}
(?i)(secret|passw|credential|private|access_?key|api_?key|client_?key|(^|_)(token|pin|key|jwt|auth)$)
{{- end -}}

{{/*
Every transit key the reconciler manages: the declared ones, the conformance probe key and the apiserver KMS key.
Rendered as JSON so templates can range over one list.
*/}}
{{- define "openbao.allKeys" -}}
{{- $keys := list -}}
{{- range .Values.transit.keys -}}
{{- $keys = append $keys (dict "name" .name "type" .type "rotationPeriod" (default "0" .rotationPeriod)) -}}
{{- end -}}
{{- if .Values.conformanceProbe.enabled -}}
{{- $keys = append $keys (dict "name" .Values.conformanceProbe.keyName "type" "ed25519" "rotationPeriod" "0") -}}
{{- end -}}
{{- if .Values.kmsPlugin.enabled -}}
{{- $keys = append $keys (dict "name" .Values.kmsPlugin.transitKey "type" "aes256-gcm96" "rotationPeriod" (default "0" .Values.kmsPlugin.rotationPeriod)) -}}
{{- end -}}
{{- toJson $keys -}}
{{- end -}}

{{/*
Every consumer: declared ones, the conformance probe consumer and (apiserver KMS) a policy-only consumer.
`sa` empty means: policy only, no Kubernetes auth role.
*/}}
{{- define "openbao.allConsumers" -}}
{{- $c := list -}}
{{- range .Values.consumers -}}
{{- $c = append $c (dict "name" .name "sa" .serviceAccount "ns" .namespace "operations" .policy.operations "keys" .policy.keys "listKeys" (default false .policy.listKeys) "kv" (default (list) .policy.kv) "podLabels" (default (dict) .podLabels)) -}}
{{- end -}}
{{- if .Values.conformanceProbe.enabled -}}
{{- $c = append $c (dict "name" "conformance-probe" "sa" (include "openbao.sa" (list . "conformance-consumer")) "ns" .Release.Namespace "operations" (list "sign" "verify") "keys" (list .Values.conformanceProbe.keyName)) -}}
{{- end -}}
{{- if .Values.kmsPlugin.enabled -}}
{{- $c = append $c (dict "name" "kms-apiserver" "sa" "" "ns" "" "operations" (list "encrypt" "decrypt") "keys" (list .Values.kmsPlugin.transitKey)) -}}
{{- end -}}
{{- toJson $c -}}
{{- end -}}

{{/* The login of the backup bucket: the objects of backup.s3.login have one name, which is also the Secret's. */}}
{{- define "openbao.backupLogin" -}}
{{- printf "%s-backup-login" (include "openbao.fullname" .) -}}
{{- end -}}
{{- define "openbao.backupLoginSecret" -}}
{{- if .Values.backup.s3.login.enabled -}}{{ include "openbao.backupLogin" . }}{{- else -}}{{ .Values.backup.s3.credentialsSecretName }}{{- end -}}
{{- end -}}
{{/* Also called in the first phase of unseal.kmip.csr, which renders the login's objects but does not run openbao.validate. */}}
{{- define "openbao.validateBackupLogin" -}}
{{- $s3 := .Values.backup.s3 -}}
{{- if $s3.login.enabled -}}
{{- if $s3.credentialsSecretName -}}{{ fail "backup.s3: set credentialsSecretName OR login.enabled, not both: login makes the Secret itself" }}{{- end -}}
{{- if not (and $s3.login.source.namespace $s3.login.source.secretName) -}}{{ fail "backup.s3.login.enabled needs backup.s3.login.source.namespace and source.secretName: the Secret the login is copied from" }}{{- end -}}
{{- end -}}
{{- if $s3.requireLogin -}}
{{- if not (or $s3.login.enabled $s3.credentialsSecretName) -}}{{ fail "backup.s3.requireLogin waits for a Secret, so it needs backup.s3.credentialsSecretName or backup.s3.login.enabled" }}{{- end -}}
{{- end -}}
{{- end -}}

{{/* Render-time validation. Everything here fails closed with a message naming the value. */}}
{{- define "openbao.validate" -}}
{{- $mode := .Values.unseal.mode -}}
{{- if not .Values.tls.certManager.issuerRef.name -}}{{ fail "tls.certManager.issuerRef.name is required: the API is always served over TLS from a cert-manager issuer" }}{{- end -}}
{{- if .Values.selfInit.enabled -}}
{{- if eq $mode "shamir" -}}{{ fail "selfInit.enabled needs an auto-unseal mode: with shamir a sealed store cannot open itself and no recovery keys exist (set unseal.mode)" }}{{- end -}}
{{- if and .Values.selfInit.repairRoles (not .Values.kv.enabled) -}}{{ fail "selfInit.repairRoles needs kv.enabled: a repair role is for a KV path" }}{{- end -}}
{{- if and .Values.selfInit.admin.jwt.enabled (not .Values.selfInit.admin.jwt.publicKeys) -}}{{ fail "selfInit.admin.jwt.enabled needs selfInit.admin.jwt.publicKeys: the cluster's ServiceAccount signing public keys" }}{{- end -}}
{{- if .Values.init.enabled -}}{{ fail "selfInit.enabled and init.enabled are exclusive: the server initialises itself, so the init Job must be off (init.enabled=false)" }}{{- end -}}
{{- if and .Values.selfInit.admin.serviceAccount (has .Values.selfInit.admin.serviceAccount (list (include "openbao.fullname" .) (include "openbao.sa" (list . "init")) (include "openbao.sa" (list . "reconciler")) (include "openbao.sa" (list . "status")) (include "openbao.sa" (list . "snapshot")))) -}}{{ fail "selfInit.admin.serviceAccount must be a ServiceAccount no workload of this chart uses" }}{{- end -}}
{{- end -}}
{{- if .Values.init.enabled -}}
{{- if ne (len .Values.init.pgpPublicKeys) (int .Values.init.shares) -}}{{ fail (printf "init.pgpPublicKeys: %d key(s) given for init.shares=%d; every share is PGP encrypted to its own key and the chart never stores a plaintext share" (len .Values.init.pgpPublicKeys) (int .Values.init.shares)) }}{{- end -}}
{{- if gt (int .Values.init.threshold) (int .Values.init.shares) -}}{{ fail "init.threshold must not exceed init.shares" }}{{- end -}}
{{- end -}}
{{- if has $mode (list "gcpckms" "awskms" "azurekeyvault" "pkcs11") -}}
{{- $p := (index .Values.unseal $mode).plugin -}}
{{- if and (not $p.image) (not $p.command) -}}{{ fail (printf "unseal.%s.plugin: OpenBao 2.7 ships this seal as a plugin; set plugin.image (digest pinned) or plugin.command (binary in your own image)" $mode) }}{{- end -}}
{{- if and $p.image $p.command -}}{{ fail (printf "unseal.%s.plugin: set image OR command, not both" $mode) }}{{- end -}}
{{- end -}}
{{- if eq $mode "gcpckms" -}}
{{- $u := .Values.unseal.gcpckms -}}
{{- if not (or $u.credentialsSecretRef.name $u.gcpServiceAccount $u.ambientIdentity) -}}{{ fail "unseal.gcpckms: no credential given. Set gcpServiceAccount (workload identity) or credentialsSecretRef.name (an existing Secret), or choose the platform identity explicitly with ambientIdentity=true" }}{{- end -}}
{{- end -}}
{{- if eq $mode "awskms" -}}
{{- $u := .Values.unseal.awskms -}}
{{- if not (or $u.credentialsSecretRef.name $u.roleArn $u.ambientIdentity) -}}{{ fail "unseal.awskms: no credential given. Set roleArn (IRSA) or credentialsSecretRef.name (an existing Secret), or choose the platform identity explicitly with ambientIdentity=true" }}{{- end -}}
{{- end -}}
{{- if eq $mode "azurekeyvault" -}}
{{- $u := .Values.unseal.azurekeyvault -}}
{{- if not (or $u.clientSecretRef.name $u.clientId $u.ambientIdentity) -}}{{ fail "unseal.azurekeyvault: no credential given. Set clientId (workload identity) or clientSecretRef.name (an existing Secret), or choose the platform identity explicitly with ambientIdentity=true" }}{{- end -}}
{{- end -}}
{{- if .Values.backup.enabled -}}
{{- $s3 := .Values.backup.s3 -}}
{{- include "openbao.validateBackupLogin" . -}}
{{- if not (or $s3.credentialsSecretName $s3.login.enabled .Values.backup.serviceAccountAnnotations $s3.ambientIdentity) -}}{{ fail "backup.s3: no credential given. Set credentialsSecretName (an existing Secret), or login.enabled (copied from another namespace), or backup.serviceAccountAnnotations (a role for the snapshot ServiceAccount), or choose the platform identity explicitly with backup.s3.ambientIdentity=true" }}{{- end -}}
{{- end -}}
{{- if eq $mode "kmip" -}}
{{- $u := .Values.unseal.kmip -}}
{{- if not $u.endpoint -}}{{ fail "unseal.kmip.endpoint is required (host:port of the KMIP server)" }}{{- end -}}
{{- if not $u.kmsKeyId -}}{{ fail "unseal.kmip.kmsKeyId is required (id of the active wrapping key on the KMIP server)" }}{{- end -}}
{{- if not $u.clientSecretRef.name -}}{{ fail "unseal.kmip.clientSecretRef.name is required: the client certificate and key come from an existing Secret" }}{{- end -}}
{{- if not (and $u.clientSecretRef.certKey $u.clientSecretRef.keyKey) -}}{{ fail "unseal.kmip.clientSecretRef.certKey and keyKey must name the Secret keys of the certificate and the private key" }}{{- end -}}
{{- if and $u.caSecretRef.name $u.caConfigMapRef.name -}}{{ fail "unseal.kmip: set caSecretRef OR caConfigMapRef, not both" }}{{- end -}}
{{- if and $u.caSecretRef.name (not $u.caSecretRef.key) -}}{{ fail "unseal.kmip.caSecretRef.key is required with caSecretRef.name" }}{{- end -}}
{{- if and $u.caConfigMapRef.name (not $u.caConfigMapRef.key) -}}{{ fail "unseal.kmip.caConfigMapRef.key is required with caConfigMapRef.name" }}{{- end -}}
{{- end -}}
{{- if eq $mode "custom" -}}
{{- $u := .Values.unseal.custom -}}
{{- if not $u.type -}}{{ fail "unseal.custom.type is required (the seal type, for example the name OpenBao documents for it)" }}{{- end -}}
{{- if has $u.type (list "gcpckms" "awskms" "azurekeyvault" "pkcs11" "transit" "kmip" "shamir") -}}{{ fail (printf "unseal.custom.type %q has its own typed mode: set unseal.mode=%s" $u.type $u.type) }}{{- end -}}
{{- if and $u.plugin.image $u.plugin.command -}}{{ fail "unseal.custom.plugin: set image OR command, not both" }}{{- end -}}
{{- $set := dict -}}
{{- range $k, $v := $u.settings -}}
{{- if regexMatch (include "openbao.credentialLikeName" $) $k -}}{{ fail (printf "unseal.custom.settings.%s looks like a credential: plain settings never hold credentials. Reference a Secret instead with unseal.custom.secretFiles (mounted file) or unseal.custom.secretEnv (environment variable)" $k) }}{{- end -}}
{{- if regexMatch "(?i)BEGIN [A-Z ]*PRIVATE KEY|^(hvs|s)\\.[A-Za-z0-9]{20,}" (toString $v) -}}{{ fail (printf "unseal.custom.settings.%s holds what looks like key material or a token: reference a Secret instead (secretFiles or secretEnv)" $k) }}{{- end -}}
{{- $_ := set $set $k true -}}
{{- end -}}
{{- range $u.secretFiles -}}
{{- if hasKey $set .setting -}}{{ fail (printf "unseal.custom: %q is set both in settings and in secretFiles" .setting) }}{{- end -}}
{{- $_ := set $set .setting true -}}
{{- end -}}
{{- $reserved := list "POD_NAME" "HOME" "BAO_K8S_POD_NAME" "BAO_K8S_NAMESPACE" "BAO_RAFT_NODE_ID" "BAO_API_ADDR" "BAO_CLUSTER_ADDR" "BAO_ADDR" "BAO_CACERT" -}}
{{- range $u.secretEnv -}}
{{- if has .name $reserved -}}{{ fail (printf "unseal.custom.secretEnv: %s is set by the chart" .name) }}{{- end -}}
{{- end -}}
{{- end -}}
{{- if eq $mode "pkcs11" -}}
{{- if and (not .Values.unseal.pkcs11.tokenLabel) (not .Values.unseal.pkcs11.slot) -}}{{ fail "unseal.pkcs11: set tokenLabel or slot" }}{{- end -}}
{{- end -}}
{{- if and (eq $mode "transit") (not .Values.unseal.transit.tokenSecretRef.name) -}}{{ fail "unseal.transit.tokenSecretRef is required: the token of the OpenBao that holds the unseal key comes from an existing Secret" }}{{- end -}}
{{- if .Values.kv.enabled -}}
{{- if has .Values.kv.mount (list "transit" "sys" "auth" "identity" "cubbyhole") -}}{{ fail (printf "kv.mount %q is a reserved mount name" .Values.kv.mount) }}{{- end -}}
{{- end -}}
{{- range .Values.consumers -}}
{{- if and .policy.kv (not $.Values.kv.enabled) -}}{{ fail (printf "consumer %q sets policy.kv but kv.enabled is false" .name) }}{{- end -}}
{{- end -}}
{{- $keys := fromJsonArray (include "openbao.allKeys" .) -}}
{{- $byName := dict -}}
{{- range $keys -}}
{{- if hasKey $byName .name -}}{{ fail (printf "transit key %q is declared twice" .name) }}{{- end -}}
{{- $_ := set $byName .name .type -}}
{{- end -}}
{{- $seen := dict -}}
{{- range fromJsonArray (include "openbao.allConsumers" .) -}}
{{- if hasKey $seen .name -}}{{ fail (printf "consumer %q is declared twice" .name) }}{{- end -}}
{{- $_ := set $seen .name true -}}
{{- $c := . -}}
{{- range $c.keys -}}
{{- if not (hasKey $byName .) -}}{{ fail (printf "consumer %q names key %q which is not in transit.keys" $c.name .) }}{{- end -}}
{{- $t := get $byName . -}}
{{- range $c.operations -}}
{{- if and (has . (list "sign" "verify")) (not (has $t (list "ed25519" "ecdsa-p256" "ecdsa-p384"))) -}}{{ fail (printf "consumer %q: %s needs a signing key (ed25519, ecdsa-p256 or ecdsa-p384), %q is %s" $c.name . $c.keys $t) }}{{- end -}}
{{- if and (has . (list "encrypt" "decrypt")) (ne $t "aes256-gcm96") -}}{{ fail (printf "consumer %q: %s needs an aes256-gcm96 key, %q is %s" $c.name . $c.keys $t) }}{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $lab := dict -}}{{- $unl := dict -}}
{{- range fromJsonArray (include "openbao.allConsumers" .) -}}{{- if .ns -}}{{- if .podLabels -}}{{- $_ := set $lab .ns .name -}}{{- else -}}{{- $_ := set $unl .ns .name -}}{{- end -}}{{- end -}}{{- end -}}
{{- range $ns, $n := $lab -}}{{- if hasKey $unl $ns -}}{{ fail (printf "consumers: %q sets podLabels but %q in the same namespace %q does not; the unlabelled one admits the whole namespace, so the labels would count for nothing. Give every consumer of that namespace podLabels, or none" $n (get $unl $ns) $ns) }}{{- end -}}{{- end -}}
{{- if and .Values.kmsPlugin.enabled (not .Values.kmsPlugin.approle.secretName) (.Values.kmsPlugin.daemonSet.enabled) -}}{{ fail "kmsPlugin.approle.secretName is required for the DaemonSet" }}{{- end -}}
{{- end -}}

{{- define "openbao.selectorLabelsOnly" -}}
app.kubernetes.io/name: openbao
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* Namespaces that get the CA ConfigMap: the release namespace and every consumer namespace (deduplicated). */}}
{{- define "openbao.caNamespaces" -}}
{{- $n := dict .Release.Namespace true -}}
{{- range fromJsonArray (include "openbao.allConsumers" .) -}}{{- if .ns -}}{{- $_ := set $n .ns true -}}{{- end -}}{{- end -}}
{{- keys $n | sortAlpha | toJson -}}
{{- end -}}

{{/*
The egress rule towards the Kubernetes API. There is no default that opens anything: the install chooses.
  mode address: the API server is reachable at known addresses; `cidrs` required, on `ports` (443 when empty).
  mode port:    the API server address is on every node, so an ipBlock never selects it on some network plugins
                (measured on Cilium); `ports` required, 443 refused (it would open the whole Internet), no cidrs.
*/}}
{{- define "openbao.egressApiRule" -}}
{{- $a := .Values.networkPolicy.egress.apiServer -}}
{{- if not $a.mode -}}{{ fail "networkPolicy.egress.apiServer.mode is required when networkPolicy.egress.enabled is true: choose address (set cidrs) or port (set ports other than 443)" }}{{- end -}}
{{- if eq $a.mode "address" -}}
{{- if not $a.cidrs -}}{{ fail "networkPolicy.egress.apiServer.cidrs is required in mode address: the address(es) of the Kubernetes API server" }}{{- end -}}
{{- $ports := $a.ports | default (list 443) -}}
- to:
{{- range $a.cidrs }}
    - ipBlock: {cidr: {{ . | quote }}}
{{- end }}
  ports:
{{- range $ports }}
    - {protocol: TCP, port: {{ . }}}
{{- end }}
{{- else if eq $a.mode "port" -}}
{{- if $a.cidrs -}}{{ fail "networkPolicy.egress.apiServer.cidrs must be empty in mode port: the rule is by port only" }}{{- end -}}
{{- if not $a.ports -}}{{ fail "networkPolicy.egress.apiServer.ports is required in mode port: the port(s) the API server listens on, other than 443" }}{{- end -}}
{{- if has "443" ($a.ports | toStrings) -}}{{ fail "networkPolicy.egress.apiServer.ports must not contain 443 in mode port: a rule by port alone would open 443 to the whole Internet; use mode address with cidrs" }}{{- end -}}
- ports:
{{- range $a.ports }}
    - {protocol: TCP, port: {{ . }}}
{{- end }}
{{- else -}}
{{ fail (printf "networkPolicy.egress.apiServer.mode %q is not valid: use address or port" $a.mode) }}
{{- end -}}
{{- end -}}
{{- define "openbao.adminJwtAudience" -}}
{{- .Values.selfInit.admin.jwt.audience | default (printf "%s-admin-bootstrap" (include "openbao.fullname" .)) -}}
{{- end -}}
