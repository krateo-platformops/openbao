{{/* Object name: the release name when it already says openbao, otherwise <release>-openbao. */}}
{{- define "openbao.fullname" -}}
{{- if .Values.fullnameOverride -}}{{ .Values.fullnameOverride }}
{{- else if contains "openbao" .Release.Name -}}{{ .Release.Name | trunc 40 | trimSuffix "-" }}
{{- else -}}{{ printf "%s-openbao" .Release.Name | trunc 40 | trimSuffix "-" }}
{{- end -}}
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

{{/* The seal plugin name for the chosen mode, or empty when the seal is built in (shamir, transit). */}}
{{- define "openbao.sealPlugin" -}}
{{- $m := .Values.unseal.mode -}}
{{- if has $m (list "gcpckms" "awskms" "azurekeyvault" "pkcs11") -}}{{ $m }}{{- end -}}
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
{{- $c = append $c (dict "name" .name "sa" .serviceAccount "ns" .namespace "operations" .policy.operations "keys" .policy.keys "listKeys" (default false .policy.listKeys) "kv" (default (list) .policy.kv)) -}}
{{- end -}}
{{- if .Values.conformanceProbe.enabled -}}
{{- $c = append $c (dict "name" "conformance-probe" "sa" (include "openbao.sa" (list . "conformance-consumer")) "ns" .Release.Namespace "operations" (list "sign" "verify") "keys" (list .Values.conformanceProbe.keyName)) -}}
{{- end -}}
{{- if .Values.kmsPlugin.enabled -}}
{{- $c = append $c (dict "name" "kms-apiserver" "sa" "" "ns" "" "operations" (list "encrypt" "decrypt") "keys" (list .Values.kmsPlugin.transitKey)) -}}
{{- end -}}
{{- toJson $c -}}
{{- end -}}

{{/* Render-time validation. Everything here fails closed with a message naming the value. */}}
{{- define "openbao.validate" -}}
{{- $mode := .Values.unseal.mode -}}
{{- if not .Values.tls.certManager.issuerRef.name -}}{{ fail "tls.certManager.issuerRef.name is required: the API is always served over TLS from a cert-manager issuer" }}{{- end -}}
{{- if .Values.init.enabled -}}
{{- if ne (len .Values.init.pgpPublicKeys) (int .Values.init.shares) -}}{{ fail (printf "init.pgpPublicKeys: %d key(s) given for init.shares=%d; every share is PGP encrypted to its own key and the chart never stores a plaintext share" (len .Values.init.pgpPublicKeys) (int .Values.init.shares)) }}{{- end -}}
{{- if gt (int .Values.init.threshold) (int .Values.init.shares) -}}{{ fail "init.threshold must not exceed init.shares" }}{{- end -}}
{{- end -}}
{{- if has $mode (list "gcpckms" "awskms" "azurekeyvault" "pkcs11") -}}
{{- $p := (index .Values.unseal $mode).plugin -}}
{{- if and (not $p.image) (not $p.command) -}}{{ fail (printf "unseal.%s.plugin: OpenBao 2.7 ships this seal as a plugin; set plugin.image (digest pinned) or plugin.command (binary in your own image)" $mode) }}{{- end -}}
{{- if and $p.image $p.command -}}{{ fail (printf "unseal.%s.plugin: set image OR command, not both" $mode) }}{{- end -}}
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
{{- if and (has . (list "sign" "verify")) (ne $t "ed25519") -}}{{ fail (printf "consumer %q: %s needs an ed25519 key, %q is %s" $c.name . $c.keys $t) }}{{- end -}}
{{- if and (has . (list "encrypt" "decrypt")) (ne $t "aes256-gcm96") -}}{{ fail (printf "consumer %q: %s needs an aes256-gcm96 key, %q is %s" $c.name . $c.keys $t) }}{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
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
