{{/* Per-mode hosting profile: seal stanza, ServiceAccount annotations, pod labels, env, volumes. Only the chosen mode is read. */}}

{{- define "openbao.sealStanza" -}}
{{- $mode := .Values.unseal.mode -}}
{{- $u := index .Values.unseal $mode -}}
{{- if eq $mode "gcpckms" }}
seal "gcpckms" {
  project    = {{ $u.project | quote }}
  region     = {{ $u.region | quote }}
  key_ring   = {{ $u.keyRing | quote }}
  crypto_key = {{ $u.cryptoKey | quote }}
}
{{- else if eq $mode "awskms" }}
seal "awskms" {
  region     = {{ $u.region | quote }}
  kms_key_id = {{ $u.kmsKeyId | quote }}
{{- if $u.endpoint }}
  endpoint   = {{ $u.endpoint | quote }}
{{- end }}
}
{{- else if eq $mode "azurekeyvault" }}
seal "azurekeyvault" {
  tenant_id  = {{ $u.tenantId | quote }}
  vault_name = {{ $u.vaultName | quote }}
  key_name   = {{ $u.keyName | quote }}
  environment = {{ $u.environment | quote }}
{{- if $u.clientId }}
  client_id  = {{ $u.clientId | quote }}
{{- end }}
}
{{- else if eq $mode "pkcs11" }}
seal "pkcs11" {
  lib       = {{ $u.lib | quote }}
  key_label = {{ $u.keyLabel | quote }}
{{- if $u.tokenLabel }}
  token_label = {{ $u.tokenLabel | quote }}
{{- end }}
{{- if $u.slot }}
  slot      = {{ $u.slot | quote }}
{{- end }}
}
{{- else if eq $mode "transit" }}
seal "transit" {
  address    = {{ $u.address | quote }}
  key_name   = {{ $u.keyName | quote }}
  mount_path = {{ $u.mountPath | quote }}
{{- if $u.namespace }}
  namespace  = {{ $u.namespace | quote }}
{{- end }}
{{- if $u.tlsServerName }}
  tls_server_name = {{ $u.tlsServerName | quote }}
{{- end }}
{{- if $u.caSecretRef.name }}
  tls_ca_cert = "/openbao/unseal/ca/{{ $u.caSecretRef.key }}"
{{- end }}
}
{{- else if eq $mode "kmip" }}
seal "kmip" {
  endpoint    = {{ $u.endpoint | quote }}
  kms_key_id  = {{ $u.kmsKeyId | quote }}
  client_cert = "/openbao/unseal/kmip/client/{{ $u.clientSecretRef.certKey }}"
  client_key  = "/openbao/unseal/kmip/client/{{ $u.clientSecretRef.keyKey }}"
{{- if $u.caSecretRef.name }}
  ca_cert     = "/openbao/unseal/kmip/ca/{{ $u.caSecretRef.key }}"
{{- else if $u.caConfigMapRef.name }}
  ca_cert     = "/openbao/unseal/kmip/ca/{{ $u.caConfigMapRef.key }}"
{{- end }}
{{- if $u.serverName }}
  server_name = {{ $u.serverName | quote }}
{{- end }}
{{- if gt (int $u.timeout) 0 }}
  timeout     = {{ int $u.timeout }}
{{- end }}
{{- if $u.encryptAlg }}
  encrypt_alg = {{ $u.encryptAlg | quote }}
{{- end }}
{{- if $u.tls12Ciphers }}
  tls12_ciphers = {{ $u.tls12Ciphers | quote }}
{{- end }}
}
{{- else if eq $mode "custom" }}
seal {{ $u.type | quote }} {
{{- range $k, $v := $u.settings }}
  {{ $k }} = {{ $v | quote }}
{{- end }}
{{- range $i, $f := $u.secretFiles }}
  {{ $f.setting }} = "{{ default "" $f.prefix }}/openbao/unseal/custom/{{ $i }}/{{ $f.key }}"
{{- end }}
}
{{- end }}
{{- end -}}

{{/* Annotations the profile adds to the server ServiceAccount (workload identity). */}}
{{- define "openbao.unsealSAAnnotations" -}}
{{- $mode := .Values.unseal.mode -}}
{{- $u := index .Values.unseal $mode -}}
{{- if and (eq $mode "gcpckms") $u.gcpServiceAccount }}
iam.gke.io/gcp-service-account: {{ $u.gcpServiceAccount | quote }}
{{- else if and (eq $mode "awskms") $u.roleArn }}
eks.amazonaws.com/role-arn: {{ $u.roleArn | quote }}
{{- else if and (eq $mode "azurekeyvault") $u.clientId }}
azure.workload.identity/client-id: {{ $u.clientId | quote }}
{{- end }}
{{- end -}}

{{- define "openbao.unsealPodLabels" -}}
{{- if and (eq .Values.unseal.mode "azurekeyvault") .Values.unseal.azurekeyvault.clientId }}
azure.workload.identity/use: "true"
{{- end }}
{{- end -}}

{{/* Env of the server container for the chosen mode. Secret values are always secretKeyRef. */}}
{{- define "openbao.unsealEnv" -}}
{{- $mode := .Values.unseal.mode -}}
{{- $u := index .Values.unseal $mode -}}
{{- if eq $mode "gcpckms" }}
{{- if $u.credentialsSecretRef.name }}
- name: GOOGLE_APPLICATION_CREDENTIALS
  value: /openbao/unseal/gcp/{{ $u.credentialsSecretRef.key }}
{{- end }}
{{- else if eq $mode "awskms" }}
{{- if $u.credentialsSecretRef.name }}
- name: AWS_ACCESS_KEY_ID
  valueFrom: {secretKeyRef: {name: {{ $u.credentialsSecretRef.name | quote }}, key: {{ $u.credentialsSecretRef.accessKeyIdKey | quote }}}}
- name: AWS_SECRET_ACCESS_KEY
  valueFrom: {secretKeyRef: {name: {{ $u.credentialsSecretRef.name | quote }}, key: {{ $u.credentialsSecretRef.secretAccessKeyKey | quote }}}}
{{- end }}
{{- else if eq $mode "azurekeyvault" }}
{{- if $u.clientSecretRef.name }}
- name: AZURE_CLIENT_SECRET
  valueFrom: {secretKeyRef: {name: {{ $u.clientSecretRef.name | quote }}, key: {{ $u.clientSecretRef.key | quote }}}}
{{- end }}
{{- else if eq $mode "pkcs11" }}
{{- if $u.pinSecretRef.name }}
- name: BAO_HSM_PIN
  valueFrom: {secretKeyRef: {name: {{ $u.pinSecretRef.name | quote }}, key: {{ $u.pinSecretRef.key | quote }}}}
{{- end }}
{{- else if eq $mode "transit" }}
- name: BAO_TOKEN
  valueFrom: {secretKeyRef: {name: {{ $u.tokenSecretRef.name | quote }}, key: {{ $u.tokenSecretRef.key | quote }}}}
{{- else if eq $mode "custom" }}
{{- range $u.secretEnv }}
- name: {{ .name }}
  valueFrom: {secretKeyRef: {name: {{ .secretName | quote }}, key: {{ .key | quote }}}}
{{- end }}
{{- end }}
{{- end -}}

{{/* Volumes and mounts for file shaped credentials (still by reference, never created here). */}}
{{- define "openbao.unsealVolumes" -}}
{{- $mode := .Values.unseal.mode -}}
{{- $u := index .Values.unseal $mode -}}
{{- if and (eq $mode "gcpckms") $u.credentialsSecretRef.name }}
- name: unseal-gcp
  secret: {secretName: {{ $u.credentialsSecretRef.name | quote }}, defaultMode: 0400}
{{- else if and (eq $mode "transit") $u.caSecretRef.name }}
- name: unseal-ca
  secret: {secretName: {{ $u.caSecretRef.name | quote }}, defaultMode: 0444}
{{- else if eq $mode "kmip" }}
- name: unseal-kmip-client
{{- if include "openbao.csrInstall" . }}
  # unseal.kmip.csr: the key from the Secret and the (public) certificate from its own ConfigMap, under the usual file names
  projected:
    defaultMode: 0440
    sources:
      - secret: {name: {{ $u.clientSecretRef.name | quote }}, items: [{key: {{ $u.clientSecretRef.keyKey | quote }}, path: {{ $u.clientSecretRef.keyKey | quote }}}]}
      - configMap: {name: {{ include "openbao.csrCertConfigMap" . | quote }}, items: [{key: {{ $u.clientSecretRef.certKey | quote }}, path: {{ $u.clientSecretRef.certKey | quote }}}]}
{{- else }}
  secret: {secretName: {{ $u.clientSecretRef.name | quote }}, defaultMode: 0440}
{{- end }}
{{- if $u.caSecretRef.name }}
- name: unseal-kmip-ca
  secret: {secretName: {{ $u.caSecretRef.name | quote }}, defaultMode: 0444}
{{- else if $u.caConfigMapRef.name }}
- name: unseal-kmip-ca
  configMap: {name: {{ $u.caConfigMapRef.name | quote }}, defaultMode: 0444}
{{- end }}
{{- else if eq $mode "custom" }}
{{- range $i, $f := $u.secretFiles }}
- name: unseal-custom-{{ $i }}
  secret: {secretName: {{ $f.secretName | quote }}, defaultMode: 0440, items: [{key: {{ $f.key | quote }}, path: {{ $f.key | quote }}}]}
{{- end }}
{{- end }}
{{- end -}}
{{- define "openbao.unsealMounts" -}}
{{- $mode := .Values.unseal.mode -}}
{{- $u := index .Values.unseal $mode -}}
{{- if and (eq $mode "gcpckms") $u.credentialsSecretRef.name }}
- {name: unseal-gcp, mountPath: /openbao/unseal/gcp, readOnly: true}
{{- else if and (eq $mode "transit") $u.caSecretRef.name }}
- {name: unseal-ca, mountPath: /openbao/unseal/ca, readOnly: true}
{{- else if eq $mode "kmip" }}
- {name: unseal-kmip-client, mountPath: /openbao/unseal/kmip/client, readOnly: true}
{{- if or $u.caSecretRef.name $u.caConfigMapRef.name }}
- {name: unseal-kmip-ca, mountPath: /openbao/unseal/kmip/ca, readOnly: true}
{{- end }}
{{- else if eq $mode "custom" }}
{{- range $i, $f := $u.secretFiles }}
- {name: unseal-custom-{{ $i }}, mountPath: /openbao/unseal/custom/{{ $i }}, readOnly: true}
{{- end }}
{{- end }}
{{- end -}}
