{{/* ACL policy texts of the chart's own roles. One definition, used by the ops ConfigMap (init Job path) and by the
self-initialisation stanza in the server configuration. */}}
{{- define "openbao.policy.reconciler" -}}
# Creates and configures transit keys (never deletes one), and manages only consumer-* policies and roles.
path "sys/mounts" { capabilities = ["read"] }
path "sys/mounts/transit" { capabilities = ["create", "read", "update"] }
path "transit/keys" { capabilities = ["list"] }
path "transit/keys/*" { capabilities = ["create", "read", "update", "list"] }
path "transit/config/keys" { capabilities = ["read", "update"] }
{{- if .Values.kv.enabled }}
path "sys/mounts/{{ .Values.kv.mount }}" { capabilities = ["create", "read", "update"] }
{{- end }}
path "sys/policies/acl" { capabilities = ["list"] }
path "sys/policies/acl/consumer-*" { capabilities = ["create", "read", "update", "delete"] }
path "auth/kubernetes/role" { capabilities = ["list"] }
path "auth/kubernetes/role/consumer-*" { capabilities = ["create", "read", "update", "delete"] }
{{- end -}}

{{- define "openbao.policy.status" -}}
path "sys/storage/raft/configuration" { capabilities = ["read"] }
path "transit/keys" { capabilities = ["list"] }
{{- if .Values.selfInit.admin.jwt.enabled }}
path "auth/jwt/config" { capabilities = ["read"] }
{{- end }}
{{- end -}}

{{- define "openbao.policy.snapshot" -}}
path "sys/storage/raft/snapshot" { capabilities = ["read"] }
{{- end -}}

{{/* The administration role of a self-initialised store: repairs policies, roles and mounts, restores a snapshot, seals the
server (a restart opens it again) and may create recovery keys later. It cannot delete or export transit keys, read secrets, or open the unauthenticated root token endpoints. */}}
{{- define "openbao.policy.admin" -}}
path "sys/policies/acl" { capabilities = ["list"] }
path "sys/policies/acl/*" { capabilities = ["create", "read", "update", "delete", "list"] }
path "sys/auth" { capabilities = ["read"] }
path "sys/auth/*" { capabilities = ["create", "read", "update", "sudo"] }
path "auth/kubernetes/config" { capabilities = ["create", "read", "update"] }
path "auth/kubernetes/role" { capabilities = ["list"] }
path "auth/kubernetes/role/*" { capabilities = ["create", "read", "update", "delete", "list"] }
path "sys/mounts" { capabilities = ["read"] }
path "sys/mounts/*" { capabilities = ["create", "read", "update"] }
path "transit/keys" { capabilities = ["list"] }
path "transit/keys/*" { capabilities = ["create", "read", "update", "list"] }
path "transit/config/keys" { capabilities = ["read", "update"] }
path "sys/storage/raft/configuration" { capabilities = ["read"] }
path "sys/rotate/recovery/*" { capabilities = ["create", "read", "update", "sudo"] }
path "sys/seal" { capabilities = ["update", "sudo"] }
path "sys/storage/raft/snapshot" { capabilities = ["read", "update"] }
path "sys/storage/raft/snapshot-force" { capabilities = ["update"] }
{{- if .Values.selfInit.admin.jwt.enabled }}
path "auth/jwt/config" { capabilities = ["create", "read", "update"] }
path "auth/jwt/role" { capabilities = ["list"] }
path "auth/jwt/role/*" { capabilities = ["create", "read", "update", "delete", "list"] }
{{- end }}
{{- end -}}

{{/* A repair role for one exact KV path: read the record and its versions, write it (with the version check), undelete. No sign,
no other path. The role is bound to nothing until an operator binds it. args: dict root, path. */}}
{{- define "openbao.policy.repair" -}}
{{- $m := .root.Values.kv.mount -}}
path "{{ $m }}/data/{{ .path }}" { capabilities = ["read", "create", "update"] }
path "{{ $m }}/metadata/{{ .path }}" { capabilities = ["read", "list"] }
path "{{ $m }}/undelete/{{ .path }}" { capabilities = ["update"] }
{{- end -}}

{{/* Names and token lifetime of the chart's own roles in self-initialisation. */}}
{{- define "openbao.initMark" -}}
{{- printf "%s-initialised" (include "openbao.fullname" .) -}}
{{- end -}}

{{- define "openbao.adminSA" -}}
{{- default (include "openbao.sa" (list . "admin")) .Values.selfInit.admin.serviceAccount -}}
{{- end -}}

{{/* The `initialize` stanza. Every string goes through toJson, which HCL reads as a quoted string. */}}
{{- define "openbao.selfInitStanza" -}}
{{- $ns := .Release.Namespace -}}
{{- $ttl := .Values.auth.kubernetes.tokenTtl -}}
initialize "bootstrap" {
  request "auth-kubernetes" {
    operation = "update"
    path      = "sys/auth/kubernetes"
    data      = { type = "kubernetes" }
  }
  request "auth-kubernetes-config" {
    operation = "update"
    path      = "auth/kubernetes/config"
    data      = { kubernetes_host = "https://kubernetes.default.svc" }
  }
  request "mount-transit" {
    operation = "update"
    path      = "sys/mounts/transit"
    data      = { type = "transit" }
  }
{{- range $p := list "reconciler" "status" "snapshot" "admin" }}
  request "policy-{{ $p }}" {
    operation = "update"
    path      = "sys/policies/acl/{{ $p }}"
    data      = { policy = {{ include (printf "openbao.policy.%s" $p) $ | toJson }} }
  }
{{- end }}
{{- range $r := list "reconciler" "status" "snapshot" }}
  request "role-{{ $r }}" {
    operation = "update"
    path      = "auth/kubernetes/role/{{ $r }}"
    data = {
      bound_service_account_names      = [{{ include "openbao.sa" (list $ $r) | quote }}]
      bound_service_account_namespaces = [{{ $ns | quote }}]
      token_policies                   = [{{ $r | quote }}]
      token_ttl                        = {{ $ttl | quote }}
      token_max_ttl                    = "30m"
    }
  }
{{- end }}
{{- range $r := .Values.selfInit.repairRoles }}
  request "policy-repair-{{ $r.name }}" {
    operation = "update"
    path      = "sys/policies/acl/repair-{{ $r.name }}"
    data      = { policy = {{ include "openbao.policy.repair" (dict "root" $ "path" $r.kvPath) | toJson }} }
  }
  # bound to nothing: "_unbound_" is not a valid ServiceAccount or namespace name
  request "role-repair-{{ $r.name }}" {
    operation = "update"
    path      = "auth/kubernetes/role/repair-{{ $r.name }}"
    data = {
      bound_service_account_names      = ["_unbound_"]
      bound_service_account_namespaces = ["_unbound_"]
      token_policies                   = ["repair-{{ $r.name }}"]
      token_ttl                        = "10m"
      token_max_ttl                    = "30m"
    }
  }
{{- end }}
{{- if .Values.selfInit.admin.jwt.enabled }}
  # second sign-in: independent of auth/kubernetes/config. The token must be issued for the dedicated audience.
  request "auth-jwt" {
    operation = "update"
    path      = "sys/auth/jwt"
    data      = { type = "jwt" }
  }
  request "auth-jwt-config" {
    operation = "update"
    path      = "auth/jwt/config"
    data      = { jwt_validation_pubkeys = {{ .Values.selfInit.admin.jwt.publicKeys | toJson }} }
  }
  request "role-admin-bootstrap" {
    operation = "update"
    path      = "auth/jwt/role/admin-bootstrap"
    data = {
      role_type       = "jwt"
      user_claim      = "sub"
      bound_audiences = [{{ include "openbao.adminJwtAudience" . | quote }}]
      bound_subject   = {{ printf "system:serviceaccount:%s:%s" $ns (include "openbao.adminSA" .) | quote }}
      token_policies  = ["admin"]
      token_ttl       = {{ .Values.selfInit.admin.tokenTtl | quote }}
      token_max_ttl   = {{ .Values.selfInit.admin.tokenMaxTtl | quote }}
    }
  }
{{- end }}
  request "role-admin" {
    operation = "update"
    path      = "auth/kubernetes/role/admin"
    data = {
      bound_service_account_names      = [{{ include "openbao.adminSA" . | quote }}]
      bound_service_account_namespaces = [{{ $ns | quote }}]
      token_policies                   = ["admin"]
      token_ttl                        = {{ .Values.selfInit.admin.tokenTtl | quote }}
      token_max_ttl                    = {{ .Values.selfInit.admin.tokenMaxTtl | quote }}
    }
  }
  # LAST request: the post-install mark Job signs in with this role, so a successful sign-in proves that every request before it
  # ran. It reads the raft configuration (are all peers voters yet?) with the init ServiceAccount, read-only
  request "role-mark" {
    operation = "update"
    path      = "auth/kubernetes/role/mark"
    data = {
      bound_service_account_names      = [{{ include "openbao.sa" (list $ "init") | quote }}]
      bound_service_account_namespaces = [{{ $ns | quote }}]
      token_policies                   = ["status"]
      token_ttl                        = "5m"
      token_max_ttl                    = "10m"
    }
  }
}
{{- end -}}
