#!/usr/bin/env bash
# Shared by the end-to-end scripts (hack/e2e.sh, hack/e2e-rollout.sh); sourced, never run. The caller sets WORK (a temporary
# directory) and GNUPGHOME first. Everything secret is throwaway and the cluster is disposable.
# shellcheck disable=SC2034  # some variables are read by the calling script only
CERT_MANAGER_VERSION=${CERT_MANAGER_VERSION:-v1.22.0}
# Test-only KMIP server (never part of the chart): the interpreter image pinned by digest, PyKMIP pinned by version.
KMIP_SERVER_IMAGE=${KMIP_SERVER_IMAGE:-mirror.gcr.io/library/python:3.11.15-slim-bookworm@sha256:d29f48a31a8b408ed19272ca1e7b10ebae13b240a27e862d3d4217c528e2e0c3}
PYKMIP_VERSION=${PYKMIP_VERSION:-0.11.0}
# every dependency of that PyKMIP release at the version the first green resolution used (reproducible, test only)
PYKMIP_DEPS=${PYKMIP_DEPS:-"certifi==2026.11.20 cffi==2.1.1 charset-normalizer==3.5.3 cryptography==51.0.1 enum-compat==0.0.3 idna==3.22 pycparser==3.12 requests==2.34.2 six==1.17.0 sqlalchemy==2.1.10 typing-extensions==4.16.0 urllib3==2.8.1"}
log() { echo "[e2e $(date -u +%T)] $*"; }
fail() { echo "[e2e] FAIL: $*" >&2; exit 1; }

# retry TIMEOUT_SECONDS cmd...
retry() { local t=$1; shift; local end=$((SECONDS + t)); until "$@" >/dev/null 2>&1; do [ $SECONDS -ge $end ] && return 1; sleep 3; done; }

bao_in() { # bao_in NS POD [env KEY=VAL...] -- args
  local ns=$1 pod=$2; shift 2
  kubectl exec -i -n "$ns" "$pod" -c openbao -- "$@"
}
unsealed() { # NS POD
  bao_in "$1" "$2" bao status -format=json 2>/dev/null | jq -e '.initialized == true and .sealed == false' >/dev/null
}
# the API answers (sealed is fine: exit 2); exit 1 is a transport error
api_up() { local rc=0; bao_in "$1" "$2" bao status -format=json >/dev/null 2>&1 || rc=$?; [ "$rc" -ne 1 ]; }
initialized() { # NS POD
  bao_in "$1" "$2" bao status -format=json 2>/dev/null | jq -e '.initialized == true' >/dev/null
}
# unseal_pod NS POD SHARE...: feeds shares until the pod reports unsealed, prints only the progress counters
unseal_pod() {
  local ns=$1 pod=$2 share st; shift 2
  for share in "$@"; do
    if ! st=$(bao_in "$ns" "$pod" bao operator unseal -format=json "$share" 2>&1); then
      log "$pod: unseal call failed: $(printf '%s' "$st" | tr '\n' ' ' | cut -c1-200)"; return 1
    fi
    log "$pod: $(printf '%s' "$st" | jq -c '{sealed,progress,t}')"
    printf '%s' "$st" | jq -e '.sealed == false' >/dev/null && return 0
  done
  return 1
}
has_active() { [ -n "$(kubectl get pod -n "$1" -l openbao-active=true -o name)" ]; }
all_unsealed() { for i in 0 1 2; do unsealed "$1" "openbao-$i" || return 1; done; }

# ---------------------------------------------------------------- throwaway PGP keys
# make_pgp_keys: five throwaway key pairs in GNUPGHOME; PGP_YAML holds the public ones as the items of init.pgpPublicKeys
make_pgp_keys() {
  local i fpr k
  log "generating 5 throwaway PGP keys"
  for i in 1 2 3 4 5; do
    # an RSA key with usage "default" has no encryption subkey; OpenBao needs one to encrypt a share to it
    gpg --batch --quiet --pinentry-mode loopback --passphrase '' \
        --quick-generate-key "e2e-$i <e2e-$i@example.invalid>" rsa2048 sign,cert never
    fpr=$(gpg --batch --list-keys --with-colons "e2e-$i@example.invalid" | awk -F: '/^fpr/ {print $10; exit}')
    gpg --batch --quiet --pinentry-mode loopback --passphrase '' --quick-add-key "$fpr" rsa2048 encr never
  done
  PGP_YAML=""
  for i in 1 2 3 4 5; do
    k=$(gpg --export "e2e-$i@example.invalid" | base64 | tr -d '\n')
    PGP_YAML="$PGP_YAML    - $k"$'\n'
  done
}
# The init output is ciphertext only, so showing its shape is safe and tells which field is not base64.
decrypt_b64() { printf '%s' "$1" | base64 -d | gpg --batch --quiet --pinentry-mode loopback --passphrase '' --decrypt; }

# ---------------------------------------------------------------- cluster prerequisites
# install_cert_manager: cert-manager and the ClusterIssuer e2e-ca (a throwaway CA)
install_cert_manager() {
  log "installing cert-manager $CERT_MANAGER_VERSION"
  helm install cert-manager oci://quay.io/jetstack/charts/cert-manager --version "$CERT_MANAGER_VERSION" \
    -n cert-manager --create-namespace --set crds.enabled=true --wait --timeout 5m
  kubectl apply -f - <<'EOF'
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata: {name: e2e-selfsigned}
spec: {selfSigned: {}}
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: {name: e2e-ca, namespace: cert-manager}
spec:
  isCA: true
  commonName: e2e-ca
  secretName: e2e-ca
  privateKey: {algorithm: ECDSA, size: 256}
  issuerRef: {name: e2e-selfsigned, kind: ClusterIssuer}
---
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata: {name: e2e-ca}
spec: {ca: {secretName: e2e-ca}}
EOF
  kubectl wait --for=condition=Ready clusterissuer/e2e-ca --timeout=120s
}

# install_kmip_server NS: a KMIP server (PyKMIP, test only) named pykmip, its server and client certificates from the test CA
install_kmip_server() {
  local ns=$1
  kubectl apply -n "$ns" -f - <<EOF
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: {name: kmip-server}
spec:
  secretName: kmip-server-tls
  commonName: pykmip
  dnsNames: [pykmip, pykmip.$ns, pykmip.$ns.svc, pykmip.$ns.svc.cluster.local]
  usages: [digital signature, key encipherment, server auth]
  # the RSA key exchange cipher PyKMIP is validated with needs an RSA server key
  privateKey: {algorithm: RSA, size: 2048}
  issuerRef: {name: e2e-ca, kind: ClusterIssuer}
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: {name: kmip-client}
spec:
  secretName: kmip-client-tls
  commonName: openbao-unseal
  usages: [digital signature, key encipherment, client auth]
  privateKey: {algorithm: RSA, size: 2048}
  issuerRef: {name: e2e-ca, kind: ClusterIssuer}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: pykmip-conf}
data:
  server.conf: |
    [server]
    hostname=0.0.0.0
    port=5696
    certificate_path=/certs/server/tls.crt
    key_path=/certs/server/tls.key
    ca_path=/certs/server/ca.crt
    auth_suite=TLS1.2
    enable_tls_client_auth=True
    database_path=/data/pykmip.db
    logging_level=DEBUG
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: pykmip-data}
spec:
  accessModes: [ReadWriteOnce]
  resources: {requests: {storage: 100Mi}}
---
apiVersion: v1
kind: Service
metadata: {name: pykmip}
spec:
  selector: {app: pykmip}
  ports: [{name: kmip, port: 5696, targetPort: 5696}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: pykmip}
spec:
  replicas: 1
  strategy: {type: Recreate}
  selector: {matchLabels: {app: pykmip}}
  template:
    metadata: {labels: {app: pykmip}}
    spec:
      containers:
        - name: pykmip
          image: $KMIP_SERVER_IMAGE
          command:
            - sh
            - -ec
            - |
              pip install --no-cache-dir --root-user-action=ignore "PyKMIP==$PYKMIP_VERSION" $PYKMIP_DEPS
              pip freeze | grep -i -E '^(pykmip|sqlalchemy|cryptography)=='
              exec pykmip-server -f /etc/pykmip/server.conf
          ports: [{containerPort: 5696}]
          startupProbe: {tcpSocket: {port: 5696}, periodSeconds: 5, failureThreshold: 60}
          readinessProbe: {tcpSocket: {port: 5696}, periodSeconds: 5}
          volumeMounts:
            - {name: conf, mountPath: /etc/pykmip}
            - {name: server-tls, mountPath: /certs/server, readOnly: true}
            - {name: client-tls, mountPath: /certs/client, readOnly: true}
            - {name: data, mountPath: /data}
      volumes:
        - {name: conf, configMap: {name: pykmip-conf}}
        - {name: server-tls, secret: {secretName: kmip-server-tls}}
        - {name: client-tls, secret: {secretName: kmip-client-tls}}
        - {name: data, persistentVolumeClaim: {claimName: pykmip-data}}
EOF
  kubectl wait --for=condition=Ready certificate/kmip-server certificate/kmip-client -n "$ns" --timeout=120s
  kubectl rollout status deploy/pykmip -n "$ns" --timeout=600s
}

# create_kmip_key NS: creates and activates an AES-256 wrapping key on that server and prints its id
create_kmip_key() {
  local ns=$1
  kubectl exec -i -n "$ns" deploy/pykmip -- python - <<'PY' | sed -n 's/^KEYID=//p'
from kmip import enums
from kmip.pie import client
c = client.ProxyKmipClient(hostname="pykmip", port=5696, cert="/certs/client/tls.crt", key="/certs/client/tls.key",
                           ca="/certs/server/ca.crt", ssl_version="PROTOCOL_TLSv1_2")
with c:
    uid = c.create(enums.CryptographicAlgorithm.AES, 256, name="openbao-seal",
                   cryptographic_usage_mask=[enums.CryptographicUsageMask.ENCRYPT, enums.CryptographicUsageMask.DECRYPT])
    c.activate(uid)
    print("KEYID=" + uid)
PY
}

# sign_with_test_ca NS REQUEST-FILE NAME OUT-FILE: a CertificateRequest to the test CA, the way a KMIP service signs a request
sign_with_test_ca() {
  local ns=$1 csr=$2 name=$3 out=$4
  kubectl apply -n "$ns" -f - <<EOF
apiVersion: cert-manager.io/v1
kind: CertificateRequest
metadata: {name: $name}
spec:
  request: $(base64 < "$csr" | tr -d '\n')
  duration: 2160h
  usages: [digital signature, client auth]
  issuerRef: {name: e2e-ca, kind: ClusterIssuer}
EOF
  kubectl wait --for=condition=Ready "certificaterequest/$name" -n "$ns" --timeout=120s
  kubectl get "certificaterequest/$name" -n "$ns" -o jsonpath='{.status.certificate}' | base64 -d > "$out"
}
