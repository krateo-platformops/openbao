#!/usr/bin/env bash
# End-to-end gate on a kind cluster (see .github/workflows/e2e.yaml). Needs: kubectl, helm, gpg, jq, base64,
# a cluster with at least 3 schedulable nodes, and network access to pull images and the cert-manager chart.
# Everything secret here is throwaway: PGP keys are generated in this script and the cluster is disposable.
#
#   A  shamir:  install, decrypt the shares in-test, unseal, bootstrap (docs/design.md), reconcile, helm test.
#               This cluster then acts as the root of trust for B.
#   B  transit: a second release unsealed through A's transit engine; prove auto-unseal after all 3 pods are
#               deleted, then helm test and the status ConfigMap.
#   C  no Secret in either namespace holds key material (detector proven on a planted Secret first).
#   D  the init-output ConfigMaps hold only PGP ciphertext, decryptable only with the test private keys.
#   E  the CA ConfigMap reaches the consumer namespace.
set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
CHART=$("$here/hack/stamp.sh")
WORK=$(mktemp -d)
export GNUPGHOME="$WORK/gnupg"; mkdir -m 700 "$GNUPGHOME"
CERT_MANAGER_VERSION=${CERT_MANAGER_VERSION:-v1.21.3}
NS_A=bao-shamir; NS_B=bao-transit; NS_C=e2e-consumers
log() { echo "[e2e $(date -u +%T)] $*"; }
fail() { echo "[e2e] FAIL: $*" >&2; exit 1; }

diag() {
  set +e
  echo "---- diagnostics"
  kubectl get pods,jobs,cronjobs,pvc,cm,certificate -A -o wide 2>&1 | grep -E 'bao-|cert-manager|e2e-' | head -80
  for ns in $NS_A $NS_B; do
    for j in init ca reconcile; do echo "-- $ns job/openbao-$j"; kubectl logs -n "$ns" "job/openbao-$j" --all-containers --tail=60 2>&1; done
    for i in 0 1 2; do
      echo "-- $ns openbao-$i status"
      kubectl exec -n "$ns" "openbao-$i" -c openbao -- bao status -format=json 2>/dev/null \
        | jq -c '{initialized,sealed,t,progress:.progress,n,storage_type,ha_mode}' 2>&1 || true
      echo "-- $ns openbao-$i log"
      kubectl logs -n "$ns" "openbao-$i" -c openbao --tail=40 2>&1
    done
  done
}
# shellcheck disable=SC2154
trap 'rc=$?; [ $rc -eq 0 ] || diag; exit $rc' EXIT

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
# The init output is ciphertext only, so showing its shape is safe and tells which field is not base64.
decrypt_b64() { printf '%s' "$1" | base64 -d | gpg --batch --quiet --pinentry-mode loopback --passphrase '' --decrypt; }

common_values() { cat <<EOF
tls: {certManager: {issuerRef: {name: e2e-ca, kind: ClusterIssuer}}}
storage: {size: 1Gi}
resources: {requests: {cpu: 50m, memory: 128Mi}, limits: {memory: 512Mi}}
init:
  shares: 5
  threshold: 3
  pgpPublicKeys:
$PGP_YAML
consumers:
  - name: audit-checkpoint-signer
    serviceAccount: audit-signer
    namespace: $NS_C
    policy: {operations: [sign], keys: [audit-checkpoint]}
EOF
}

# ---------------------------------------------------------------- cluster prerequisites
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
kubectl create namespace "$NS_C"
kubectl create namespace "$NS_B"

# ---------------------------------------------------------------- A: shamir
log "A: installing the shamir release"
{ common_values; cat <<EOF
unseal: {mode: shamir}
transit:
  keys:
    - {name: audit-checkpoint, type: ed25519, exportable: false}
    - {name: platform-unseal, type: aes256-gcm96, exportable: false}
networkPolicy:
  extraIngress: [{namespace: $NS_B}]
EOF
} > "$WORK/values-a.yaml"
helm install openbao "$CHART" -n "$NS_A" --create-namespace -f "$WORK/values-a.yaml" --wait --timeout 10m
log "A: init output must exist and the cluster must be sealed (no human has acted yet)"
kubectl get cm openbao-init-output -n "$NS_A" -o jsonpath='{.data.init-output\.json}' > "$WORK/init-a.json"
jq -e '.unseal_keys_b64 | length == 5' "$WORK/init-a.json" >/dev/null || fail "A: expected 5 encrypted unseal shares"
unsealed "$NS_A" openbao-0 && fail "A: pod 0 is unsealed before any human unsealed it"

log "A: decrypting shares in-test"
SHARES_A=()
for i in 0 1 2 3 4; do
  ct=$(jq -r ".unseal_keys_b64[$i]" "$WORK/init-a.json")
  SHARES_A+=("$(decrypt_b64 "$ct")")
done
# log only the form of the decrypted share (length and character class), never its value
for i in 0 1; do
  v=${SHARES_A[$i]}
  cls=other; case $v in *[!0-9a-f]*) ;; *) cls=hex;; esac
  [ "$cls" = other ] && case $v in *[!A-Za-z0-9+/=]*) ;; *) cls=base64;; esac
  log "A: decrypted share $i form: ${#v} chars, class $cls"
done
ROOT_A=$(decrypt_b64 "$(jq -r .root_token "$WORK/init-a.json")")
case $ROOT_A in s.*|hvs.*) ;; *) fail "A: decrypted root token does not look like a token";; esac

log "A: control: followers cannot join while the leader is sealed, so they are uninitialised before any human acts"
for i in 1 2; do
  retry 180 api_up "$NS_A" "openbao-$i" || fail "A: openbao-$i API never answered"
  initialized "$NS_A" "openbao-$i" && fail "A: openbao-$i is initialised although the leader is still sealed"
done
log "A: step 1: unseal the first pod (the one the init Job initialised) with 3 shares"
retry 180 api_up "$NS_A" openbao-0 || fail "A: openbao-0 API never answered"
unseal_pod "$NS_A" openbao-0 "${SHARES_A[@]:0:3}" || fail "A: openbao-0 did not unseal with 3 shares"
retry 120 unsealed "$NS_A" openbao-0 || fail "A: openbao-0 not unsealed"
log "A: step 2: with the leader unsealed, supply the shares to each follower (its retry_join is waiting for them)"
for i in 1 2; do
  # a bounded wait on a real condition: the follower accepts shares once it has reached the unsealed leader
  retry 180 unseal_pod "$NS_A" "openbao-$i" "${SHARES_A[@]:0:3}" || fail "A: openbao-$i did not join and unseal with 3 shares after the leader was unsealed"
  retry 120 unsealed "$NS_A" "openbao-$i" || fail "A: openbao-$i is not unsealed"
done
for i in 0 1 2; do
  log "A: openbao-$i $(bao_in "$NS_A" "openbao-$i" bao status -format=json 2>/dev/null | jq -c '{initialized,sealed}')"
done
log "A: bootstrap from docs/design.md (root token only inside this script)"
bao_a() { bao_in "$NS_A" openbao-0 env "BAO_TOKEN=$ROOT_A" bao "$@"; }
retry 120 bao_a auth list || fail "A: root token rejected"
bao_a auth enable kubernetes
bao_a write auth/kubernetes/config kubernetes_host=https://kubernetes.default.svc
bao_a secrets enable -path=transit transit
for p in reconciler status snapshot; do
  kubectl get cm openbao-ops -n "$NS_A" -o jsonpath="{.data.policy-$p\.hcl}" | bao_a policy write "$p" -
  bao_a write "auth/kubernetes/role/$p" "bound_service_account_names=openbao-$p" \
    "bound_service_account_namespaces=$NS_A" "token_policies=$p" token_ttl=15m token_max_ttl=30m
done

log "A: the periodic reconcile CronJob applies keys and consumers after the unseal (no helm upgrade, no other manual step)"
bao_a read transit/keys/audit-checkpoint >/dev/null 2>&1 && fail "A: the key existed before any reconcile ran"
kubectl delete job e2e-reconcile -n "$NS_A" --ignore-not-found
kubectl create job e2e-reconcile --from=cronjob/openbao-reconcile -n "$NS_A"
kubectl wait --for=condition=complete job/e2e-reconcile -n "$NS_A" --timeout=300s
[ "$(bao_a read -field=type transit/keys/audit-checkpoint)" = ed25519 ] || fail "A: transit key audit-checkpoint was not created"
[ "$(bao_a read -field=exportable transit/keys/audit-checkpoint)" = false ] || fail "A: key is exportable"
bao_a policy read consumer-audit-checkpoint-signer | grep -q 'transit/sign/audit-checkpoint' || fail "A: consumer policy missing"
bao_a read auth/kubernetes/role/consumer-audit-checkpoint-signer >/dev/null || fail "A: consumer role missing"
log "A: key, policy and role exist after the unseal, created by the periodic reconcile"

log "A: helm test (consumer sign/verify/tamper/refusals, outsider refused)"
helm test openbao -n "$NS_A" --timeout 5m --logs | tee "$WORK/helm-test-a.log"
grep -q 'PASS: sign and verify round trip' "$WORK/helm-test-a.log" || fail "A: consumer probe did not report its round trip"
grep -q 'PASS: the non-consumer ServiceAccount was refused' "$WORK/helm-test-a.log" || fail "A: the outsider was not refused"

log "A: minting the unseal token for B, then revoking the root token"
bao_a policy write unseal - <<'EOF'
path "transit/encrypt/platform-unseal" { capabilities = ["update"] }
path "transit/decrypt/platform-unseal" { capabilities = ["update"] }
path "transit/keys/platform-unseal" { capabilities = ["read"] }
EOF
UNSEAL_TOKEN=$(bao_a token create -orphan -policy=unseal -period=768h -field=token)
bao_a token revoke -self
unset ROOT_A

# ---------------------------------------------------------------- B: transit
log "B: installing the transit-sealed release"
kubectl create secret generic unseal-token -n "$NS_B" --from-literal=token="$UNSEAL_TOKEN"
kubectl get secret openbao-tls -n "$NS_A" -o jsonpath='{.data.ca\.crt}' | base64 -d > "$WORK/root-ca.crt"
kubectl create secret generic root-bao-ca -n "$NS_B" --from-file=ca.crt="$WORK/root-ca.crt"
{ common_values; cat <<EOF
transit:
  keys:
    - {name: audit-checkpoint, type: ed25519, exportable: false}
unseal:
  mode: transit
  transit:
    address: https://openbao-active.$NS_A.svc:8200
    keyName: platform-unseal
    tokenSecretRef: {name: unseal-token, key: token}
    caSecretRef: {name: root-bao-ca, key: ca.crt}
EOF
} > "$WORK/values-b.yaml"
helm install openbao "$CHART" -n "$NS_B" -f "$WORK/values-b.yaml" --wait --timeout 15m
retry 300 all_unsealed "$NS_B" || fail "B: pods did not auto-unseal after install"
helm upgrade openbao "$CHART" -n "$NS_B" -f "$WORK/values-b.yaml" --wait --timeout 10m
helm test openbao -n "$NS_B" --timeout 5m --logs | tee "$WORK/helm-test-b.log"
grep -q 'PASS: the non-consumer ServiceAccount was refused' "$WORK/helm-test-b.log" || fail "B: the outsider was not refused"

log "B: deleting all 3 pods; they must come back unsealed with no human"
kubectl delete pod -n "$NS_B" -l app.kubernetes.io/component=server --wait=true
retry 120 kubectl wait --for=condition=Ready pod/openbao-0 pod/openbao-1 pod/openbao-2 -n "$NS_B" --timeout=5s || true
retry 300 all_unsealed "$NS_B" || fail "B: pods did not auto-unseal after deletion"
# unsealed is not yet serving: wait for the leader election to label one pod active (what the openbao-active Service selects)
retry 120 has_active "$NS_B" || fail "B: no pod became active after the restart"
log "B: all 3 pods unsealed again and $(kubectl get pod -n "$NS_B" -l openbao-active=true -o name) is active, with no human action"
log "B: helm test again after the restart"
helm test openbao -n "$NS_B" --timeout 5m --logs | tee "$WORK/helm-test-b2.log"

log "B: status ConfigMap"
kubectl delete job e2e-status -n "$NS_B" --ignore-not-found
kubectl create job e2e-status --from=cronjob/openbao-status -n "$NS_B"
kubectl wait --for=condition=complete job/e2e-status -n "$NS_B" --timeout=300s
st() { kubectl get cm openbao-status -n "$NS_B" -o jsonpath="{.data.$1}"; }
[ "$(st unsealMode)" = transit ] || fail "status.unsealMode=$(st unsealMode)"
[ "$(st sealed)" = false ] || fail "status.sealed=$(st sealed)"
[ "$(st raftPeers)" = 3 ] || fail "status.raftPeers=$(st raftPeers)"
case "$(st transitKeys)" in *audit-checkpoint*) ;; *) fail "status.transitKeys=$(st transitKeys)";; esac
[ "$(st kmsPluginReady)" = disabled ] || fail "status.kmsPluginReady=$(st kmsPluginReady)"

# ---------------------------------------------------------------- E: CA ConfigMap
log "E: CA ConfigMap in the consumer namespace"
kubectl get cm openbao-ca -n "$NS_C" -o jsonpath='{.data.ca\.crt}' | grep -q 'BEGIN CERTIFICATE' || fail "E: no CA in $NS_C"
[ "$(kubectl get cm openbao-ca -n "$NS_C" -o jsonpath='{.data.ca\.crt}')" = "$(kubectl get secret openbao-tls -n "$NS_B" -o jsonpath='{.data.ca\.crt}' | base64 -d)" ] \
  || fail "E: the published CA differs from the issuer's"

# ---------------------------------------------------------------- D: init-output is ciphertext only
log "D: init output holds only PGP ciphertext"
kubectl get cm openbao-init-output -n "$NS_B" -o jsonpath='{.data.init-output\.json}' > "$WORK/init-b.json"
SHARES_B=()
for i in 0 1 2 3 4; do
  ct=$(jq -r ".recovery_keys_b64[$i]" "$WORK/init-b.json")
  # a PGP public-key-encrypted session key packet is present ...
  printf '%s' "$ct" | base64 -d | gpg --list-packets 2>/dev/null | grep -q 'pubkey enc packet' || fail "D: recovery share $i is not PGP encrypted"
  # ... and nobody without the private key can open it
  if printf '%s' "$ct" | base64 -d | GNUPGHOME=$(mktemp -d) gpg --batch --quiet --decrypt >/dev/null 2>&1; then fail "D: share $i decrypts without the test key"; fi
  SHARES_B+=("$(decrypt_b64 "$ct" | base64 | tr -d '\n')")
done
jq -e '.root_token | test("^(s|hvs)\\.") | not' "$WORK/init-b.json" >/dev/null || fail "D: a plaintext root token is in the init output"
for f in init-a.json init-b.json; do
  for s in "${SHARES_A[@]}" "${SHARES_B[@]}"; do grep -qF "$s" "$WORK/$f" && fail "D: a plaintext share appears in $f"; done
done
log "D: ok"

# ---------------------------------------------------------------- C: no key material in any Secret
log "C: scanning every Secret of both release namespaces"
scan_secrets() { # prints "ns/name" of each Secret holding a known share or a token-shaped value
  local ns name
  for ns in "$NS_A" "$NS_B"; do
    for name in $(kubectl get secret -n "$ns" -o name | sed 's#secret/##'); do
      # unseal-token and root-bao-ca are the operator-supplied credential references of mode transit, by design
      [ "$ns/$name" = "$NS_B/unseal-token" ] && continue
      case $name in sh.helm.release.*) continue;; esac
      kubectl get secret "$name" -n "$ns" -o json | jq -r '.data // {} | to_entries[] | .value' | while read -r v; do
        d=$(printf '%s' "$v" | base64 -d 2>/dev/null || true)
        for s in "${SHARES_A[@]}" "${SHARES_B[@]}"; do
          raw=$(printf '%s' "$s" | base64 -d 2>/dev/null | xxd -p | tr -d '\n')
          case $d in *"$s"*) echo "$ns/$name"; break;; esac
          [ -n "$raw" ] && case $d in *"$raw"*) echo "$ns/$name"; break;; esac
        done
        case $d in s.[A-Za-z0-9]*|hvs.[A-Za-z0-9]*) printf '%s' "$d" | grep -Eq '^(s|hvs)\.[A-Za-z0-9]{20,}' && echo "$ns/$name";; esac
      done
    done
  done | sort -u
}
kubectl create secret generic planted -n "$NS_A" --from-literal=share="${SHARES_A[0]}"
[ "$(scan_secrets)" = "$NS_A/planted" ] || fail "C: the detector missed the planted Secret"
kubectl delete secret planted -n "$NS_A"
found=$(scan_secrets)
[ -z "$found" ] || fail "C: key material found in: $found"
log "C: no Secret holds key material (planted control detected first)"

log "ALL GREEN"
