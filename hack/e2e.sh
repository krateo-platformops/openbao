#!/usr/bin/env bash
# End-to-end gate on a kind cluster (see .github/workflows/e2e.yaml). Needs: kubectl, helm, gpg, jq, base64,
# a cluster with at least 3 schedulable nodes, and network access to pull images and the cert-manager chart.
# Everything secret here is throwaway: PGP keys are generated in this script and the cluster is disposable.
#
#   A  shamir:  install, decrypt the shares in-test, unseal, bootstrap (docs/design.md), reconcile, helm test.
#               This cluster then acts as the root of trust for B.
#   B  transit: a second release unsealed through A's transit engine; prove auto-unseal after all 3 pods are
#               deleted, then helm test and the status ConfigMap.
#   K  kmip:    a third release unsealed through a KMIP server (PyKMIP, test only, in the cluster) with throwaway
#               certificates: init, auto-unseal, sign/verify, seal by pod restart, then a negative control
#               (KMIP server down: the pods must not unseal; server back: they do), expiry visibility of the
#               client certificate (status ConfigMap, warning path) and a rotation of that certificate.
#   L  kmip with unseal.kmip.csr: phase 1 installs only a request Job (no server) that creates the client key inside the
#               cluster and publishes the request; the test CA signs it the way a KMIP service would; a certificate for
#               another key is refused; phase 2 installs the platform and OpenBao unseals through KMIP with it.
#   C  no Secret in any release namespace holds key material (detector proven on a planted Secret first).
#   D  the init-output ConfigMaps hold only PGP ciphertext, decryptable only with the test private keys.
#   E  the CA ConfigMap reaches the consumer namespace.
set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
CHART=$("$here/hack/stamp.sh")
WORK=$(mktemp -d)
export GNUPGHOME="$WORK/gnupg"; mkdir -m 700 "$GNUPGHOME"
# shellcheck source=hack/e2e-lib.sh
. "$here/hack/e2e-lib.sh"
NS_A=bao-shamir; NS_B=bao-transit; NS_K=bao-kmip; NS_L=bao-csr; NS_C=e2e-consumers

diag() {
  set +e
  echo "---- diagnostics"
  kubectl get pods,jobs,cronjobs,pvc,cm,certificate -A -o wide 2>&1 | grep -E 'bao-|cert-manager|e2e-' | head -80
  echo "-- $NS_K status job"; kubectl logs -n "$NS_K" job/e2e-status --all-containers --tail=40 2>&1
  echo "-- $NS_K pykmip"; kubectl logs -n "$NS_K" deploy/pykmip 2>&1 | grep -v -E "Downloading|Collecting|━" | tail -60
  # the request pods hold no key in their logs by design
  for c in kmip-csr kmip-cert; do
    for pod in $(kubectl get pod -n "$NS_L" -l "app.kubernetes.io/component=$c" -o name 2>/dev/null); do
      echo "-- $NS_L $pod"; kubectl logs -n "$NS_L" "$pod" --all-containers --tail=40 2>&1
    done
  done
  for ns in $NS_A $NS_B $NS_K $NS_L; do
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

make_pgp_keys
common_values() { cat <<EOF
tls: {certManager: {issuerRef: {name: e2e-ca, kind: ClusterIssuer}}}
storage: {size: 1Gi}
resources: {requests: {cpu: 50m, memory: 128Mi}, limits: {memory: 512Mi}}
init:
  shares: 5
  threshold: 3
  pgpPublicKeys:
$PGP_YAML
kv: {enabled: true}
consumers:
  - name: audit-checkpoint-signer
    serviceAccount: audit-signer
    namespace: $NS_C
    policy: {operations: [sign], keys: [audit-checkpoint]}
  # two identical object-store style consumers; only one asks for listKeys and for an exact KV path
  - name: sse-plain
    serviceAccount: sse-plain
    namespace: $NS_C
    policy: {operations: [encrypt, decrypt], keys: [sse-probe]}
  - name: sse-full
    serviceAccount: sse-full
    namespace: $NS_C
    policy:
      operations: [encrypt, decrypt]
      keys: [sse-probe]
      listKeys: true
      kv:
        - {path: e2e/kms/meta/k1, capabilities: [create, read, update]}
EOF
}

# ---------------------------------------------------------------- cluster prerequisites
install_cert_manager
kubectl create namespace "$NS_C"
kubectl create namespace "$NS_B"
kubectl create namespace "$NS_K"

# ---------------------------------------------------------------- A: shamir
log "A: installing the shamir release"
{ common_values; cat <<EOF
unseal: {mode: shamir}
transit:
  keys:
    - {name: audit-checkpoint, type: ed25519, exportable: false}
    - {name: platform-unseal, type: aes256-gcm96, exportable: false}
    - {name: sse-probe, type: aes256-gcm96, exportable: false}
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

# ---- A: transit upsert off, listKeys opt-in, exact-path KV (consumer tokens are minted with the reconciled
# consumer-<name> policies; the login path itself is covered by helm test below)
log "A: transit upsert is disabled on the mount and the mount flag reads back true"
[ "$(bao_a read -field=disable_upsert transit/config/keys)" = true ] || fail "A: disable_upsert is not true on the transit mount"
tok() { bao_a token create -orphan -policy="$1" -ttl=10m -field=token; }
bao_t() { local t=$1; shift; bao_in "$NS_A" openbao-0 env "BAO_TOKEN=$t" bao "$@"; }
msg=$(printf 'e2e' | base64)

log "A: encrypt to a DELETED key must fail and must not re-create it, even for a token holding create"
bao_a policy write e2e-creator - <<'EOF'
path "transit/encrypt/*" { capabilities = ["create", "update"] }
EOF
CREATOR=$(tok e2e-creator)
bao_a write -f transit/keys/e2e-upsert type=aes256-gcm96 >/dev/null
bao_a write transit/keys/e2e-upsert/config deletion_allowed=true >/dev/null
bao_a delete transit/keys/e2e-upsert >/dev/null
bao_a read transit/keys/e2e-upsert >/dev/null 2>&1 && fail "A: the probe key still exists after delete"
bao_t "$CREATOR" write -field=ciphertext transit/encrypt/e2e-upsert plaintext="$msg" >/dev/null 2>&1 \
  && fail "A: encrypt to a deleted key succeeded with upsert disabled"
bao_a read transit/keys/e2e-upsert >/dev/null 2>&1 && fail "A: encrypt re-created the deleted key"
log "A: refused, and the key stayed deleted"
log "A: planted control: with upsert switched on the same token DOES create the key (so the refusal above was the flag)"
bao_a write transit/config/keys disable_upsert=false >/dev/null
bao_t "$CREATOR" write -field=ciphertext transit/encrypt/e2e-upsert plaintext="$msg" >/dev/null 2>&1 || fail "A: control: encrypt did not upsert with the flag off"
bao_a read transit/keys/e2e-upsert >/dev/null 2>&1 || fail "A: control: the key was not created by the encrypt"
bao_a write transit/keys/e2e-upsert/config deletion_allowed=true >/dev/null
bao_a delete transit/keys/e2e-upsert >/dev/null
log "A: the next reconcile puts the flag back to true (drift repair)"
kubectl delete job e2e-reconcile -n "$NS_A" --ignore-not-found
kubectl create job e2e-reconcile --from=cronjob/openbao-reconcile -n "$NS_A"
kubectl wait --for=condition=complete job/e2e-reconcile -n "$NS_A" --timeout=300s
[ "$(bao_a read -field=disable_upsert transit/config/keys)" = true ] || fail "A: reconcile did not restore disable_upsert=true"
bao_t "$CREATOR" write -field=ciphertext transit/encrypt/e2e-upsert plaintext="$msg" >/dev/null 2>&1 && fail "A: upsert works again after the reconcile"
bao_a read transit/keys/e2e-upsert >/dev/null 2>&1 && fail "A: the key reappeared after the reconcile"
bao_a token revoke "$CREATOR" >/dev/null
log "A: an old reconciler policy (no transit/config/keys) fails with an explicit message naming path and capability"
kubectl get cm openbao-ops -n "$NS_A" -o jsonpath='{.data.policy-reconciler\.hcl}' > "$WORK/reconciler-new.hcl"
grep -v 'transit/config/keys' "$WORK/reconciler-new.hcl" | bao_a policy write reconciler - >/dev/null
kubectl delete job e2e-reconcile-old -n "$NS_A" --ignore-not-found
kubectl create job e2e-reconcile-old --from=cronjob/openbao-reconcile -n "$NS_A"
retry 300 sh -c "kubectl get job e2e-reconcile-old -n $NS_A -o jsonpath='{.status.failed}' | grep -q ." || fail "A: reconcile did not fail under the old policy"
kubectl logs -n "$NS_A" job/e2e-reconcile-old | grep -q 'MISSING CAPABILITY: update on transit/config/keys' || fail "A: no explicit missing-capability message"
bao_a policy write reconciler - < "$WORK/reconciler-new.hcl" >/dev/null
kubectl delete job e2e-reconcile-old -n "$NS_A"
log "A: explicit message seen, policy restored"
bao_a policy delete e2e-creator >/dev/null
log "A: the declared key is still created by the reconciler through transit/keys/<name> (upsert off)"
[ "$(bao_a read -field=type transit/keys/sse-probe)" = aes256-gcm96 ] || fail "A: sse-probe was not created with upsert disabled"

log "A: listKeys works only for the consumer that sets it"
FULL=$(tok consumer-sse-full); PLAIN=$(tok consumer-sse-plain)
bao_t "$FULL" list transit/keys >/dev/null 2>&1 || fail "A: listKeys consumer cannot list key names"
bao_t "$PLAIN" list transit/keys >/dev/null 2>&1 && fail "A: a consumer without listKeys can list key names"
bao_t "$FULL" write -field=ciphertext transit/encrypt/sse-probe plaintext="$msg" >/dev/null || fail "A: the consumer cannot encrypt with its key"
bao_t "$FULL" read transit/keys/platform-unseal >/dev/null 2>&1 && fail "A: listKeys consumer can read another key"
log "A: list granted only when set, names only"

log "A: the KV mount is a KV v2 engine and the consumer is held to its exact path"
bao_a read -field=options sys/mounts/secret | grep -q 'version:2' || fail "A: secret/ is not KV v2"
bao_t "$FULL" kv put -mount=secret e2e/kms/meta/k1 v=one >/dev/null || fail "A: the consumer cannot create its exact path"
bao_t "$FULL" kv put -mount=secret e2e/kms/meta/k1 v=two >/dev/null || fail "A: the consumer cannot update its exact path"
[ "$(bao_t "$FULL" kv get -mount=secret -field=v e2e/kms/meta/k1)" = two ] || fail "A: the consumer cannot read its exact path back"
bao_t "$FULL" read secret/metadata/e2e/kms/meta/k1 >/dev/null || fail "A: the consumer cannot read its metadata"
bao_t "$FULL" kv put -mount=secret e2e/kms/meta/k2 v=x >/dev/null 2>&1 && fail "A: the consumer wrote a SIBLING path"
bao_t "$FULL" kv put -mount=secret e2e/kms/meta/k1/child v=x >/dev/null 2>&1 && fail "A: the consumer wrote a CHILD path"
bao_t "$FULL" kv delete -mount=secret e2e/kms/meta/k1 >/dev/null 2>&1 && fail "A: the consumer deleted its path"
bao_t "$FULL" kv metadata delete -mount=secret e2e/kms/meta/k1 >/dev/null 2>&1 && fail "A: the consumer deleted the metadata"
bao_t "$FULL" write secret/metadata/e2e/kms/meta/k1 max_versions=1 >/dev/null 2>&1 && fail "A: the consumer wrote the metadata"
bao_t "$FULL" list secret/metadata/e2e/kms/meta >/dev/null 2>&1 && fail "A: the consumer can list the KV tree"
bao_t "$PLAIN" kv get -mount=secret e2e/kms/meta/k1 >/dev/null 2>&1 && fail "A: a consumer without kv can read the path"
[ "$(bao_a kv get -mount=secret -field=v e2e/kms/meta/k1)" = two ] || fail "A: the value was changed by a refused call"
bao_a kv get -mount=secret e2e/kms/meta/k2 >/dev/null 2>&1 && fail "A: the sibling path exists"
log "A: exact path writable; sibling, child, delete, metadata write and list refused"
for t in "$FULL" "$PLAIN"; do bao_a token revoke "$t" >/dev/null; done
bao_a kv metadata delete -mount=secret e2e/kms/meta/k1 >/dev/null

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
    - {name: sse-probe, type: aes256-gcm96, exportable: false}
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

# ---------------------------------------------------------------- K: kmip
log "K: a KMIP server (PyKMIP $PYKMIP_VERSION) with throwaway certificates issued by the test CA"
install_kmip_server "$NS_K"
log "K: PyKMIP runs with: $(kubectl logs -n "$NS_K" deploy/pykmip | grep -i -E '^(pykmip|sqlalchemy|cryptography)==' | tr '\n' ' ')"

log "K: creating and activating the AES-256 wrapping key on the KMIP server (the operator's step; OpenBao never creates key material)"
KMIP_KEY_ID=$(create_kmip_key "$NS_K")
[ -n "$KMIP_KEY_ID" ] || fail "K: the KMIP server did not return a key id"
log "K: wrapping key id $KMIP_KEY_ID"
kubectl get secret kmip-server-tls -n "$NS_K" -o jsonpath='{.data.ca\.crt}' | base64 -d > "$WORK/kmip-ca.crt"
kubectl create configmap kmip-ca -n "$NS_K" --from-file=ca.crt="$WORK/kmip-ca.crt"

log "K: installing the kmip-sealed release"
{ common_values; cat <<EOF
transit:
  keys:
    - {name: audit-checkpoint, type: ed25519, exportable: false}
    - {name: sse-probe, type: aes256-gcm96, exportable: false}
unseal:
  mode: kmip
  kmip:
    endpoint: pykmip.$NS_K.svc:5696
    kmsKeyId: "$KMIP_KEY_ID"
    clientSecretRef: {name: kmip-client-tls}
    caConfigMapRef: {name: kmip-ca, key: ca.crt}
    serverName: pykmip.$NS_K.svc
    # the one TLS 1.2 cipher the OpenBao docs name for PyKMIP
    tls12Ciphers: TLS_RSA_WITH_AES_128_CBC_SHA256
EOF
} > "$WORK/values-k.yaml"
helm install openbao "$CHART" -n "$NS_K" -f "$WORK/values-k.yaml" --wait --timeout 15m
retry 300 all_unsealed "$NS_K" || fail "K: pods did not auto-unseal through the KMIP server"
retry 120 has_active "$NS_K" || fail "K: no pod became active"
log "K: all 3 pods unsealed through KMIP, with no human action; the seal stanza the server runs with:"
kubectl get cm openbao-config -n "$NS_K" -o jsonpath='{.data.config\.hcl}' | sed -n '/^seal /,/^}/p'
log "K: transit sign/verify round trip (helm test: consumer signs and verifies, tamper and outsider refused)"
helm test openbao -n "$NS_K" --timeout 5m --logs | tee "$WORK/helm-test-k.log"
grep -q 'PASS: sign and verify round trip' "$WORK/helm-test-k.log" || fail "K: the sign and verify round trip did not pass"
grep -q 'PASS: the non-consumer ServiceAccount was refused' "$WORK/helm-test-k.log" || fail "K: the outsider was not refused"

log "K: sealing by pod restart: all 3 pods are deleted and must come back unsealed through KMIP"
kubectl delete pod -n "$NS_K" -l app.kubernetes.io/component=server --wait=true
retry 300 all_unsealed "$NS_K" || fail "K: pods did not auto-unseal after the restart"
retry 120 has_active "$NS_K" || fail "K: no pod became active after the restart"
log "K: unsealed again after the restart"

log "K: negative control: the KMIP server goes down, the pods restart, and none may unseal"
kubectl scale deploy/pykmip -n "$NS_K" --replicas=0
kubectl wait --for=delete pod -l app=pykmip -n "$NS_K" --timeout=120s
kubectl delete pod -n "$NS_K" -l app.kubernetes.io/component=server --wait=true
hold_end=$((SECONDS + 90))
while [ $SECONDS -lt $hold_end ]; do
  for i in 0 1 2; do
    unsealed "$NS_K" "openbao-$i" && fail "K: openbao-$i is unsealed while the KMIP server is down"
  done
  sleep 5
done
log "K: for 90 seconds no pod was unsealed; pod states: $(kubectl get pod -n "$NS_K" -l app.kubernetes.io/component=server --no-headers | awk '{print $1":"$2":"$3}' | tr '\n' ' ')"
log "K: the KMIP server returns, the pods must unseal again (the outage was the cause)"
kubectl scale deploy/pykmip -n "$NS_K" --replicas=1
kubectl rollout status deploy/pykmip -n "$NS_K" --timeout=600s
retry 600 all_unsealed "$NS_K" || fail "K: pods did not unseal after the KMIP server came back"
retry 120 has_active "$NS_K" || fail "K: no pod became active after the KMIP server came back"
helm test openbao -n "$NS_K" --timeout 5m --logs | tee "$WORK/helm-test-k2.log"
grep -q 'PASS: sign and verify round trip' "$WORK/helm-test-k2.log" || fail "K: the round trip did not pass after the outage"

log "K: status ConfigMap"
kubectl delete job e2e-status -n "$NS_K" --ignore-not-found
kubectl create job e2e-status --from=cronjob/openbao-status -n "$NS_K"
kubectl wait --for=condition=complete job/e2e-status -n "$NS_K" --timeout=300s
[ "$(kubectl get cm openbao-status -n "$NS_K" -o jsonpath='{.data.unsealMode}')" = kmip ] || fail "K: status.unsealMode is not kmip"
[ "$(kubectl get cm openbao-status -n "$NS_K" -o jsonpath='{.data.sealed}')" = false ] || fail "K: status.sealed is not false"

kmip_status() { kubectl get cm openbao-status -n "$NS_K" -o jsonpath="{.data.$1}"; }
kmip_status_job() { # runs the status Job once; leaves it in place for its logs
  kubectl delete job e2e-status -n "$NS_K" --ignore-not-found
  kubectl create job e2e-status --from=cronjob/openbao-status -n "$NS_K"
}
kmip_job_failed() { [ -n "$(kubectl get job e2e-status -n "$NS_K" -o jsonpath='{.status.failed}')" ]; }
cert_enddate() { kubectl get secret kmip-client-tls -n "$NS_K" -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -enddate | sed 's/^notAfter=//'; }
cert_serial() { kubectl get secret kmip-client-tls -n "$NS_K" -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -serial; }

log "K: certificate expiry is visible: notAfter and days left in the status ConfigMap, from the certificate file only"
[ "$(kmip_status kmipClientCertNotAfter)" = "$(cert_enddate)" ] || fail "K: status.kmipClientCertNotAfter is '$(kmip_status kmipClientCertNotAfter)', the certificate says '$(cert_enddate)'"
days=$(kmip_status kmipClientCertDaysLeft)
{ [ "$days" -ge 85 ] && [ "$days" -le 90 ]; } || fail "K: status.kmipClientCertDaysLeft=$days, expected about 90 for a fresh 90 day certificate"
kubectl get job e2e-status -n "$NS_K" -o jsonpath='{.status.succeeded}' | grep -q 1 || fail "K: the status job did not succeed with 90 days left"
log "K: the status pod mounts the certificate only, not the private key"
kubectl get cronjob openbao-status -n "$NS_K" -o json | jq -e '[.spec.jobTemplate.spec.template.spec.volumes[] | select(.name == "kmip-cert") | .secret.items[].key] == ["tls.crt"]' >/dev/null || fail "K: the status job mounts more than tls.crt"

log "K: warning path: with warnDays above the days left the status job fails, names the date, and OpenBao keeps serving"
helm upgrade openbao "$CHART" -n "$NS_K" -f "$WORK/values-k.yaml" --set unseal.kmip.clientCertificate.warnDays=100 --wait --timeout 10m
kmip_status_job
retry 240 kmip_job_failed || fail "K: the status job did not fail with fewer days left than warnDays"
kubectl logs -n "$NS_K" job/e2e-status -c publish 2>&1 | grep -F "expires at $(cert_enddate)" || fail "K: the failure message does not name the expiry date"
[ "$(kmip_status kmipClientCertDaysLeft)" = "$days" ] || fail "K: the status was not written before the Job failed"
all_unsealed "$NS_K" || fail "K: the expiry warning disturbed the servers"
helm upgrade openbao "$CHART" -n "$NS_K" -f "$WORK/values-k.yaml" --wait --timeout 10m
retry 300 all_unsealed "$NS_K" || fail "K: pods not unsealed after restoring warnDays"

log "K: rotation: the client certificate Secret is replaced, then the pods restart one at a time and each must unseal"
old_serial=$(cert_serial); old_end=$(cert_enddate)
kubectl delete secret kmip-client-tls -n "$NS_K"
retry 180 sh -c "kubectl get secret kmip-client-tls -n $NS_K >/dev/null 2>&1" || fail "K: cert-manager did not re-issue the client certificate Secret"
kubectl wait --for=condition=Ready certificate/kmip-client -n "$NS_K" --timeout=120s
[ "$(cert_serial)" != "$old_serial" ] || fail "K: the client certificate was not rotated"
log "K: new certificate $(cert_serial); the old one ($old_serial) is still valid until every pod has restarted"
for i in 0 1 2; do
  kubectl delete pod "openbao-$i" -n "$NS_K" --wait=true
  retry 300 unsealed "$NS_K" "openbao-$i" || fail "K: openbao-$i did not unseal with the rotated certificate"
  log "K: openbao-$i unsealed with the rotated certificate"
done
retry 120 has_active "$NS_K" || fail "K: no pod became active after the rotation"
kmip_status_job
kubectl wait --for=condition=complete job/e2e-status -n "$NS_K" --timeout=300s
[ "$(kmip_status kmipClientCertNotAfter)" = "$(cert_enddate)" ] || fail "K: the status does not show the rotated certificate's expiry"
log "K: status shows the rotated certificate (notAfter was $old_end, now $(cert_enddate))"
helm test openbao -n "$NS_K" --timeout 5m --logs | tee "$WORK/helm-test-k3.log"
grep -q 'PASS: sign and verify round trip' "$WORK/helm-test-k3.log" || fail "K: the round trip did not pass after the rotation"

log "K: init output holds only PGP ciphertext"
kubectl get cm openbao-init-output -n "$NS_K" -o jsonpath='{.data.init-output\.json}' > "$WORK/init-k.json"
SHARES_K=()
for i in 0 1 2 3 4; do
  ct=$(jq -r ".recovery_keys_b64[$i]" "$WORK/init-k.json")
  printf '%s' "$ct" | base64 -d | gpg --list-packets 2>/dev/null | grep -q 'pubkey enc packet' || fail "K: recovery share $i is not PGP encrypted"
  SHARES_K+=("$(decrypt_b64 "$ct" | base64 | tr -d '\n')")
done
for s in "${SHARES_K[@]}"; do grep -qF "$s" "$WORK/init-k.json" && fail "K: a plaintext share appears in the init output"; done

# ---------------------------------------------------------------- L: kmip, client key created in the cluster (unseal.kmip.csr)
log "L: unseal.kmip.csr: the client key is created inside the cluster, the test CA signs the request the way a KMIP service would"
kubectl create namespace "$NS_L"
kubectl create configmap kmip-ca -n "$NS_L" --from-file=ca.crt="$WORK/kmip-ca.crt"
cat > "$WORK/values-l-base.yaml" <<EOF
tls: {certManager: {issuerRef: {name: e2e-ca, kind: ClusterIssuer}}}
storage: {size: 1Gi}
resources: {requests: {cpu: 50m, memory: 128Mi}, limits: {memory: 512Mi}}
init:
  shares: 5
  threshold: 3
  pgpPublicKeys:
$PGP_YAML
unseal:
  mode: kmip
  kmip:
    clientSecretRef: {name: kmip-client}
    csr:
      enabled: true
      keyType: ecdsa-p256
      # PyKMIP's default policy lets only the identity that created the key (the CN of its client certificate) use it
      subject: {commonName: openbao-unseal}
EOF
cat > "$WORK/values-l-platform.yaml" <<EOF
unseal:
  kmip:
    endpoint: pykmip.$NS_K.svc:5696
    kmsKeyId: "$KMIP_KEY_ID"
    caConfigMapRef: {name: kmip-ca, key: ca.crt}
    serverName: pykmip.$NS_K.svc
    tls12Ciphers: TLS_RSA_WITH_AES_128_CBC_SHA256
EOF

log "L: phase 1: only the request Job and its RBAC are installed, no OpenBao server"
helm install openbao "$CHART" -n "$NS_L" -f "$WORK/values-l-base.yaml" --wait --timeout 5m
kubectl wait --for=condition=complete job/openbao-kmip-csr -n "$NS_L" --timeout=300s || fail "L: the request Job did not complete"
[ -z "$(kubectl get statefulset,deployment,cronjob -n "$NS_L" -o name)" ] || fail "L: phase 1 installed more than the request: $(kubectl get statefulset,deployment,cronjob -n "$NS_L" -o name | tr '\n' ' ')"
[ "$(kubectl get job -n "$NS_L" -o name | tr '\n' ' ')" = "job.batch/openbao-kmip-csr " ] || fail "L: phase 1 ran jobs other than the request Job"
log "L: the Secret holds the private key only; the request is a public ConfigMap"
[ "$(kubectl get secret kmip-client -n "$NS_L" -o json | jq -c '.data | keys')" = '["tls.key"]' ] || fail "L: the Secret does not hold exactly tls.key"
kubectl get cm kmip-client-csr -n "$NS_L" -o jsonpath='{.data.request\.csr}' > "$WORK/l-request.csr"
openssl req -in "$WORK/l-request.csr" -noout -verify 2>&1 | grep -q 'verify OK' || fail "L: the published request does not verify"
openssl req -in "$WORK/l-request.csr" -noout -subject | grep -q 'openbao-unseal' || fail "L: the request lacks the configured subject"
if kubectl get cm -n "$NS_L" -o yaml | grep -q 'PRIVATE KEY'; then fail "L: a private key is in a ConfigMap"; fi
if kubectl logs -n "$NS_L" job/openbao-kmip-csr --all-containers 2>&1 | grep -q 'PRIVATE KEY'; then fail "L: the Job log shows key material"; fi
kubectl logs -n "$NS_L" job/openbao-kmip-csr --all-containers 2>&1 | sed 's/^/[request job] /'

log "L: the request ServiceAccount can create but never read Secrets"
sa="system:serviceaccount:$NS_L:openbao-kmip-csr"
[ "$(kubectl auth can-i create secrets -n "$NS_L" --as="$sa")" = yes ] || fail "L: the request ServiceAccount cannot create Secrets"
for verb in get list watch update patch delete; do
  [ "$(kubectl auth can-i "$verb" secrets -n "$NS_L" --as="$sa" || true)" = no ] || fail "L: the request ServiceAccount may $verb Secrets"
done
log "L: the admission policy lets it write only the one Secret and the one ConfigMap (it may create any name by RBAC)"
# (kubectl exits non-zero on the refusal, so read its output first: pipefail would fail the pipeline)
deny_secret() { local o; o=$(kubectl create secret generic other-name -n "$NS_L" --as="$sa" --dry-run=server 2>&1 || true); case $o in *'may only write the Secret kmip-client'*) return 0;; esac; return 1; }
retry 120 deny_secret || fail "L: the admission policy did not refuse a Secret with another name"
cm_out=$(kubectl create configmap other-name -n "$NS_L" --as="$sa" --dry-run=server 2>&1 || true)
case $cm_out in *'may only write the ConfigMap kmip-client-csr'*) ;; *) fail "L: the admission policy did not refuse a ConfigMap with another name";; esac
log "L: refused, as designed"

log "L: a rerun of the request Job must never replace the key"
uid_before=$(kubectl get secret kmip-client -n "$NS_L" -o jsonpath='{.metadata.uid}/{.metadata.resourceVersion}')
kubectl get job openbao-kmip-csr -n "$NS_L" -o json \
  | jq '.metadata = {name: "openbao-kmip-csr-rerun", namespace: .metadata.namespace} | del(.status, .spec.selector, .spec.template.metadata.labels["batch.kubernetes.io/controller-uid"], .spec.template.metadata.labels["controller-uid"], .spec.template.metadata.labels["batch.kubernetes.io/job-name"], .spec.template.metadata.labels["job-name"])' \
  | kubectl create -f -
rerun_done() { [ -n "$(kubectl get job openbao-kmip-csr-rerun -n "$NS_L" -o jsonpath='{.status.succeeded}{.status.failed}')" ]; }
retry 300 rerun_done || fail "L: the rerun neither completed nor failed"
[ "$(kubectl get job openbao-kmip-csr-rerun -n "$NS_L" -o jsonpath='{.status.succeeded}')" = 1 ] || { kubectl logs -n "$NS_L" job/openbao-kmip-csr-rerun --all-containers 2>&1 | tail -20; fail "L: the rerun failed"; }
kubectl logs -n "$NS_L" job/openbao-kmip-csr-rerun -c publish | grep -q 'nothing was changed' || fail "L: the rerun did not say that it changed nothing"
[ "$(kubectl get secret kmip-client -n "$NS_L" -o jsonpath='{.metadata.uid}/{.metadata.resourceVersion}')" = "$uid_before" ] || fail "L: the rerun changed the Secret"
kubectl delete job openbao-kmip-csr-rerun -n "$NS_L"
log "L: the Secret is untouched (uid and resourceVersion $uid_before)"

sign_with_test_ca "$NS_L" "$WORK/l-request.csr" l-client "$WORK/l-cert.pem"
openssl x509 -in "$WORK/l-cert.pem" -noout -subject | grep -q 'openbao-unseal' || fail "L: the signed certificate lost the subject"

log "L: a certificate for ANOTHER key is refused, before anything is installed"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$WORK/l-other.key" 2>/dev/null
openssl req -new -key "$WORK/l-other.key" -subj "/CN=openbao-unseal" -out "$WORK/l-other.csr"
sign_with_test_ca "$NS_L" "$WORK/l-other.csr" l-other "$WORK/l-other.pem"
rc=0
helm upgrade openbao "$CHART" -n "$NS_L" -f "$WORK/values-l-base.yaml" -f "$WORK/values-l-platform.yaml" \
  --set-file unseal.kmip.csr.certificate="$WORK/l-other.pem" --wait --timeout 5m > "$WORK/l-wrong.out" 2>&1 || rc=$?
[ "$rc" -ne 0 ] || fail "L: a certificate for another key was accepted"
kubectl logs -n "$NS_L" job/openbao-kmip-cert -c verify 2>&1 | tee "$WORK/l-wrong.log"
grep -q 'not issued for the key of the request in ConfigMap kmip-client-csr' "$WORK/l-wrong.log" || fail "L: the refusal does not say why"
[ -z "$(kubectl get statefulset -n "$NS_L" -o name)" ] || fail "L: the servers were installed although the certificate was refused"
[ "$(kubectl get secret kmip-client -n "$NS_L" -o json | jq -c '.data | keys')" = '["tls.key"]' ] || fail "L: the Secret changed although the certificate was refused"
kubectl get cm kmip-client-cert -n "$NS_L" >/dev/null 2>&1 && fail "L: a certificate ConfigMap exists although the certificate was refused"
log "L: refused with the reason; no server installed, the Secret is unchanged"

log "L: phase 2 with the right certificate: the platform installs and OpenBao unseals through KMIP with it"
helm upgrade openbao "$CHART" -n "$NS_L" -f "$WORK/values-l-base.yaml" -f "$WORK/values-l-platform.yaml" \
  --set-file unseal.kmip.csr.certificate="$WORK/l-cert.pem" --wait --timeout 15m
[ "$(kubectl get secret kmip-client -n "$NS_L" -o json | jq -c '.data | keys')" = '["tls.key"]' ] || fail "L: the Secret changed in phase 2: the certificate must not enter it"
[ "$(kubectl get cm kmip-client-cert -n "$NS_L" -o jsonpath='{.data.tls\.crt}')" = "$(cat "$WORK/l-cert.pem")" ] || fail "L: the certificate ConfigMap does not hold the certificate"
retry 300 all_unsealed "$NS_L" || fail "L: pods did not auto-unseal through KMIP with the requested certificate"
retry 120 has_active "$NS_L" || fail "L: no pod became active"
log "L: all 3 pods unsealed through KMIP with a certificate for a key nobody saw"
kubectl get job openbao-kmip-csr -n "$NS_L" >/dev/null 2>&1 && fail "L: the request Job is still there after phase 2"
kubectl get job openbao-kmip-cert -n "$NS_L" >/dev/null 2>&1 && fail "L: the install hook Job is still there"
if kubectl get sa -n "$NS_L" -o name | grep -q 'kmip-c'; then fail "L: a request ServiceAccount is still there"; fi
if kubectl get role,rolebinding -n "$NS_L" -o name | grep -q 'kmip-c'; then fail "L: request RBAC is still there"; fi
[ -z "$(kubectl get validatingadmissionpolicy,validatingadmissionpolicybinding -o name | grep -E "/$NS_L-openbao-[0-9a-f]{8}-kmip-csr$" || true)" ] || fail "L: a request admission policy is still there"
log "L: the request Job, its ServiceAccounts, RBAC and admission policies are gone"
if kubectl get cm -n "$NS_L" -o yaml | grep -q 'PRIVATE KEY'; then fail "L: a private key is in a ConfigMap after phase 2"; fi

log "L: no ServiceAccount of the release may read or change the Secret kmip-client (SubjectAccessReviews, every ServiceAccount of the namespace)"
n_sa=0
for sa_name in $(kubectl get sa -n "$NS_L" -o jsonpath='{.items[*].metadata.name}'); do
  n_sa=$((n_sa + 1))
  for verb in get list watch patch update delete; do
    [ "$(kubectl auth can-i "$verb" secret/kmip-client -n "$NS_L" --as="system:serviceaccount:$NS_L:$sa_name" || true)" = no ] \
      || fail "L: ServiceAccount $sa_name may $verb the Secret kmip-client"
  done
done
[ "$n_sa" -ge 3 ] || fail "L: only $n_sa ServiceAccounts were checked"
log "L: $n_sa ServiceAccounts checked, none may get, list, watch, patch, update or delete the Secret"

log "L: a second valid certificate for the same key replaces the first: the pods restart and OpenBao unseals again"
old_serial_l=$(openssl x509 -in "$WORK/l-cert.pem" -noout -serial)
kubectl delete certificaterequest l-client -n "$NS_L"
sign_with_test_ca "$NS_L" "$WORK/l-request.csr" l-client2 "$WORK/l-cert2.pem"
new_serial_l=$(openssl x509 -in "$WORK/l-cert2.pem" -noout -serial)
[ "$old_serial_l" != "$new_serial_l" ] || fail "L: the second certificate has the same serial"
pods_before=$(kubectl get pod -n "$NS_L" -l app.kubernetes.io/component=server -o jsonpath='{range .items[*]}{.metadata.uid}{"\n"}{end}' | sort | tr '\n' ' ')
helm upgrade openbao "$CHART" -n "$NS_L" -f "$WORK/values-l-base.yaml" -f "$WORK/values-l-platform.yaml" \
  --set-file unseal.kmip.csr.certificate="$WORK/l-cert2.pem" --wait --timeout 15m
pods_after=$(kubectl get pod -n "$NS_L" -l app.kubernetes.io/component=server -o jsonpath='{range .items[*]}{.metadata.uid}{"\n"}{end}' | sort | tr '\n' ' ')
[ "$pods_before" != "$pods_after" ] || fail "L: the pods were not restarted for the new certificate"
retry 300 all_unsealed "$NS_L" || fail "L: pods did not unseal with the second certificate"
retry 120 has_active "$NS_L" || fail "L: no pod became active with the second certificate"
for i in 0 1 2; do
  [ "$(kubectl exec -n "$NS_L" "openbao-$i" -c openbao -- cat /openbao/unseal/kmip/client/tls.crt | openssl x509 -noout -serial)" = "$new_serial_l" ] \
    || fail "L: openbao-$i does not run with the second certificate"
done
log "L: all pods run with the second certificate ($new_serial_l) and are unsealed"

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
log "C: scanning every Secret of the three release namespaces"
scan_secrets() { # prints "ns/name" of each Secret holding a known share or a token-shaped value
  local ns name
  for ns in "$NS_A" "$NS_B" "$NS_K"; do
    for name in $(kubectl get secret -n "$ns" -o name | sed 's#secret/##'); do
      # unseal-token and root-bao-ca are the operator-supplied credential references of mode transit, by design
      [ "$ns/$name" = "$NS_B/unseal-token" ] && continue
      # the KMIP client and server certificates are the operator-supplied credential references of mode kmip, by design
      case "$ns/$name" in "$NS_K/kmip-client-tls"|"$NS_K/kmip-server-tls") continue;; esac
      case $name in sh.helm.release.*) continue;; esac
      kubectl get secret "$name" -n "$ns" -o json | jq -r '.data // {} | to_entries[] | .value' | while read -r v; do
        d=$(printf '%s' "$v" | base64 -d 2>/dev/null || true)
        for s in "${SHARES_A[@]}" "${SHARES_B[@]}" "${SHARES_K[@]}"; do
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
