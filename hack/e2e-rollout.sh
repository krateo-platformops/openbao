#!/usr/bin/env bash
# End-to-end: rolling updates, and self-initialisation with the KMIP certificate requested in the cluster. For a kind cluster
# like the one of hack/e2e.sh (hack/kind-config.yaml). Needs: kubectl, helm, gpg, jq, base64, openssl. Everything secret is throwaway.
#
#   upgrade   the previous release is updated to this chart, rolled back (also from an update that stands still) and updated
#             again: same key, one server down at a time
#   selfinit  selfInit together with unseal.kmip.csr, in two phases; the store then serves examples/audit-checkpoint-signer.yaml,
#             asked by the steps of the released chart krateo-audit-worm
#   refused   a rolling restart, the active server first, while the key service answers but refuses the seal key: it stops at the
#             first server, the two others stay open and sign, evictions are refused; with the key back it finishes with no human
#   away      the same while the key service does not answer at all, a standby first
#   takeover  as "away", but the active server is restarted first, so another one has to take over without the key service. Signing
#             may pause (a known limit, docs/design.md "Readiness"): at most TAKEOVER_LIMIT, and it must come back by itself
#   drain     two servers sealed: a node drain does not take away the last open one, and may take the sealed ones
#   closed    all three servers sealed: none is ready, none holds up a node drain, all open again when the key is back
#   restart   openbao-2 is gone for long and openbao-0 restarts: it opens without waiting for openbao-2, and the store signs
#   emptied   openbao-2 is gone and openbao-0 comes back with an empty volume: it joins and never initialises; with openbao-2 back
#             it is one store again, with the same key
#   first     first installation while openbao-2 is kept away: nothing is initialised until openbao-2 answers, then exactly one store
#   backup    the chart's own snapshots in a test S3 server; all three volumes are deleted; the README's way back: a new store, the
#             restore, then the same cluster id, 300 records and 5 versions of the key. A damaged file is refused before that (not in the default list)
#   stopped   the S3 server goes away: the status line and the Alert on it say that there are no backups any more, and also when the
#             time cannot be read; with a fresh backup they say nothing (not in the default list, needs "backup")
#   retained  storage.protectFromDeletion refuses to delete the claims and the namespace, also after helm uninstall and when switched
#             off. Then, without it, on a storage class that keeps volumes: the namespace is deleted, and a new installation on the
#             kept volumes is the same store; with the usual class the volumes are gone (not in the default list)
#   phaseone  a release with the certificate request goes back to its first phase, which has no servers: claims and rule stay, and the
#             second phase finds the same store (not in the default list, needs "selfinit")
#   login     backup.s3.login and requireLogin: without the login no new store is made and the check says what is missing; with it the
#             same command goes through. The login may not delete. Changed, unreadable and refused logins (not in the default list)
#   certificate  the client certificate runs out: an Alert before, running servers go on, a restarted one stays closed, and the
#             renewal for the same request opens it again (about 45 minutes; not in the default list, needs "login")
#   shamir    first installation with --wait, restore of a snapshot and new shares, with sealed servers opened by hand through their
#             internal names; a rolling restart waits at each server until it is unsealed
#
# At the end, whatever the steps were: the logs of every container that ran in a bao- namespace, also of Pods that are long gone, are
# searched for secrets, one row per container (hack/log-secrets.py). LOG_SEARCH=false leaves it out.
#
# STEPS="selfinit refused" runs some of them ("refused", "away", "takeover", "drain", "closed",
# "restart" and "emptied" need "selfinit"). CHART=<dir> tests another chart tree.
set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
CHART=${CHART:-$("$here/hack/stamp.sh")}
WORK=$(mktemp -d)
export GNUPGHOME="$WORK/gnupg"; mkdir -m 700 "$GNUPGHOME"
# shellcheck source=hack/e2e-lib.sh
. "$here/hack/e2e-lib.sh"
PREVIOUS_VERSION=${PREVIOUS_VERSION:-0.2.1}
AUDIT_WORM_VERSION=${AUDIT_WORM_VERSION:-0.2.11}
STEPS=${STEPS:-upgrade selfinit refused away takeover drain closed restart emptied first shamir}
HOLD=${HOLD:-150}   # seconds a stopped rollout is watched
TAKEOVER_LIMIT=${TAKEOVER_LIMIT:-180}   # seconds; the documented pause is about two minutes
ESO_VERSION=${ESO_VERSION:-2.15.0}
LOG_SEARCH=${LOG_SEARCH:-true}   # search all container logs for secrets at the end
SETTLE=${SETTLE:-600}   # seconds a step waits for the rollout of the step before (the kubelet's longest restart pause is 5 minutes)
NS_K=e2e-kmip; NS_U=bao-upgrade; NS_I=bao-selfinit; NS_S=bao-shamir; NS_F=bao-first; NS_B=bao-backup; NS_R=bao-retained; NS_3=e2e-s3; NS_L=bao-login; NS_C=krateo-system   # NS_C: where the example's consumers live
EXAMPLE="$here/examples/audit-checkpoint-signer.yaml"
KEY=audit-checkpoint; HEAD=secret/data/audit-worm/head

# ---------------------------------------------------------------- helpers
# CALL_LIMIT (for the samplers): the client gives up after that time, so that a server that hangs is seen as one that does not answer
bao0() { local ns=$1 pod=$2; shift 2; kubectl exec -n "$ns" "$pod" -c openbao -- ${CALL_LIMIT:+env "BAO_CLIENT_TIMEOUT=$CALL_LIMIT" BAO_MAX_RETRIES=0} "$@" </dev/null; }
uid() { kubectl get pod "openbao-$2" -n "$1" -o jsonpath='{.metadata.uid}' 2>/dev/null || true; }
ready() { [ "$(kubectl get pod "openbao-$2" -n "$1" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ]; }
is_open() { bao0 "$1" "openbao-$2" bao status -format=json 2>/dev/null | jq -e '.initialized == true and .sealed == false' >/dev/null 2>&1; }
closed_count() { local i n=0; for i in 0 1 2; do is_open "$1" "$i" || n=$((n + 1)); done; echo "$n"; }
server_state() { # one line per server
  local i; for i in 0 1 2; do
    echo "openbao-$i ready=$(ready "$1" "$i" && echo yes || echo no) restarts=$(kubectl get pod "openbao-$i" -n "$1" -o jsonpath='{.status.containerStatuses[0].restartCount}' 2>/dev/null) status=$(bao0 "$1" "openbao-$i" bao status -format=json 2>/dev/null | jq -c '{initialized,sealed}' 2>/dev/null || true)"
  done
}
# consumer_token NS SERVICEACCOUNT ROLE AUDIENCE: a short lived token of a consumer role, through an open server
consumer_token() {
  local jwt i; jwt=$(kubectl create token "$2" -n "$NS_C" --duration=10m --audience="$4") || return 1
  for i in 0 1 2; do is_open "$1" "$i" && { bao0 "$1" "openbao-$i" bao write -field=token auth/kubernetes/login role="$3" jwt="$jwt"; return; }; done
  return 1
}
bao_as() { # NS TOKEN args...: bao with that token, on an open server
  local ns=$1 t=$2 i; shift 2
  for i in 0 1 2; do is_open "$ns" "$i" && { bao0 "$ns" "openbao-$i" env "BAO_TOKEN=$t" bao "$@"; return; }; done
  return 1
}
MSG=$(printf 'e2e head' | base64)
# signs NS PEM-FILE: the seal role signs, and openssl accepts the signature with the public key kept in the file
signs() {
  local t sig; t=$(consumer_token "$1" krateo-audit-worm-seal consumer-audit-seal audit-worm-sign) || return 1
  sig=$(bao_as "$1" "$t" write -field=signature "transit/sign/$KEY/sha2-256" input="$MSG" marshaling_algorithm=asn1 key_version=1) || return 1
  printf '%s' "$sig" | cut -d: -f3 | base64 -d > "${SIG:-$WORK/sig.der}"
  printf 'e2e head' | openssl dgst -sha256 -verify "$2" -signature "${SIG:-$WORK/sig.der}" >/dev/null
}
public_key() { # NS
  local t; t=$(consumer_token "$1" krateo-audit-worm-seal consumer-audit-seal audit-worm-sign) || return 1
  bao_as "$1" "$t" read -format=json "transit/keys/$KEY" | jq -r '.data.keys["1"].public_key'
}
# sealed_by_name NS FROM TO: is TO sealed, asked from the server FROM through the internal Service
sealed_by_name() { bao0 "$1" "openbao-$2" bao status -address="https://openbao-$3.openbao-internal.$1.svc:8200" -format=json 2>/dev/null | jq -r .sealed; }
# status_line NS: one run of the chart's status Job; prints the line the alert reads
status_line() {
  kubectl delete job e2e-status -n "$1" --ignore-not-found >/dev/null
  # without its owner: the CronJob's history limit would remove this Job as soon as a scheduled run ends
  kubectl create job e2e-status --from=cronjob/openbao-status -n "$1" --dry-run=client -o json | jq 'del(.metadata.ownerReferences)' | kubectl create -n "$1" -f - >/dev/null || return 1
  # into a file first: `kubectl logs | grep -q` fails under pipefail when it matches, and while a later container still waits
  has_line() { kubectl logs -n "$1" job/e2e-status -c collect > "$WORK/status.log" 2>/dev/null; grep -q '"msg":"openbao status"' "$WORK/status.log"; }
  retry 180 has_line "$1" || { kubectl describe pod -n "$1" -l job-name=e2e-status | tail -n 25 >&2; cat "$WORK/status.log" >&2; return 1; }
  grep '"msg":"openbao status"' "$WORK/status.log"
}
# settled STEP NS: control before a step: the last rollout is finished, all servers are open and they sign. A step that broke off
# may have left a rollout behind that would restart servers in the middle of this one. A rollout that never finishes is a FAIL here.
settled() {
  kubectl rollout status statefulset/openbao -n "$2" --timeout="${SETTLE}s" >/dev/null || { server_state "$2" | sed "s/^/[$1, not settled] /"; fail "$1: control: the rollout of the step before did not finish within $SETTLE s"; }
  retry 300 all_unsealed "$2" || fail "$1: control: not all servers are open before the test"
  retry 120 has_active "$2" || fail "$1: control: no active server before the test"
  retry 60 signs "$2" "$WORK/i.pem" || fail "$1: control: no signature before the test"
}
# helm_test NS: the chart's own test; the consumer must sign and the outsider must be refused. Prints what its pods said.
helm_test() {
  local rc=0 p; helm test openbao -n "$1" --timeout 5m > "$WORK/helm-test.out" 2>&1 || rc=$?
  for p in consumer outsider; do kubectl logs -n "$1" "openbao-conformance-$p" 2>&1 | sed "s/^/[helm test $p] /" || true; done > "$WORK/helm-test.log"
  cat "$WORK/helm-test.log"
  [ "$rc" -eq 0 ] && grep -q 'PASS: sign and verify round trip' "$WORK/helm-test.log" && grep -q 'PASS: the non-consumer ServiceAccount was refused' "$WORK/helm-test.log" && return 0
  tail -n 5 "$WORK/helm-test.out"; return 1
}
# probe_login NS AUDIENCE(empty: the default token): the probe's consumer signs in with a token for that audience; the answer is in login.out
probe_login() {
  local jwt opt=(); [ -z "$2" ] || opt=(--audience="$2")
  jwt=$(kubectl create token openbao-conformance-consumer -n "$1" --duration=10m "${opt[@]}") || return 1
  bao0 "$1" openbao-0 bao write -field=token auth/kubernetes/login role=consumer-conformance-probe jwt="$jwt" > "$WORK/login.token" 2> "$WORK/login.err"
}
login_refused() { probe_login "$1" "$2" && return 1; grep -Eq 'permission denied|invalid audience' "$WORK/login.err" && return 0; cat "$WORK/login.err"; return 1; }
# probe_pod_refused NS AUDIENCE: the chart's own consumer pod, with nothing changed but its name and the audience of its token, must be refused
probe_pod_refused() {
  kubectl delete pod e2e-probe-audience -n "$1" --ignore-not-found --wait=true >/dev/null
  helm get hooks openbao -n "$1" > "$WORK/hooks.yaml" || return 1
  kubectl create --dry-run=client -o json -n "$1" -f "$WORK/hooks.yaml" | jq -s --arg a "$2" '
    [.[] | if .kind == "List" then .items[] else . end] | map(select(.kind == "Pod" and .metadata.name == "openbao-conformance-consumer")) | first
    | .metadata.name = "e2e-probe-audience" | del(.metadata.annotations)
    | (.spec.volumes[] | select(.name == "consumer-token") | .projected.sources[0].serviceAccountToken.audience) = $a' > "$WORK/probe.json" || return 1
  [ "$(jq -r '[.spec.volumes[].projected.sources[0].serviceAccountToken.audience // empty] | join(",")' "$WORK/probe.json")" = "$2" ] || { echo "the probe pod has no token for an audience to change"; return 1; }
  kubectl create -n "$1" -f "$WORK/probe.json" >/dev/null || return 1
  probe_ended() { case "$(kubectl get pod e2e-probe-audience -n "$1" -o jsonpath='{.status.phase}')" in Failed|Succeeded) return 0;; esac; return 1; }
  retry 120 probe_ended "$1" || return 1
  kubectl logs -n "$1" e2e-probe-audience > "$WORK/probe.log" 2>&1; sed 's/^/[probe, wrong audience] /' "$WORK/probe.log"
  [ "$(kubectl get pod e2e-probe-audience -n "$1" -o jsonpath='{.status.phase}')" = Failed ] && grep -q 'FAIL: the consumer could not log in' "$WORK/probe.log" && grep -Eq 'permission denied|invalid audience' "$WORK/probe.log"
}
# evict NS N: asks for the eviction of a server (dry run) and prints the answer
evict() {
  jq -nc --arg n "openbao-$2" --arg ns "$1" '{apiVersion:"policy/v1",kind:"Eviction",metadata:{name:$n,namespace:$ns},deleteOptions:{dryRun:["All"]}}' \
    | kubectl create --raw "/api/v1/namespaces/$1/pods/openbao-$2/eviction" -f - 2>&1 || true
}
evictable() { case "$(evict "$1" "$2")" in *Success*) return 0;; esac; return 1; }
budget_refuses() { case "$(evict "$1" "$2")" in *"disruption budget"*) return 0;; esac; return 1; }
# watch_closed NS FILE: writes the highest number of servers closed at the same time, until killed
watch_closed() { local m=0 c; echo 0 > "$2"; while :; do c=$(closed_count "$1"); [ "$c" -le "$m" ] || { m=$c; echo "$m" > "$2"; }; sleep 1; done; }
watch_start() { watch_closed "$1" "$WORK/closed" & WATCH=$!; trap 'kill "$WATCH" 2>/dev/null || true; seal_key active >/dev/null 2>&1 || true' EXIT; }
watch_end() { kill "$WATCH" 2>/dev/null || true; wait "$WATCH" 2>/dev/null || true; cat "$WORK/closed"; }

# answer NS N: open, sealed, or no-answer (gone, not started, or hanging)
answer() { case "$(CALL_LIMIT=5s bao0 "$1" "openbao-$2" bao status -format=json 2>/dev/null | jq -r 'if .initialized and .sealed == false then "open" elif .sealed then "sealed" else "" end' 2>/dev/null)" in open) echo open;; sealed) echo sealed;; *) echo no-answer;; esac; }
active_server() { kubectl get pod -n "$1" -l openbao-active=true -o jsonpath='{.items[*].metadata.name}'; }
# make_active STEP NS N: restarts the two others until openbao-N is the active server; the key service must be there. Both at once:
# a leader that stops hands over to the first up-to-date voter in the member list, so restarting only the leader can go back and
# forth between two servers for ever.
make_active() {
  local k a i others=()
  for i in 0 1 2; do [ "$i" = "$3" ] || others+=("openbao-$i"); done
  for k in $(seq 1 15); do
    a=$(active_server "$2"); [ "$a" != "openbao-$3" ] || { log "$1: openbao-$3 is the active server (after $((k - 1)) restarts)"; return 0; }
    kubectl delete pod "${others[@]}" -n "$2" --wait=true >/dev/null; settled "$1" "$2"
  done
  fail "$1: control: openbao-$3 did not become the active server"
}
# sign_sampler NS PEM FILE: one line per attempt, "<seconds> ok|no", until killed
sign_sampler() { SIG="$WORK/sampler.der"; CALL_LIMIT=5s; while :; do if signs "$1" "$2" 2>/dev/null; then echo "$SECONDS ok"; else echo "$SECONDS no"; fi >> "$3"; sleep 1; done; }
# longest_gap FILE FROM TO: the longest time without a signature between two moments
longest_gap() { awk -v l="$2" -v e="$3" 'BEGIN{m=0} $2=="ok" && $1>=l && $1<=e {if($1-l>m)m=$1-l; l=$1} END{if(e-l>m)m=e-l; print m}' "$1"; }
# seal_key active|refused: the KMIP server goes on answering, but encrypts and decrypts nothing with a deactivated key
seal_key() {
  local state=2; [ "$1" = active ] || state=3
  kubectl exec -i -n "$NS_K" deploy/pykmip -- python - "$KMIP_KEY_ID" "$state" "$1" <<'PY'
import sqlite3, sys
from kmip import enums
from kmip.pie import client
uid, state, want = sys.argv[1], int(sys.argv[2]), sys.argv[3]
db = sqlite3.connect("/data/pykmip.db", timeout=30)
tables = [t for (t,) in db.execute("select name from sqlite_master where type='table'")
          if "state" in [c[1] for c in db.execute("pragma table_info(%s)" % t)]]
assert len(tables) == 1, tables
assert db.execute("update %s set state=? where uid=?" % tables[0], (state, uid)).rowcount == 1
db.commit()
c = client.ProxyKmipClient(hostname="pykmip", port=5696, cert="/certs/client/tls.crt", key="/certs/client/tls.key",
                           ca="/certs/server/ca.crt", ssl_version="PROTOCOL_TLSv1_2")
with c:
    c.get_attributes(uid, ["Object Type"])   # answered in both states
    try:
        c.encrypt(b"0" * 16, uid=uid, cryptographic_parameters={"cryptographic_algorithm": enums.CryptographicAlgorithm.AES,
                  "block_cipher_mode": enums.BlockCipherMode.GCM, "tag_length": 16}, iv_counter_nonce=b"0" * 12)
        have = "active"
    except Exception as e:
        have = "refused"
        print("key service: " + str(e)[:160])
print("seal key is " + have)
sys.exit(0 if have == want else 1)
PY
}
key_service() { # up|down
  if [ "$1" = up ]; then
    kubectl scale deploy/pykmip -n "$NS_K" --replicas=1 >/dev/null; kubectl rollout status deploy/pykmip -n "$NS_K" --timeout=600s >/dev/null
  else
    kubectl scale deploy/pykmip -n "$NS_K" --replicas=0 >/dev/null; kubectl wait --for=delete pod -l app=pykmip -n "$NS_K" --timeout=120s >/dev/null
  fi
}
kmip_values() { cat <<EOF
unseal:
  mode: kmip
  kmip:
    endpoint: pykmip.$NS_K.svc:5696
    kmsKeyId: "$KMIP_KEY_ID"
    clientSecretRef: {name: kmip-client}
    caConfigMapRef: {name: kmip-ca, key: ca.crt}
    serverName: pykmip.$NS_K.svc
    tls12Ciphers: TLS_RSA_WITH_AES_128_CBC_SHA256
EOF
}
common_values() { cat <<EOF
tls: {certManager: {issuerRef: {name: e2e-ca, kind: ClusterIssuer}}}
storage: {size: 1Gi}
resources: {requests: {cpu: 50m, memory: 128Mi}, limits: {memory: 512Mi}}
EOF
}

# ---------------------------------------------------------------- the steps
# shared_names NS: what the release in NS has outside its namespace, for the sign-in and at its consumers, one per line
shared_names() {
  kubectl get clusterrolebinding,role,rolebinding -A -o json | jq -r --arg ns "$1" '.items[] | select(.metadata.namespace != $ns)
    | select(any(.subjects[]?; .namespace == $ns) or (.kind == "Role" and (.metadata.name | test("^openbao-ca-" + $ns + "$|^" + $ns + "-openbao-[0-9a-f]{8}-ca$"))))
    | [.kind, (.metadata.namespace // "-"), .metadata.name] | join(" ")' | sort
}
# old_names NS: exactly the names of PREVIOUS_VERSION, nothing left of the new ones
old_names() {
  [ "$(shared_names "$1")" = "$(printf '%s\n' "ClusterRoleBinding - $1-openbao-auth-delegator" "Role $NS_C openbao-ca-$1" "RoleBinding $NS_C openbao-ca-$1" | sort)" ]
}
new_names() {
  [ "$(shared_names "$1" | sed -E 's/-[0-9a-f]{8}-/-HASH-/')" = "$(printf '%s\n' "ClusterRoleBinding - $1-openbao-HASH-auth-delegator" "Role $NS_C $1-openbao-HASH-ca" "RoleBinding $NS_C $1-openbao-HASH-ca" | sort)" ]
}
step_upgrade() {
  kubectl create namespace "$NS_U"
  kubectl create configmap kmip-ca -n "$NS_U" --from-file=ca.crt="$WORK/kmip-ca.crt"
  kubectl get secret kmip-client-tls -n "$NS_K" -o json | jq '{apiVersion,kind,type,metadata:{name:"kmip-client"},data}' | kubectl apply -n "$NS_U" -f - >/dev/null
  { common_values; kmip_values; printf 'init:\n  pgpPublicKeys:\n%s' "$PGP_YAML"; } > "$WORK/values-u.yaml"
  helm install openbao oci://ghcr.io/krateo-platformops/charts/openbao --version "$PREVIOUS_VERSION" -n "$NS_U" -f "$WORK/values-u.yaml" -f "$EXAMPLE" --wait --timeout 15m >/dev/null
  retry 300 all_unsealed "$NS_U" || fail "upgrade: $PREVIOUS_VERSION did not open"
  public_key "$NS_U" > "$WORK/u.pem"
  signs "$NS_U" "$WORK/u.pem" || fail "upgrade: $PREVIOUS_VERSION does not sign"
  old_names "$NS_U" || { shared_names "$NS_U"; fail "upgrade: control: $PREVIOUS_VERSION has other shared objects than expected"; }
  local old m; old=$(uid "$NS_U" 0)
  watch_start "$NS_U"
  helm upgrade openbao "$CHART" -n "$NS_U" -f "$WORK/values-u.yaml" -f "$EXAMPLE" --wait --timeout 15m >/dev/null || fail "upgrade: helm upgrade from $PREVIOUS_VERSION"
  m=$(watch_end)
  retry 120 all_unsealed "$NS_U" || fail "upgrade: not all servers are open after the update"
  [ "$(uid "$NS_U" 0)" != "$old" ] || fail "upgrade: the servers were not restarted"
  log "upgrade: at most $m server(s) closed at the same time"
  [ "$m" -le 1 ] || fail "upgrade: $m servers were closed at the same time"
  signs "$NS_U" "$WORK/u.pem" || fail "upgrade: the old public key does not verify a new signature"
  new_names "$NS_U" || { shared_names "$NS_U"; fail "upgrade: the update left an old name, or a new one is missing"; }
  log "upgrade: back to $PREVIOUS_VERSION"
  helm rollback openbao 1 -n "$NS_U" --wait --timeout 15m >/dev/null || fail "upgrade: helm rollback to $PREVIOUS_VERSION"
  retry 300 all_unsealed "$NS_U" || fail "upgrade: not all servers are open after the way back"
  case "$(kubectl get sts openbao -n "$NS_U" -o jsonpath='{.metadata.labels.helm\.sh/chart}')" in "openbao-$PREVIOUS_VERSION") ;; *) fail "upgrade: the way back did not bring $PREVIOUS_VERSION";; esac
  signs "$NS_U" "$WORK/u.pem" || fail "upgrade: no valid signature after the way back"
  old_names "$NS_U" || { shared_names "$NS_U"; fail "upgrade: the way back left a new name, or an old one is missing"; }
  # planted: a Role with a new name left at the consumers has to be noticed
  kubectl create role "$NS_U-openbao-00000000-ca" -n "$NS_C" --verb=get --resource=configmaps --resource-name=planted >/dev/null
  old_names "$NS_U" && fail "upgrade: control: a Role left behind at the consumers is not noticed"
  kubectl delete role "$NS_U-openbao-00000000-ca" -n "$NS_C" >/dev/null
  log "upgrade: after the way back one sign-in binding and the Role at the consumers, both with the old names; a planted leftover was noticed"
  log "upgrade: an update that stands still because the key service refuses the key, and the way back from there"
  local u0 u1 u2; u0=$(uid "$NS_U" 0); u1=$(uid "$NS_U" 1); u2=$(uid "$NS_U" 2)
  seal_key refused
  helm upgrade openbao "$CHART" -n "$NS_U" -f "$WORK/values-u.yaml" -f "$EXAMPLE" --timeout 15m >/dev/null || fail "upgrade: helm upgrade without --wait"
  sleep 60
  [ "$(uid "$NS_U" 2)" != "$u2" ] && ! is_open "$NS_U" 2 || fail "upgrade: control: the update did not stand still at openbao-2"
  server_state "$NS_U" | sed 's/^/[update stands still] /'
  [ "$(uid "$NS_U" 0) $(uid "$NS_U" 1)" = "$u0 $u1" ] && is_open "$NS_U" 0 && is_open "$NS_U" 1 || fail "upgrade: the update from $PREVIOUS_VERSION went on past a sealed server"
  helm rollback openbao 1 -n "$NS_U" --timeout 15m >/dev/null || fail "upgrade: helm rollback from an update that stands still"
  # nobody deletes a pod: the server that did not open is replaced by the way back itself (podManagementPolicy: Parallel)
  revision() { kubectl get pod "openbao-$1" -n "$NS_U" -o jsonpath='{.metadata.labels.controller-revision-hash}' 2>/dev/null; }
  went_back() { [ -n "$(revision 2)" ] && [ "$(revision 2)" = "$(revision 0)" ] && api_up "$NS_U" openbao-2; }
  retry 180 went_back || fail "upgrade: the way back did not replace openbao-2 by itself"
  sleep 60
  server_state "$NS_U" | sed 's/^/[way back] /'
  is_open "$NS_U" 2 && fail "upgrade: control: openbao-2 is open although the key service refuses the key"
  [ "$(uid "$NS_U" 0) $(uid "$NS_U" 1)" = "$u0 $u1" ] || fail "upgrade: the way back restarted a server that had not been updated"
  signs "$NS_U" "$WORK/u.pem" || fail "upgrade: the two open servers do not sign after the way back"
  old_names "$NS_U" || { shared_names "$NS_U"; fail "upgrade: the second way back left a new name, or an old one is missing"; }
  seal_key active
  retry 300 all_unsealed "$NS_U" || fail "upgrade: openbao-2 did not open after the way back with the key back"
  helm upgrade openbao "$CHART" -n "$NS_U" -f "$WORK/values-u.yaml" -f "$EXAMPLE" --wait --timeout 15m >/dev/null || fail "upgrade: the second update"
  retry 120 all_unsealed "$NS_U" || fail "upgrade: not all servers are open after the second update"
  signs "$NS_U" "$WORK/u.pem" || fail "upgrade: no valid signature after the second update"
  helm_test "$NS_U" || fail "upgrade: helm test"
  helm uninstall openbao -n "$NS_U" --wait >/dev/null   # makes room for the other releases
}

step_selfinit() {
  kubectl create namespace "$NS_I"
  kubectl create configmap kmip-ca -n "$NS_I" --from-file=ca.crt="$WORK/kmip-ca.crt"
  { common_values; cat <<EOF
init: {enabled: false}
selfInit: {enabled: true, repairRoles: [{name: head, kvPath: audit-worm/head}]}
unseal:
  mode: kmip
  kmip:
    clientSecretRef: {name: kmip-client}
    # PyKMIP lets only the identity that created the key (the CN of its client certificate) use it
    csr: {enabled: true, keyType: ecdsa-p256, subject: {commonName: openbao-unseal}}
EOF
  } > "$WORK/values-i1.yaml"
  kmip_values > "$WORK/values-i2.yaml"
  log "selfinit: phase 1, only the certificate request"
  helm install openbao "$CHART" -n "$NS_I" -f "$WORK/values-i1.yaml" -f "$EXAMPLE" --wait --timeout 5m >/dev/null
  kubectl wait --for=condition=complete job/openbao-kmip-csr -n "$NS_I" --timeout=300s >/dev/null || fail "selfinit: the request Job did not complete"
  [ "$(kubectl get statefulset,cronjob,job -n "$NS_I" -o name | tr '\n' ' ')" = "job.batch/openbao-kmip-csr " ] || fail "selfinit: phase 1 installed more than the request"
  kubectl get cm openbao-initialised -n "$NS_I" >/dev/null 2>&1 && fail "selfinit: phase 1 wrote the mark of an initialised store"
  kubectl get cm kmip-client-csr -n "$NS_I" -o jsonpath='{.data.request\.csr}' > "$WORK/i.csr"
  sign_with_test_ca "$NS_I" "$WORK/i.csr" i-client "$WORK/i-cert.pem" >/dev/null
  log "selfinit: phase 2, the signed certificate; the store opens and initialises itself"
  local rc=0 i ids
  helm upgrade openbao "$CHART" -n "$NS_I" -f "$WORK/values-i1.yaml" -f "$WORK/values-i2.yaml" -f "$EXAMPLE" \
    --set-file unseal.kmip.csr.certificate="$WORK/i-cert.pem" --wait --timeout 15m >"$WORK/i2.out" 2>&1 || rc=$?
  ids=$(for i in 0 1 2; do bao0 "$NS_I" "openbao-$i" bao status -format=json 2>/dev/null | jq -r '.cluster_id // "closed"' || true; done | sort | uniq -c | awk '{print $1 "x" $2}' | tr '\n' ' ')
  case "$ids" in "3x"*) ;; *) fail "selfinit: the servers do not share one store: $ids";; esac
  case "$ids" in *closed*) fail "selfinit: the servers did not open by themselves: $ids";; esac
  [ "$rc" -eq 0 ] || { tail -n 5 "$WORK/i2.out"; kubectl logs -n "$NS_I" job/openbao-mark --tail=10 2>&1 || true; fail "selfinit: phase 2 did not finish"; }
  kubectl get cm openbao-initialised -n "$NS_I" >/dev/null || fail "selfinit: no mark after the first success"
  kubectl get cm openbao-init-output -n "$NS_I" >/dev/null 2>&1 && fail "selfinit: an output of a manual initialisation exists"
  [ "$(kubectl get secret kmip-client -n "$NS_I" -o json | jq -c '.data | keys')" = '["tls.key"]' ] || fail "selfinit: the Secret does not hold exactly the private key"
  log "selfinit: one store, three voters, one mark, no recovery parts"
  probe_login "$NS_I" audit-worm-sign || fail "selfinit: the probe's consumer cannot sign in with a token for the declared audience: $(cat "$WORK/login.err")"
  login_refused "$NS_I" another-audience || fail "selfinit: the server does not check the audience: a token for another one was not refused"
  login_refused "$NS_I" "" || fail "selfinit: the server does not check the audience: the default token was not refused"
  rm -f "$WORK/login.token"; log "selfinit: the probe's consumer: declared audience accepted, another one and the default token refused"

  log "selfinit: the released chart krateo-audit-worm $AUDIT_WORM_VERSION with the names of the example: its own steps against this store"
  helm pull oci://ghcr.io/krateo-platformops/charts/krateo-audit-worm --version "$AUDIT_WORM_VERSION" -d "$WORK" >/dev/null 2>&1 || fail "selfinit: krateo-audit-worm $AUDIT_WORM_VERSION cannot be pulled"
  audit_worm() { # AUDIENCE TEMPLATE...
    local a=$1 t s=(); shift; for t in "$@"; do s+=(-s "templates/$t"); done
    helm template krateo-audit-worm "$WORK/krateo-audit-worm-$AUDIT_WORM_VERSION.tgz" -n "$NS_C" "${s[@]}" -f - <<EOF
checkpoint:
  enabled: true
  signer:
    transit:
      address: https://openbao.$NS_I.svc:8200
      keyName: $KEY
      auth: {sealRole: consumer-audit-seal, verifyRole: consumer-audit-verify, audience: $a}
      tls: {caConfigMapName: openbao-ca}
EOF
  }
  audit_worm audit-worm-sign configmap-scripts.yaml configmap-checkpoint-keys.yaml | kubectl apply -n "$NS_C" -f - >/dev/null || fail "selfinit: krateo-audit-worm's scripts cannot be installed"
  # audit_worm_step AUDIENCE CRONJOB SCRIPT: the pod of that CronJob (its ServiceAccount, labels, token, CA), reduced to the one step that talks to the store
  audit_worm_step() {
    local pod="aw-${3%.sh}"
    kubectl delete pod "$pod" -n "$NS_C" --ignore-not-found --wait=true >/dev/null
    audit_worm "$1" "cronjob-${2##*-}.yaml" | kubectl create --dry-run=client -o json -f - | jq -s --arg cj "$2" --arg s "/scripts/$3" --arg pod "$pod" --arg ns "$NS_C" '
      [.[] | if .kind == "List" then .items[] else . end] | map(select(.metadata.name == $cj)) | first | .spec.jobTemplate.spec.template
      | .metadata.labels as $l | .spec as $p | ($p.initContainers + $p.containers | map(select(.command == ["sh", $s])) | first) as $c
      | {apiVersion: "v1", kind: "Pod", metadata: {name: $pod, namespace: $ns, labels: $l}, spec: ($p | del(.initContainers)
          | .containers = [$c | .command = ["sh", "-c", "sh \($s); cat /work/*.status /work/head.env /work/svc/head.env 2>/dev/null; true"]])}' | kubectl apply -f - >/dev/null || return 1
    pod_done() { [ "$(kubectl get pod "$pod" -n "$NS_C" -o jsonpath='{.status.phase}')" = Succeeded ]; }
    retry 180 pod_done || { kubectl describe pod "$pod" -n "$NS_C" | tail -n 8; return 1; }
    kubectl logs "$pod" -n "$NS_C"
  }
  local aw
  aw=$(audit_worm_step audit-worm-sign krateo-audit-worm-seal keyinfo.sh) || fail "selfinit: the seal step of krateo-audit-worm did not run: $aw"
  echo "$aw" | sed 's/^/[krateo-audit-worm seal] /'
  case "$aw" in *"keyinfo: ok key_id=$KEY.v1 "*) ;; *) fail "selfinit: krateo-audit-worm does not accept the example (seal)";; esac
  case "$aw" in *HEAD_STATE=none*) ;; *) fail "selfinit: krateo-audit-worm cannot read the head record's path";; esac
  aw=$(audit_worm_step audit-worm-sign krateo-audit-worm-verify crosscheck.sh) || fail "selfinit: the verify step of krateo-audit-worm did not run: $aw"
  echo "$aw" | sed 's/^/[krateo-audit-worm verify] /'
  case "$aw" in *"crosscheck: read "*HEAD_STATE=none*) ;; *) fail "selfinit: krateo-audit-worm does not accept the example (verify)";; esac
  aw=$(audit_worm_step another-audience krateo-audit-worm-seal keyinfo.sh) || fail "selfinit: control: the seal step did not run: $aw"
  case "$aw" in *"keyinfo: auth_failed"*) ;; *) fail "selfinit: control: with another audience krateo-audit-worm was not refused: $aw";; esac

  log "selfinit: what krateo-audit-worm does with the example's roles"
  local seal verify out
  seal=$(consumer_token "$NS_I" krateo-audit-worm-seal consumer-audit-seal audit-worm-sign) || fail "selfinit: the seal role cannot sign in"
  verify=$(consumer_token "$NS_I" krateo-audit-worm-verify consumer-audit-verify audit-worm-sign) || fail "selfinit: the verify role cannot sign in"
  consumer_token "$NS_I" krateo-audit-worm-seal consumer-audit-seal other-audience >/dev/null 2>&1 && fail "selfinit: another audience was accepted"
  consumer_token "$NS_I" krateo-audit-worm-verify consumer-audit-seal audit-worm-sign >/dev/null 2>&1 && fail "selfinit: another ServiceAccount was accepted"
  out=$(bao_as "$NS_I" "$seal" read -format=json "transit/keys/$KEY" | jq -c '[.data.type, .data.exportable, .data.auto_rotate_period, .data.latest_version]')
  [ "$out" = '["ecdsa-p256",false,0,1]' ] || fail "selfinit: type, exportable, rotation, version of the key are $out"
  public_key "$NS_I" > "$WORK/i.pem"
  signs "$NS_I" "$WORK/i.pem" || fail "selfinit: openssl does not accept the signature with the public key"
  printf 'x' >> "$WORK/sig.der"; printf 'another message' | openssl dgst -sha256 -verify "$WORK/i.pem" -signature "$WORK/sig.der" >/dev/null 2>&1 && fail "selfinit: control: openssl accepts anything"
  bao_as "$NS_I" "$seal" kv put -mount=secret -cas=0 audit-worm/head seq=1 >/dev/null || fail "selfinit: the seal role cannot write the head record"
  [ "$(bao_as "$NS_I" "$verify" read -format=json "$HEAD" | jq -r .data.data.seq)" = 1 ] || fail "selfinit: the verify role cannot read the head record"
  refused() { out=$("$@" 2>&1) && return 1; case "$out" in *"permission denied"*) return 0;; esac; echo "$out" | head -c 200; return 1; }
  refused bao_as "$NS_I" "$verify" write "transit/sign/$KEY/sha2-256" input="$MSG" || fail "selfinit: the verify role was not refused to sign"
  refused bao_as "$NS_I" "$verify" kv put -mount=secret audit-worm/head seq=2 || fail "selfinit: the verify role was not refused to write the head record"
  refused bao_as "$NS_I" "$seal" write -f "transit/keys/$KEY/rotate" || fail "selfinit: the seal role was not refused to rotate the key"
  helm_test "$NS_I" || fail "selfinit: helm test"
  probe_pod_refused "$NS_I" another-audience || fail "selfinit: helm test's own pod with a token for another audience was not refused"
}

# silence NS: how a connection to the key service ends, seen from openbao-1 with the client's own words: answers (TLS or HTTP speaks),
# refused (an error at once) or dropped (no answer in time)
silence() {
  local t; t=$(CALL_LIMIT=5s bao0 "$1" openbao-1 bao status -address="https://pykmip.$NS_K.svc:5696" 2>&1 || true)
  case "$t" in
    *"connection refused"*|*"no route to host"*|*unreachable*) echo refused ;;
    *"deadline exceeded"*|*"i/o timeout"*|*"Client.Timeout"*) echo dropped ;;
    *x509*|*tls:*|*EOF*|*"connection reset"*|*malformed*) echo answers ;;
    *) echo "unknown: $(printf '%s' "$t" | tr '\n' ' ' | cut -c1-160)" ;;
  esac
}
# ha_log NS: what the servers say about leadership and the key service
ha_log() { local i; for i in 0 1 2; do kubectl logs -n "$1" "openbao-$i" -c openbao --timestamps=false 2>/dev/null | grep -v '"auth":' | grep -E 'acquired lock|active operation|post-unseal (setup|upgrade)|leadership|election|entering|stepping|autoseal' | tail -n 25 | cut -c1-260 | sed "s/^/[openbao-$i] /" || true; done; }
# stopped_rollout NAME BREAK REPAIR ACTIVE: with openbao-ACTIVE as the active server, a rolling restart while no server can get its seal key
stopped_rollout() {
  local name=$1 broken=$2 repair=$3 first=$4 ns=$NS_I u0 u1 u2 c m=0 begin end i out line last="" gap hold=$HOLD sealed=0
  settled "$name" "$ns"
  make_active "$name" "$ns" "$first"
  retry 60 evictable "$ns" 0 || fail "$name: control: with all servers open the eviction of one is refused: $(evict "$ns" 0)"
  u0=$(uid "$ns" 0); u1=$(uid "$ns" 1); u2=$(uid "$ns" 2)
  # whatever happens below, the key comes back for the next step
  # shellcheck disable=SC2064
  trap "kill \$SAMPLER 2>/dev/null || true; $repair >/dev/null 2>&1 || true" EXIT
  out=$(silence "$ns"); [ "$out" = answers ] || fail "$name: control: the key service cannot be reached before the test: $out"
  $broken
  out=$(silence "$ns"); log "$name: a connection to the key service: $out"
  [ "$name" != takeover ] || [ "$out" = dropped ] || fail "$name: control: the key service is not silent, this step would not test what it says"
  begin=$SECONDS; : > "$WORK/signs.$name"; sign_sampler "$ns" "$WORK/i.pem" "$WORK/signs.$name" & SAMPLER=$!
  kubectl rollout restart statefulset/openbao -n "$ns"
  new2() { local u; u=$(uid "$ns" 2); [ -n "$u" ] && [ "$u" != "$u2" ]; }
  retry 180 new2 || fail "$name: the rollout did not restart openbao-2"
  # a connection attempt without an answer ends after about two minutes: watch long enough to see what comes after it
  [ "$name" != takeover ] || hold=$((HOLD * 2))
  end=$((SECONDS + hold))
  while [ $SECONDS -lt $end ]; do
    line=""; c=0; for i in 0 1 2; do out=$(answer "$ns" "$i"); [ "$out" = open ] || c=$((c + 1)); [ "$i$out" != 0sealed ] && [ "$i$out" != 1sealed ] || sealed=1; line="$line openbao-$i=$out"; done
    line="$line active=$(active_server "$ns")"; [ "$c" -le "$m" ] || m=$c
    [ "$line" = "$last" ] || { log "$name, $((SECONDS - begin)) s:$line"; last=$line; }
    sleep 2
  done
  kill "$SAMPLER" 2>/dev/null || true; wait "$SAMPLER" 2>/dev/null || true
  gap=$(longest_gap "$WORK/signs.$name" "$begin" "$SECONDS")
  log "$name: longest time without a signature: $gap s of $((SECONDS - begin)) s, $(grep -c ok "$WORK/signs.$name" || true) signatures"
  server_state "$ns" | sed "s/^/[$name] /"
  is_open "$ns" 2 && fail "$name: control: openbao-2 is open although it cannot get its seal key"
  [ "$name" != takeover ] || [ "$gap" -le "$TAKEOVER_LIMIT" ] || { ha_log "$ns"; fail "$name: signing paused for $gap s, longer than the documented limit ($TAKEOVER_LIMIT s)"; }
  if [ "$m" -ne 1 ]; then
    if [ "$sealed" = 1 ] || [ "$(uid "$ns" 0) $(uid "$ns" 1)" != "$u0 $u1" ]; then fail "$name: the rollout went on: $m of 3 servers were closed at the same time"; fi
    ha_log "$ns"
    # the pause of a takeover: nobody has touched anything and the key service is still away; that both are open again is checked below
    if [ "$name" = takeover ]; then log "$name: signing paused for $gap s and came back by itself (limit $TAKEOVER_LIMIT s)"
    else fail "$name: the rollout stands, but $m of 3 servers did not answer as open at the same time; longest time without a signature: $gap s"; fi
  fi
  [ "$(uid "$ns" 0) $(uid "$ns" 1)" = "$u0 $u1" ] || fail "$name: the rollout went on: openbao-0 or openbao-1 was restarted"
  is_open "$ns" 0 && is_open "$ns" 1 || fail "$name: openbao-0 and openbao-1 are not both open"
  if [ "$name" = takeover ]; then case "$(active_server "$ns")" in openbao-0|openbao-1) ;; *) fail "$name: control: no other server took over: '$(active_server "$ns")'";; esac; fi
  ready "$ns" 2 && fail "$name: openbao-2 is closed and says it is ready"
  log "$name: after $hold s the rollout still stands at openbao-2, two servers are open"
  signs "$ns" "$WORK/i.pem" || fail "$name: the two open servers do not sign"
  retry 60 budget_refuses "$ns" 0 || fail "$name: an open server could be evicted: $(evict "$ns" 0)"
  out=$(kubectl get endpointslice -n "$ns" -l kubernetes.io/service-name=openbao-internal -o json | jq -r '[.items[].endpoints[] | select(.targetRef.name == "openbao-2" and .conditions.ready == true)] | length')
  [ "$out" -ge 1 ] || fail "$name: the internal Service does not publish the closed server"
  # one server is down: sealed (it answers under its internal name) or, in "away", not answering
  out=$(status_line "$ns") || fail "$name: the status Job wrote no line"
  log "$name: $out"
  printf '%s' "$out" | jq -e '.status == "problem" and .sealed_pods + .unreachable_pods == 1' >/dev/null || fail "$name: the status line does not report one server down"
  if [ "$name" = refused ]; then
    [ "$(sealed_by_name "$ns" 0 2)" = true ] || fail "$name: the sealed server does not answer under its internal name"
    printf '%s' "$out" | jq -e '.sealed_pods == 1' >/dev/null || fail "$name: the status line does not report one sealed server"
  fi
  $repair
  # a server that ended because the key service was away is started again by the kubelet with a growing pause (up to 5 minutes)
  kubectl rollout status statefulset/openbao -n "$ns" --timeout=900s >/dev/null || fail "$name: the rollout did not finish after the key came back"
  for i in 0 1 2; do is_open "$ns" "$i" || fail "$name: openbao-$i is not open after the rollout"; done
  case " $(uid "$ns" 0) $(uid "$ns" 1) $(uid "$ns" 2) " in *" $u0 "*|*" $u1 "*|*" $u2 "*) fail "$name: a server was not restarted";; esac
  retry 120 has_active "$ns" || fail "$name: no active server after the rollout"
  signs "$ns" "$WORK/i.pem" || fail "$name: no valid signature after the rollout"
  log "$name: with the key back the rollout finished by itself"
}
refuse_key() { seal_key refused; }; accept_key() { seal_key active; }
service_down() { key_service down; }; service_up() { key_service up; }
step_refused() { stopped_rollout refused refuse_key accept_key 2; }
step_away() { stopped_rollout away service_down service_up 1; }
step_takeover() { stopped_rollout takeover service_down service_up 2; }

sealed_answer() { [ "$(bao0 "$1" "openbao-$2" bao status -format=json 2>/dev/null | jq -r .sealed)" = true ]; }
step_drain() {
  local i ns=$NS_I node u0 out rc=0
  settled drain "$ns"
  retry 60 evictable "$ns" 0 || fail "drain: control: with all servers open the eviction of one is refused: $(evict "$ns" 0)"
  node=$(kubectl get pod openbao-0 -n "$ns" -o jsonpath='{.spec.nodeName}'); u0=$(uid "$ns" 0)
  # shellcheck disable=SC2064
  trap "seal_key active >/dev/null 2>&1 || true; kubectl uncordon '$node' >/dev/null 2>&1 || true" EXIT
  seal_key refused
  kubectl delete pod openbao-1 openbao-2 -n "$ns" --wait=true >/dev/null
  for i in 1 2; do retry 180 sealed_answer "$ns" "$i" || fail "drain: openbao-$i does not answer that it is sealed"; done
  sleep 20
  server_state "$ns" | sed 's/^/[drain] /'
  is_open "$ns" 0 || fail "drain: control: openbao-0 is not open any more"
  budget_refuses "$ns" 0 || fail "drain: the last open server could be evicted: $(evict "$ns" 0)"
  for i in 1 2; do retry 30 evictable "$ns" "$i" || fail "drain: a sealed server may not be evicted: $(evict "$ns" "$i")"; done
  out=$(kubectl drain "$node" --pod-selector=app.kubernetes.io/component=server --ignore-daemonsets --delete-emptydir-data --timeout=45s 2>&1) || rc=$?
  [ "$rc" -ne 0 ] && case "$out" in *"disruption budget"*) true;; *) false;; esac || fail "drain: kubectl drain was not held up by the budget: $(printf '%s' "$out" | tail -n 2)"
  [ "$(uid "$ns" 0)" = "$u0" ] && is_open "$ns" 0 || fail "drain: kubectl drain took away the last open server"
  kubectl uncordon "$node" >/dev/null
  seal_key active
  retry 300 all_unsealed "$ns" || fail "drain: the servers did not open after the key came back"
  retry 120 has_active "$ns" || fail "drain: no active server"
  signs "$ns" "$WORK/i.pem" || fail "drain: no valid signature afterwards"
}

step_closed() {
  local i ns=$NS_I
  settled closed "$ns"
  trap 'seal_key active >/dev/null 2>&1 || true' EXIT
  seal_key refused
  kubectl delete pod -n "$ns" -l app.kubernetes.io/component=server --wait=true >/dev/null
  for i in 0 1 2; do retry 180 sealed_answer "$ns" "$i" || fail "closed: openbao-$i does not answer that it is sealed"; done
  sleep 20   # longer than the readiness probe needs to change its mind
  server_state "$ns" | sed 's/^/[closed] /'
  for i in 0 1 2; do ready "$ns" "$i" && fail "closed: openbao-$i is closed and says it is ready"; done
  for i in 0 1 2; do retry 30 evictable "$ns" "$i" || fail "closed: a closed server holds up a node drain: $(evict "$ns" "$i")"; done
  [ "$(for i in 0 1 2; do kubectl get pod "openbao-$i" -n "$ns" -o jsonpath='{.status.containerStatuses[0].restartCount} '; done)" = "0 0 0 " ] || fail "closed: a closed server was restarted"
  seal_key active
  retry 300 all_unsealed "$ns" || fail "closed: the servers did not open after the key came back"
  retry 120 has_active "$ns" || fail "closed: no active server"
  signs "$ns" "$WORK/i.pem" || fail "closed: no valid signature afterwards"
}

# openbao-0 asks its peers only while it could initialise. Twice, because two things tell it that the store exists: the mark together
# with its own data, and (with the mark taken away) openbao-1, which holds the store.
step_restart() {
  local ns=$NS_I node u0 u2 begin took round
  settled restart "$ns"
  node=$(kubectl get pod openbao-2 -n "$ns" -o jsonpath='{.spec.nodeName}'); u2=$(uid "$ns" 2)
  kubectl get cm openbao-initialised -n "$ns" -o json | jq 'del(.metadata.uid, .metadata.resourceVersion, .metadata.creationTimestamp, .metadata.managedFields)' > "$WORK/mark.json"
  [ "$(jq '.data | length' "$WORK/mark.json")" -ge 1 ] || fail "restart: control: there is no mark"
  # shellcheck disable=SC2064
  trap "kubectl apply -f '$WORK/mark.json' >/dev/null 2>&1 || true; kubectl uncordon '$node' >/dev/null 2>&1 || true" EXIT
  # its volume and the anti-affinity leave openbao-2 no other node: it stays Pending
  kubectl cordon "$node" >/dev/null
  kubectl delete pod openbao-2 -n "$ns" --wait=true >/dev/null
  gone2() { local u; u=$(uid "$ns" 2); [ -n "$u" ] && [ "$u" != "$u2" ] && [ "$(kubectl get pod openbao-2 -n "$ns" -o jsonpath='{.status.phase} {.spec.nodeName}')" = "Pending " ]; }
  retry 60 gone2 || fail "restart: control: openbao-2 is not gone"
  retry 120 signs "$ns" "$WORK/i.pem" || fail "restart: control: openbao-0 and openbao-1 do not sign without openbao-2"
  for round in "with the mark" "without the mark"; do
    [ "$round" = "with the mark" ] || kubectl delete cm openbao-initialised -n "$ns" >/dev/null
    u0=$(uid "$ns" 0)
    kubectl delete pod openbao-0 -n "$ns" --wait=true >/dev/null; begin=$SECONDS
    new0() { local u; u=$(uid "$ns" 0); [ -n "$u" ] && [ "$u" != "$u0" ] && is_open "$ns" 0; }
    retry 60 new0 || { kubectl logs -n "$ns" openbao-0 -c openbao --tail=3 2>&1 | cut -c1-260 | sed 's/^/[restart] /'; fail "restart: $round, openbao-0 did not open within 60 s while openbao-2 is gone"; }
    took=$((SECONDS - begin))
    retry 60 signs "$ns" "$WORK/i.pem" || fail "restart: $round, openbao-0 is open and the store does not sign"
    log "restart: $round, openbao-0 open after $took s, a signature after $((SECONDS - begin)) s"
    gone2 || fail "restart: control: openbao-2 came back during the test"
  done
  kubectl apply -f "$WORK/mark.json" >/dev/null; kubectl uncordon "$node" >/dev/null
  retry 300 all_unsealed "$ns" || fail "restart: openbao-2 did not open after it came back"
  [ "$(for i in 0 1 2; do bao0 "$ns" "openbao-$i" bao status -format=json 2>/dev/null | jq -r .cluster_id; done | sort -u | wc -l | tr -d ' ')" = 1 ] || fail "restart: the servers do not share one store"
  signs "$ns" "$WORK/i.pem" || fail "restart: no valid signature afterwards"
}

# has_stanza NS N: the running server process (not the shell that waits before it) was given the initialize stanza
has_stanza() { case "$(bao0 "$1" "openbao-$2" sh -c "tr '\\0' ' ' < /proc/1/cmdline" 2>/dev/null)" in "bao server"*selfinit.hcl*) return 0;; esac; return 1; }
says_initialised() { bao0 "$1" "openbao-$2" bao status -format=json 2>/dev/null | jq -e '.initialized == true' >/dev/null 2>&1; }
start_log() { kubectl logs -n "$1" openbao-0 -c openbao 2>/dev/null | grep '^self-initialisation:' > "$WORK/start.log" || true; }
cluster_ids() { local i; for i in 0 1 2; do bao0 "$1" "openbao-$i" bao status -format=json 2>/dev/null | jq -r '.cluster_id // "none"' || echo none; done | sort -u | tr '\n' ' '; }

step_emptied() {
  local ns=$NS_I node u0 u2 v0 id end round
  settled emptied "$ns"
  id=$(cluster_ids "$ns"); case "$id" in *none*|*" "?*) fail "emptied: control: the servers do not share one store before the test: $id";; esac
  signs "$ns" "$WORK/i.pem" || fail "emptied: control: no signature before the test"
  cp "$WORK/sig.der" "$WORK/before.der"
  kubectl get cm openbao-initialised -n "$ns" -o json | jq 'del(.metadata.uid, .metadata.resourceVersion, .metadata.creationTimestamp, .metadata.managedFields)' > "$WORK/mark.json"
  [ "$(jq '.data | length' "$WORK/mark.json")" -ge 1 ] || fail "emptied: control: there is no mark"
  # shellcheck disable=SC2064
  trap "kubectl apply -f '$WORK/mark.json' >/dev/null 2>&1 || true; kubectl uncordon \$(kubectl get nodes -o name) >/dev/null 2>&1 || true" EXIT
  for round in "without the mark" "with the mark"; do
    settled emptied "$ns"
    node=$(kubectl get pod openbao-2 -n "$ns" -o jsonpath='{.spec.nodeName}'); u2=$(uid "$ns" 2); u0=$(uid "$ns" 0)
    v0=$(kubectl get pvc data-openbao-0 -n "$ns" -o jsonpath='{.metadata.uid}')
    [ "$round" = "with the mark" ] || kubectl delete cm openbao-initialised -n "$ns" >/dev/null
    kubectl cordon "$node" >/dev/null
    kubectl delete pod openbao-2 -n "$ns" --wait=true >/dev/null
    away2() { local u; u=$(uid "$ns" 2); [ -n "$u" ] && [ "$u" != "$u2" ] && [ "$(kubectl get pod openbao-2 -n "$ns" -o jsonpath='{.status.phase} {.spec.nodeName}')" = "Pending " ]; }
    retry 60 away2 || fail "emptied: control: openbao-2 is not gone"
    # a new claim is a new, empty volume; it goes only after the pod that uses it
    kubectl delete pvc data-openbao-0 -n "$ns" --wait=false >/dev/null
    kubectl delete pod openbao-0 -n "$ns" --wait=true >/dev/null
    empty0() { local v u; v=$(kubectl get pvc data-openbao-0 -n "$ns" -o jsonpath='{.metadata.uid}'); u=$(uid "$ns" 0); [ -n "$v" ] && [ "$v" != "$v0" ] && [ -n "$u" ] && [ "$u" != "$u0" ] && [ "$(kubectl get pod openbao-0 -n "$ns" -o jsonpath='{.status.phase}')" = Running ]; }
    retry 120 empty0 || { kubectl get pod,pvc -n "$ns"; fail "emptied: control: openbao-0 did not come back with a new volume"; }
    decided() { start_log "$ns"; has_stanza "$ns" 0 || grep -q 'a peer already holds the store' "$WORK/start.log"; }
    retry 60 decided || { tail -n 2 "$WORK/start.log" | cut -c1-260; fail "emptied: $round, openbao-0 does not join openbao-1 while openbao-2 is gone"; }
    # it cannot finish joining without a majority; for a minute it must not turn into a store of its own
    end=$((SECONDS + 60))
    while [ $SECONDS -lt $end ]; do
      if has_stanza "$ns" 0; then fail "emptied: $round, openbao-0 was started with the initialize stanza although openbao-1 holds the store"; fi
      if says_initialised "$ns" 0; then fail "emptied: $round, openbao-0 has a store while there is no majority to join"; fi
      sleep 5
    done
    sed "s/^/[emptied, $round] /" "$WORK/start.log" | cut -c1-260
    away2 || fail "emptied: control: openbao-2 came back during the test"
    [ "$round" = "with the mark" ] || kubectl apply -f "$WORK/mark.json" >/dev/null
    kubectl uncordon "$node" >/dev/null
    retry 600 all_unsealed "$ns" || { server_state "$ns"; fail "emptied: $round, not all servers are open after openbao-2 came back"; }
    retry 120 has_active "$ns" || fail "emptied: $round, no active server after openbao-2 came back"
    same_id() { [ "$(cluster_ids "$ns")" = "$id" ]; }
    retry 120 same_id || fail "emptied: $round, the servers do not share the store from before: $(cluster_ids "$ns")"
    public_key "$ns" > "$WORK/after.pem" || fail "emptied: $round, the public key cannot be read"
    cmp -s "$WORK/i.pem" "$WORK/after.pem" || fail "emptied: $round, the public key is not the one from before"
    printf 'e2e head' | openssl dgst -sha256 -verify "$WORK/after.pem" -signature "$WORK/before.der" >/dev/null || fail "emptied: $round, a signature from before does not verify any more"
    signs "$ns" "$WORK/after.pem" || fail "emptied: $round, no valid signature afterwards"
    log "emptied: $round, openbao-0 joined, one store with the same key"
  done
}

step_first() {
  local ns=$NS_F helm_pid end line id
  kubectl create namespace "$ns"
  kubectl create configmap kmip-ca -n "$ns" --from-file=ca.crt="$WORK/kmip-ca.crt"
  kubectl get secret kmip-client-tls -n "$NS_K" -o json | jq '{apiVersion,kind,type,metadata:{name:"kmip-client"},data}' | kubectl apply -n "$ns" -f - >/dev/null
  { common_values; kmip_values; printf 'init: {enabled: false}\nselfInit: {enabled: true}\n'; } > "$WORK/values-f.yaml"
  # openbao-2 finds a claim that nothing can serve, so it has no node; the two others start
  kubectl apply -n "$ns" -f - >/dev/null <<'EOF'
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: data-openbao-2}
spec: {accessModes: [ReadWriteOnce], storageClassName: e2e-none, resources: {requests: {storage: 1Gi}}}
EOF
  helm install openbao "$CHART" -n "$ns" -f "$WORK/values-f.yaml" --timeout 15m > "$WORK/first.out" 2>&1 & helm_pid=$!
  # shellcheck disable=SC2064
  trap "kill $helm_pid 2>/dev/null || true" EXIT
  nothing_yet() { # a FAIL as soon as any server has a store or was told to make one
    if has_stanza "$ns" 0; then fail "first: openbao-0 was started with the initialize stanza although openbao-2 had not answered"; fi
    if says_initialised "$ns" 0 || says_initialised "$ns" 1; then fail "first: a store was initialised although openbao-2 had not answered"; fi
  }
  # "waiting" with openbao-2 as the only one missing: openbao-1 has answered "not initialised"
  names2() { line=$(tail -n 1 "$WORK/start.log"); case "$line" in *"no answer yet from: https://openbao-2."*) return 0;; esac; return 1; }
  end=$((SECONDS + 300))
  while :; do
    nothing_yet; start_log "$ns"; ! names2 || break
    [ $SECONDS -lt $end ] || { kubectl get pod,pvc -n "$ns"; fail "first: openbao-0 does not say that it waits for openbao-2: $line"; }
    sleep 3
  done
  end=$((SECONDS + 75))
  while [ $SECONDS -lt $end ]; do nothing_yet; sleep 3; done
  start_log "$ns"; names2 || fail "first: openbao-0 stopped waiting: $line"
  [ "$(kubectl get pod openbao-2 -n "$ns" -o jsonpath='{.status.phase} {.spec.nodeName}')" = "Pending " ] || fail "first: control: openbao-2 was not away"
  kubectl get cm openbao-initialised -n "$ns" >/dev/null 2>&1 && fail "first: there is a mark although nothing is initialised"
  log "first: for 75 s nothing was initialised; $line"
  kubectl delete pvc data-openbao-2 -n "$ns" --wait=true --timeout=60s >/dev/null || fail "first: control: the claim that keeps openbao-2 away cannot be removed"
  kubectl delete pod openbao-2 -n "$ns" --wait=true >/dev/null
  wait "$helm_pid" || { tail -n 5 "$WORK/first.out"; kubectl logs -n "$ns" job/openbao-mark --tail=5 2>&1 || true; fail "first: the installation did not finish after openbao-2 came"; }
  retry 300 all_unsealed "$ns" || { server_state "$ns"; fail "first: not all servers are open after openbao-2 came"; }
  id=$(cluster_ids "$ns"); case "$id" in *none*|*" "?*) fail "first: the servers do not share one store: $id";; esac
  has_stanza "$ns" 0 || fail "first: control: the initialising server is not recognised by its command, so the check above says nothing"
  kubectl get cm openbao-initialised -n "$ns" >/dev/null || fail "first: no mark after the first success"
  log "first: with openbao-2 there, exactly one store and one mark"
  helm uninstall openbao -n "$ns" --wait >/dev/null
}

# ---- backup, restore, kept volumes
S3_IMAGE=${S3_IMAGE:-docker.io/rustfs/rustfs:1.1.0@sha256:2b7ab5b97481d4670de29826b09999ec809ad94e1825cec39642023477742620}   # test only
S3_HOST=s3.$NS_3.svc:9000
store_namespace() { # NS: what an installation with the KMIP seal needs there
  kubectl create namespace "$1" >/dev/null
  kubectl create configmap kmip-ca -n "$1" --from-file=ca.crt="$WORK/kmip-ca.crt" >/dev/null
  kubectl get secret kmip-client-tls -n "$NS_K" -o json | jq '{apiVersion,kind,type,metadata:{name:"kmip-client"},data}' | kubectl apply -n "$1" -f - >/dev/null
}
selfinit_values() { common_values; kmip_values; printf 'init: {enabled: false}\nselfInit: {enabled: true}\n'; }
same_store() { [ "$(cluster_ids "$1")" = "$2" ]; }
# proves_same STEP NS ID PEM SIG: cluster id, public key, the signature from before, and a new one
proves_same() {
  retry 300 all_unsealed "$2" || { server_state "$2"; fail "$1: not all servers are open"; }
  retry 120 has_active "$2" || fail "$1: no active server"
  retry 120 same_store "$2" "$3" || fail "$1: the servers say cluster id $(cluster_ids "$2"), it was $3"
  public_key "$2" > "$WORK/now.pem" || fail "$1: the public key cannot be read"
  cmp -s "$4" "$WORK/now.pem" || fail "$1: the public key is not the one from before"
  printf 'e2e head' | openssl dgst -sha256 -verify "$WORK/now.pem" -signature "$5" >/dev/null || fail "$1: the signature from before does not verify"
  signs "$2" "$4" || fail "$1: no valid new signature"
}
s3() { kubectl exec -n "$NS_3" s3-tools -- s3cmd --region=us-east-1 --host="$S3_HOST" --host-bucket=backups --ca-certs=/ca/ca.crt "$@" </dev/null; }
s3_server() {
  kubectl create namespace "$NS_3" >/dev/null
  kubectl create secret generic s3-login -n "$NS_3" --from-literal=AWS_ACCESS_KEY_ID=e2eaccess --from-literal=AWS_SECRET_ACCESS_KEY="$(openssl rand -hex 16)" >/dev/null
  kubectl apply -n "$NS_3" -f - >/dev/null <<EOF
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: {name: s3}
spec: {secretName: s3-tls, dnsNames: [s3.$NS_3.svc], privateKey: {algorithm: ECDSA, size: 256}, issuerRef: {name: e2e-ca, kind: ClusterIssuer}}
---
apiVersion: v1
kind: Service
metadata: {name: s3}
spec: {selector: {app: s3}, ports: [{port: 9000}]}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: s3}
spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 1Gi}}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: s3}
spec:
  strategy: {type: Recreate}
  selector: {matchLabels: {app: s3}}
  template:
    metadata: {labels: {app: s3}}
    spec:
      securityContext: {fsGroup: 10001}
      initContainers:
        # local volumes ignore fsGroup
        - {name: own, image: "$S3_IMAGE", command: [chown, "-R", "10001:10001", /data], securityContext: {runAsUser: 0}, volumeMounts: [{name: data, mountPath: /data}]}
      containers:
        - name: s3
          image: $S3_IMAGE
          env:
            - {name: RUSTFS_ACCESS_KEY, valueFrom: {secretKeyRef: {name: s3-login, key: AWS_ACCESS_KEY_ID}}}
            - {name: RUSTFS_SECRET_KEY, valueFrom: {secretKeyRef: {name: s3-login, key: AWS_SECRET_ACCESS_KEY}}}
            - {name: RUSTFS_TLS_PATH, value: /tls}
          readinessProbe: {tcpSocket: {port: 9000}}
          volumeMounts: [{name: data, mountPath: /data}, {name: tls, mountPath: /tls, readOnly: true}]
      volumes:
        - {name: data, persistentVolumeClaim: {claimName: s3}}
        - {name: tls, secret: {secretName: s3-tls, defaultMode: 0444, items: [{key: tls.crt, path: rustfs_cert.pem}, {key: tls.key, path: rustfs_key.pem}]}}
---
apiVersion: v1
kind: Pod
metadata: {name: s3-tools}
spec:
  containers:
    - name: tools
      image: $(sed -n 's/^  image: {repository: \(ghcr[^,]*\), tag: \([^,]*\), digest: "\([^"]*\)".*/\1:\2@\3/p' "$CHART/values.yaml")
      command: [sleep, "86400"]
      envFrom: [{secretRef: {name: s3-login}}]
      volumeMounts: [{name: ca, mountPath: /ca, readOnly: true}]
  volumes: [{name: ca, secret: {secretName: s3-tls, items: [{key: ca.crt, path: ca.crt}]}}]
EOF
  kubectl rollout status deploy/s3 -n "$NS_3" --timeout=300s >/dev/null || { kubectl logs -n "$NS_3" deploy/s3 --all-containers --tail=20; return 1; }
  kubectl wait --for=condition=Ready pod/s3-tools -n "$NS_3" --timeout=180s >/dev/null || return 1
  retry 90 s3 mb s3://backups && return 0
  echo "[s3] what the client says:"; s3 --debug mb s3://backups 2>&1 | grep -viE 'signature|authorization|access_key|secret' | tail -n 25 | cut -c1-240 | sed 's/^/[s3] /'
  echo "[s3] what the server says:"; kubectl logs -n "$NS_3" deploy/s3 --tail=25 2>&1 | cut -c1-240 | sed 's/^/[s3] /'
  return 1
}
# s3_admin METHOD PATH?QUERY BODY-FILE: one signed call to the test S3 server's own interface for logins, from this machine through a port-forward
s3_admin() {
  local pf rc=0 i
  kubectl get secret s3-tls -n "$NS_3" -o jsonpath='{.data.ca\.crt}' | base64 -d > "$WORK/s3-ca.crt"
  kubectl port-forward -n "$NS_3" svc/s3 19000:9000 > "$WORK/s3-pf.log" 2>&1 & pf=$!
  for i in $(seq 1 30); do grep -q 'Forwarding from' "$WORK/s3-pf.log" && break; sleep 1; done
  # the login of the owner goes in over standard input, not as an argument
  printf 'user = "e2eaccess:%s"\n' "$(kubectl get secret s3-login -n "$NS_3" -o jsonpath='{.data.AWS_SECRET_ACCESS_KEY}' | base64 -d)" \
    | curl -K - -sS --fail-with-body --max-time 30 --aws-sigv4 aws:amz:us-east-1:s3 --cacert "$WORK/s3-ca.crt" --connect-to "$S3_HOST:127.0.0.1:19000" \
      -X "$1" -H 'Content-Type: application/json' --data-binary @"$3" "https://$S3_HOST/rustfs/admin/v3/$2" > "$WORK/s3-admin.out" 2>&1 || { rc=1; echo "[s3] $1 ${2%%\?*}: $(head -c 300 "$WORK/s3-admin.out")"; }
  kill "$pf" 2>/dev/null || true; wait "$pf" 2>/dev/null || true
  return $rc
}
# s3_login add NAME PASSWORD | remove NAME: a login at the test S3 server that may read, write and list the backups but is forbidden to delete
s3_login() {
  local f=$WORK/s3-body rc=0; : > "$f"
  if [ "$1" = remove ]; then s3_admin DELETE "remove-user?accessKey=$2" "$f"; return; fi
  cat > "$f" <<'EOF'
{"Version":"2012-10-17","Statement":[
 {"Effect":"Allow","Action":["s3:ListBucket","s3:GetBucketLocation","s3:ListBucketMultipartUploads"],"Resource":["arn:aws:s3:::backups"]},
 {"Effect":"Allow","Action":["s3:GetObject","s3:PutObject","s3:AbortMultipartUpload","s3:ListMultipartUploadParts"],"Resource":["arn:aws:s3:::backups/*"]},
 {"Effect":"Deny","Action":["s3:DeleteObject","s3:DeleteObjectVersion","s3:DeleteBucket","s3:PutLifecycleConfiguration"],"Resource":["arn:aws:s3:::backups","arn:aws:s3:::backups/*"]}]}
EOF
  s3_admin PUT "add-canned-policy?name=nodelete" "$f" || return 1
  printf '{"secretKey":"%s","status":"enabled"}' "$3" > "$f"; s3_admin PUT "add-user?accessKey=$2" "$f" || rc=1; : > "$f"; [ "$rc" = 0 ] || return 1
  s3_admin PUT "set-user-or-group-policy?isGroup=false&policyName=nodelete&userOrGroup=$2" "$f"
}
# backup_since NS EPOCH: a scheduled snapshot Job that STARTED after that moment has succeeded
backup_since() {
  kubectl get job -n "$1" -o json | jq -e --argjson t "$2" '[.items[] | select((.metadata.ownerReferences // [])[0].name == "openbao-snapshot" and .status.succeeded == 1 and (.status.startTime | fromdate) > $t)] | length > 0' >/dev/null
}
newest_backup() { s3 ls s3://backups/store/ | awk '{print $4}' | sort | tail -n 1; }
active_pod() { active_server "$1" | cut -d' ' -f1; }
# restore NS FILE: the README's way, with the administration role; the answer is in restore.out
restore() {
  local pod jwt t; echo "the store was not asked" > "$WORK/restore.out"; pod=$(active_pod "$1"); [ -n "$pod" ] || return 1
  kubectl cp -n "$1" -c openbao "$2" "$pod:/tmp/s.snap" >/dev/null || return 1
  [ "$(sha256sum < "$2" | cut -d' ' -f1)" = "$(bao0 "$1" "$pod" sha256sum /tmp/s.snap | cut -d' ' -f1)" ] || { echo "the copy in the pod differs" > "$WORK/restore.out"; return 1; }
  jwt=$(kubectl create token openbao-admin -n "$1" --duration=10m) || return 1
  t=$(bao0 "$1" "$pod" bao write -field=token auth/kubernetes/login role=admin jwt="$jwt") || return 1
  local rc=0; bao0 "$1" "$pod" env "BAO_TOKEN=$t" bao operator raft snapshot restore -force /tmp/s.snap > "$WORK/restore.out" 2>&1 || rc=$?
  bao0 "$1" "$pod" rm -f /tmp/s.snap || true
  return $rc
}

# last_success NS: what the CronJob itself says; last_backup LINE: the field of a status line
last_success() { kubectl get cronjob openbao-snapshot -n "$1" -o jsonpath='{.status.lastSuccessfulTime}'; }
# why_unknown NS: the status line has no time although there should be one: what the container that asks says, now and a second time
why_unknown() {
  echo "[backup] may it read the CronJob: $(kubectl auth can-i get cronjobs.batch/openbao-snapshot -n "$1" --as "system:serviceaccount:$1:$(kubectl get cronjob openbao-status -n "$1" -o jsonpath='{.spec.jobTemplate.spec.template.spec.serviceAccountName}')" 2>&1 | tail -n 1)"
  echo "[backup] the same question from outside: $(kubectl get cronjob openbao-snapshot -n "$1" -o jsonpath='{.metadata.name}={.metadata.creationTimestamp}={.status.lastSuccessfulTime}' 2>&1)"
  kubectl logs -n "$1" job/e2e-status -c last-backup 2>&1 | tail -n 8 | cut -c1-240 | sed 's/^/[backup] first run: /'
  status_line "$1" | sed 's/^/[backup] second run: /'; kubectl logs -n "$1" job/e2e-status -c last-backup 2>&1 | tail -n 8 | cut -c1-240 | sed 's/^/[backup] second run: /'
}
last_backup() { jq -r '.last_backup // "no field"' <<< "$1"; }
# backup_alert NS LINE: would the chart's Alert fire if the two newest runs had written this line? (limit: 10 minutes)
backup_alert() {
  helm template openbao "$CHART" -n "$1" -f "$WORK/values-b.yaml" -f "$EXAMPLE" --set alerts.enabled=true,alerts.backupMaxAgeSeconds=600 -s templates/alerts.yaml > "$WORK/alerts.yaml" </dev/null
  printf '60\t%s\n360\t%s\n' "$2" "$2" | sh "$here/hack/alert-fires.sh" "$WORK/alerts.yaml" openbao-backup-old "$1"
}

# A store with something in it: RECORDS records of 64 KB and KEY_VERSIONS versions of the signing key, so that a backup is above 15 MB and
# the client uploads it in parts. filler NS command...: bao in the active server, with a role made for this test by the administration role
RECORDS=300; KEY_VERSIONS=5
filler() {
  local ns=$1 pod t; shift; pod=$(active_pod "$ns"); [ -n "$pod" ] || return 1
  t=$(bao0 "$ns" "$pod" bao write -field=token auth/kubernetes/login role=e2e-filler jwt="$(kubectl create token openbao-admin -n "$ns" --duration=10m)") || return 1
  bao0 "$ns" "$pod" env "BAO_TOKEN=$t" "$@"
}
fill() { # NS
  local ns=$1 pod t v; pod=$(active_pod "$ns")
  t=$(bao0 "$ns" "$pod" bao write -field=token auth/kubernetes/login role=admin jwt="$(kubectl create token openbao-admin -n "$ns" --duration=10m)") || return 1
  bao0 "$ns" "$pod" env "BAO_TOKEN=$t" bao write sys/policies/acl/e2e-filler policy="path \"secret/data/e2e/*\" { capabilities = [\"create\", \"read\", \"update\"] } path \"sys/internal/ui/mounts/*\" { capabilities = [\"read\"] } path \"transit/keys/$KEY\" { capabilities = [\"read\"] } path \"transit/keys/$KEY/rotate\" { capabilities = [\"update\"] } path \"transit/sign/$KEY/*\" { capabilities = [\"update\"] }" >/dev/null || return 1
  bao0 "$ns" "$pod" env "BAO_TOKEN=$t" bao write auth/kubernetes/role/e2e-filler bound_service_account_names=openbao-admin bound_service_account_namespaces="$ns" token_policies=e2e-filler token_ttl=20m >/dev/null || return 1
  # shellcheck disable=SC2016
  filler "$ns" sh -c 'i=1; while [ "$i" -le "$1" ]; do head -c 48000 /dev/urandom | base64 | tr -d "\n" > /tmp/v; bao kv put -mount=secret "e2e/record-$i" v=@/tmp/v >/dev/null || exit 1; i=$((i+1)); done; rm /tmp/v' sh "$RECORDS" || return 1
  for v in $(seq 2 "$KEY_VERSIONS"); do filler "$ns" bao write -f "transit/keys/$KEY/rotate" >/dev/null || return 1; done
}
version_signs() { filler "$1" bao write -field=signature "transit/sign/$KEY/sha2-256" input="$MSG" marshaling_algorithm=asn1 key_version="$2" | cut -d: -f3 | base64 -d > "$3"; }   # NS VERSION FILE
contents() { # NS PREFIX: the checksum of every record, and the public key of every version
  # shellcheck disable=SC2016
  filler "$1" sh -c 'i=1; while [ "$i" -le "$1" ]; do echo "$i $(bao kv get -mount=secret -field=v "e2e/record-$i" | sha256sum | cut -d" " -f1)"; i=$((i+1)); done' sh "$RECORDS" > "$2.records" || return 1
  filler "$1" bao read -format=json "transit/keys/$KEY" | jq -S '.data.keys | map_values(.public_key)' > "$2.keys"
  [ "$(cut -d' ' -f2 "$2.records" | sort -u | wc -l | tr -d ' ')" = "$RECORDS" ] && [ "$(jq length "$2.keys")" = "$KEY_VERSIONS" ]
}
same_contents() { # STEP NS: everything `contents` and the signatures of all versions said before
  local v f; contents "$2" "$WORK/after" || fail "$1: the records or the key versions cannot all be read"
  cmp -s "$WORK/before.records" "$WORK/after.records" || fail "$1: $(comm -13 <(sort "$WORK/before.records") <(sort "$WORK/after.records") | wc -l) records are not the ones from before"
  cmp -s "$WORK/before.keys" "$WORK/after.keys" || fail "$1: the versions of the signing key are not the ones from before"
  for v in $(seq 1 "$KEY_VERSIONS"); do
    jq -r --arg v "$v" '.[$v]' "$WORK/after.keys" > "$WORK/v.pem"; version_signs "$2" "$v" "$WORK/v.der" || fail "$1: version $v of the key does not sign"
    for f in "$WORK/before-$v.der" "$WORK/v.der"; do printf 'e2e head' | openssl dgst -sha256 -verify "$WORK/v.pem" -signature "$f" >/dev/null || fail "$1: version $v of the key: a signature does not verify"; done
  done
  log "$1: $RECORDS records unchanged; $KEY_VERSIONS versions of the key, each verifies its signature from before and signs a new one"
}

step_backup() {
  local ns=$NS_B i id new t0 obj v size t line created
  s3_server || fail "backup: control: the test S3 server does not work"
  store_namespace "$ns"
  kubectl get secret s3-login -n "$NS_3" -o json | jq '{apiVersion,kind,type,metadata:{name:"backup-login"},data}' | kubectl apply -n "$ns" -f - >/dev/null
  { selfinit_values; printf 'backup: {enabled: true, schedule: "* * * * *", s3: {host: "%s", region: us-east-1, bucket: backups, uri: "s3://backups/store/", credentialsSecretName: backup-login}}\n' "$S3_HOST"; } > "$WORK/values-b.yaml"
  helm install openbao "$CHART" -n "$ns" -f "$WORK/values-b.yaml" -f "$EXAMPLE" --set backup.schedule="17 3 29 2 *" --wait --timeout 15m >/dev/null || fail "backup: helm install"
  # the only thing changed: the test server's certificate comes from the test CA, which the image does not know. The chart's own flag stays.
  v=$(kubectl get cm openbao-snapshot -n "$ns" -o jsonpath='{.data.S3CMD_EXTRA_FLAG}'); [ "$v" = --region=us-east-1 ] || fail "backup: the region does not reach the job: $v"
  kubectl set env cronjob/openbao-snapshot -n "$ns" S3CMD_EXTRA_FLAG="$v --ca-certs=/openbao/tls/ca.crt" >/dev/null
  retry 300 all_unsealed "$ns" || fail "backup: the store did not open"
  id=$(cluster_ids "$ns"); case "$id" in *none*|*" "?*) fail "backup: control: no single store: $id";; esac
  public_key "$ns" > "$WORK/b.pem"; signs "$ns" "$WORK/b.pem" || fail "backup: control: no signature"
  cp "$WORK/sig.der" "$WORK/b.der"
  t=$(consumer_token "$ns" krateo-audit-worm-seal consumer-audit-seal audit-worm-sign) && bao_as "$ns" "$t" kv put -mount=secret -cas=0 audit-worm/head seq=7 >/dev/null || fail "backup: control: the head record cannot be written"
  fill "$ns" && contents "$ns" "$WORK/before" || fail "backup: control: the store cannot be filled"
  for i in $(seq 1 "$KEY_VERSIONS"); do version_signs "$ns" "$i" "$WORK/before-$i.der" || fail "backup: control: version $i of the key does not sign"; done
  line=$(status_line "$ns") || fail "backup: the status Job wrote no line"; log "backup: before the first one: $line"
  [ "$(last_backup "$line")" = never ] || why_unknown "$ns"
  [ "$(last_backup "$line")" = never ] || fail "backup: no backup yet, but the status line does not say never"
  created=$(kubectl get cronjob openbao-snapshot -n "$ns" -o jsonpath='{.metadata.creationTimestamp}')
  [ "$(jq -r .backup_cronjob_created <<< "$line")" = "$created" ] || fail "backup: the status line does not say when the CronJob was created, $created"
  # the CronJob is made before helm waits for the servers: an installation of more than 10 minutes breaks this test, not the chart
  t=$(($(date -d "$created" +%s) + 590 - $(date +%s))); [ "$t" -gt 0 ] || fail "backup: control: the CronJob is already too old to be a new one"
  [ "$(backup_alert "$ns" "$line")" = quiet ] || fail "backup: the Alert fires on a new installation before its first backup is overdue"
  log "backup: new and without a backup: quiet; waiting until the first one is overdue"; sleep $((t + 15))
  line=$(status_line "$ns") || fail "backup: the status Job wrote no line"; log "backup: overdue: $line"
  [ "$(last_backup "$line")" = never ] || fail "backup: control: there is a backup already"
  [ "$(backup_alert "$ns" "$line")" = fires ] || fail "backup: the Alert does not fire although the first backup is overdue"
  kubectl create job first --from=cronjob/openbao-snapshot -n "$ns" >/dev/null; kubectl wait --for=condition=Complete job/first -n "$ns" --timeout=180s >/dev/null || fail "backup: the first backup, started by hand, did not succeed"
  by_hand() { [ -n "$(last_success "$ns")" ]; }
  retry 60 by_hand || fail "backup: a backup started by hand is not counted as the last one"
  line=$(status_line "$ns") || fail "backup: the status Job wrote no line"; log "backup: after the one started by hand: $line"
  [ "$(last_backup "$line")" = "$(last_success "$ns")" ] || fail "backup: the status line does not carry the time of the backup started by hand"
  [ "$(backup_alert "$ns" "$line")" = quiet ] || fail "backup: the Alert fires although the backup is fresh"
  kubectl patch cronjob openbao-snapshot -n "$ns" -p '{"spec":{"schedule":"* * * * *"}}' >/dev/null
  t0=$(date +%s)
  retry 300 backup_since "$ns" "$t0" || { kubectl get job -n "$ns"; kubectl logs -n "$ns" -l app.kubernetes.io/component=snapshot --tail=8 2>&1 | cut -c1-240; fail "backup: no scheduled backup succeeded"; }
  kubectl patch cronjob openbao-snapshot -n "$ns" -p '{"spec":{"suspend":true}}' >/dev/null
  obj=$(newest_backup); [ -n "$obj" ] || fail "backup: the Job succeeded, but nothing is in the bucket"
  s3 get --force "$obj" /tmp/newest >/dev/null && kubectl exec -n "$NS_3" s3-tools -- cat /tmp/newest > "$WORK/good.snap" </dev/null || fail "backup: the backup cannot be read back"
  size=$(wc -c < "$WORK/good.snap" | tr -d ' ')
  [ "$(sha256sum < "$WORK/good.snap" | cut -d' ' -f1)" = "$(kubectl exec -n "$NS_3" s3-tools -- sha256sum /tmp/newest </dev/null | cut -d' ' -f1)" ] || fail "backup: control: the copy of the backup was cut short"
  log "backup: $obj, $size bytes"; [ "$size" -gt 15728640 ] || fail "backup: control: the backup is too small to be uploaded in parts"

  log "backup: all three volumes are deleted"
  for i in 0 1 2; do kubectl delete pvc "data-openbao-$i" -n "$ns" --wait=false >/dev/null; done
  kubectl delete pod -n "$ns" -l app.kubernetes.io/component=server --wait=true >/dev/null
  says_empty() { { kubectl logs -n "$ns" openbao-0 -c openbao --previous 2>/dev/null; kubectl logs -n "$ns" openbao-0 -c openbao 2>/dev/null; } > "$WORK/empty.log"; grep -q 'initialised before, but its storage is empty' "$WORK/empty.log"; }
  retry 300 says_empty || { tail -n 5 "$WORK/empty.log" | cut -c1-260; kubectl get pod,pvc -n "$ns"; fail "backup: openbao-0 does not say that the storage is empty"; }
  for i in 0 1 2; do says_initialised "$ns" "$i" && fail "backup: openbao-$i has a store although all volumes were deleted"; done
  # no backups while the store is new: the newest file in the bucket would be one of an empty store
  helm uninstall openbao -n "$ns" --wait >/dev/null
  for i in 0 1 2; do kubectl delete pvc "data-openbao-$i" -n "$ns" --ignore-not-found --wait=true >/dev/null; done
  kubectl delete cm openbao-initialised -n "$ns" >/dev/null
  helm install openbao "$CHART" -n "$ns" -f "$WORK/values-b.yaml" -f "$EXAMPLE" --set backup.enabled=false --wait --timeout 15m >/dev/null || fail "backup: helm install of the new store"
  retry 300 all_unsealed "$ns" || fail "backup: the new store did not open"
  new=$(cluster_ids "$ns"); [ "$new" != "$id" ] || fail "backup: control: the new store already has the old cluster id"
  public_key "$ns" > "$WORK/new.pem"; ! cmp -s "$WORK/b.pem" "$WORK/new.pem" || fail "backup: control: the new store already has the old key"

  head -c $((size / 2)) "$WORK/good.snap" > "$WORK/short.snap"
  cp "$WORK/good.snap" "$WORK/flipped.snap"; printf 'DAMAGED-DAMAGED!' | dd of="$WORK/flipped.snap" bs=1 seek=$((size / 2)) conv=notrunc 2>/dev/null
  for v in short flipped; do
    ! cmp -s "$WORK/good.snap" "$WORK/$v.snap" || fail "backup: control: the $v file is not damaged"
    if restore "$ns" "$WORK/$v.snap"; then fail "backup: a damaged backup ($v) was accepted"; fi
    ! grep -Eq 'was not asked|copy in the pod differs|permission denied' "$WORK/restore.out" || fail "backup: control: the damaged file ($v) never got to the restore: $(cat "$WORK/restore.out")"
    log "backup: damaged ($v): $(tr '\n' ' ' < "$WORK/restore.out" | cut -c1-260)"
    sleep 15
    retry 120 all_unsealed "$ns" && [ "$(cluster_ids "$ns")" = "$new" ] && signs "$ns" "$WORK/new.pem" || fail "backup: the damaged backup ($v) was refused, but the store is not as it was"
  done

  restore "$ns" "$WORK/good.snap" || { cat "$WORK/restore.out"; fail "backup: the good backup was refused"; }
  sleep 30
  server_state "$ns" | sed 's/^/[backup, restored] /'
  if retry 120 same_store "$ns" "$id"; then log "backup: the old cluster id on all three without a restart"
  else log "backup: after the restore the servers say: $(cluster_ids "$ns"); restarting all three"; kubectl delete pod -n "$ns" -l app.kubernetes.io/component=server --wait=true >/dev/null; fi
  proves_same backup "$ns" "$id" "$WORK/b.pem" "$WORK/b.der"
  head_is() { local t; t=$(consumer_token "$ns" krateo-audit-worm-verify consumer-audit-verify audit-worm-sign) && [ "$(bao_as "$ns" "$t" read -format=json "$HEAD" | jq -r .data.data.seq)" = 7 ]; }
  retry 60 head_is || fail "backup: the head record is not the one from before"
  same_contents backup "$ns"
  kubectl delete pod -n "$ns" -l app.kubernetes.io/component=server --wait=true >/dev/null
  proves_same "backup, all restarted" "$ns" "$id" "$WORK/b.pem" "$WORK/b.der"; same_contents "backup, all restarted" "$ns"
  helm upgrade openbao "$CHART" -n "$ns" -f "$WORK/values-b.yaml" -f "$EXAMPLE" --wait --timeout 15m >/dev/null || fail "backup: helm upgrade with the backup on again"
  kubectl set env cronjob/openbao-snapshot -n "$ns" S3CMD_EXTRA_FLAG="--region=us-east-1 --ca-certs=/openbao/tls/ca.crt" >/dev/null
  t0=$(date +%s); retry 300 backup_since "$ns" "$t0" || fail "backup: no backup of the restored store"
  log "backup: same cluster id, same key, the old signature verifies, a new one works, backups go on"
}

step_stopped() {
  local ns=$NS_B t0 line a b f me
  all_unsealed "$ns" && backup_since "$ns" 0 || fail "stopped: control: no store with a working backup"
  trap 'kubectl scale deploy/s3 -n "$NS_3" --replicas=1 >/dev/null 2>&1 || true' EXIT
  fresh() { # backups run every minute: the line carries a time between the CronJob's own before and after, and nothing fires
    t0=$(date +%s); retry 600 backup_since "$ns" "$t0" || fail "stopped: $1: no new backup"
    a=$(last_success "$ns"); line=$(status_line "$ns") || fail "stopped: the status Job wrote no line"; b=$(last_success "$ns"); f=$(last_backup "$line")
    log "stopped: $1: $line"
    [ -n "$a" ] && [[ ! "$f" < "$a" && ! "$f" > "$b" ]] || fail "stopped: $1: the line says $f, the CronJob $a to $b"
    [ "$(backup_alert "$ns" "$line")" = quiet ] || fail "stopped: $1: the Alert fires although the backup is fresh"
  }
  fresh "control, backups run"

  me=system:serviceaccount:$ns:openbao-status
  may() { kubectl auth can-i "$1" "$2" -n "$3" --as="$me" >/dev/null 2>&1; }
  may get cronjobs.batch/openbao-snapshot "$ns" || fail "stopped: control: the status job may not read the backup CronJob"
  for a in "get cronjobs.batch/openbao-status $ns" "get cronjobs.batch $ns" "list cronjobs.batch $ns" "patch cronjobs.batch/openbao-snapshot $ns" "get cronjobs.batch/openbao-snapshot default" "get jobs.batch $ns"; do
    # shellcheck disable=SC2086
    ! may $a || fail "stopped: the status job has more rights than it needs: $a"
  done
  kubectl get role openbao-status -n "$ns" -o json > "$WORK/role.json"
  jq 'del(.metadata.resourceVersion, .metadata.uid) | .rules |= map(select(.resources != ["cronjobs"]))' "$WORK/role.json" | kubectl replace -f - >/dev/null
  not_allowed() { ! may get cronjobs.batch/openbao-snapshot "$ns"; }; retry 30 not_allowed || fail "stopped: control: the right was not taken away"
  line=$(status_line "$ns") || fail "stopped: no status line when the CronJob cannot be read"; log "stopped: without the right: $line"
  [ "$(last_backup "$line")" = unknown ] || fail "stopped: the time could not be read, but the line does not say unknown"
  [ "$(jq -r .status <<< "$line")" = ok ] || fail "stopped: an unreadable backup time changes the state of the servers in the line"
  [ "$(backup_alert "$ns" "$line")" = fires ] || fail "stopped: the time could not be read and the Alert stays quiet"
  jq 'del(.metadata.resourceVersion, .metadata.uid)' "$WORK/role.json" | kubectl replace -f - >/dev/null

  kubectl scale deploy/s3 -n "$NS_3" --replicas=0 >/dev/null; kubectl wait --for=delete pod -l app=s3 -n "$NS_3" --timeout=120s >/dev/null
  t0=$(date +%s)
  failed_job() { kubectl get job -n "$ns" -o json | jq -e --argjson t "$t0" '[.items[] | select((.metadata.ownerReferences // [])[0].name == "openbao-snapshot" and (.status.startTime | fromdate) > $t and ([.status.conditions[]? | select(.type == "Failed" and .status == "True")] | length > 0))] | length > 0' >/dev/null; }
  retry 900 failed_job || { kubectl get job -n "$ns"; fail "stopped: control: the snapshot Job does not fail without its S3 server"; }
  ! backup_since "$ns" "$t0" || fail "stopped: control: a backup succeeded without an S3 server"
  a=$(last_success "$ns"); b=$(($(date -d "$a" +%s) + 605 - $(date +%s))); [ "$b" -le 0 ] || sleep "$b"
  line=$(status_line "$ns") || fail "stopped: the status Job wrote no line"; log "stopped: no backup for over 10 minutes: $line"
  [ "$(last_backup "$line")" = "$a" ] || fail "stopped: the line does not name the last good backup, $a"
  [ "$(backup_alert "$ns" "$line")" = fires ] || fail "stopped: the backup has stopped and the Alert stays quiet"
  kubectl scale deploy/s3 -n "$NS_3" --replicas=1 >/dev/null; kubectl rollout status deploy/s3 -n "$NS_3" --timeout=180s >/dev/null
  fresh "backups run again"
}

volumes_of() { kubectl get pv -o json | jq -r --arg ns "$1" '.items[] | select(.spec.claimRef.namespace == $ns) | .metadata.name + " " + .spec.claimRef.name + " " + .status.phase' | sort -k2; }
# by_rule WORDS command...: the command is refused, and with the chart's own message
# the two objects of the rule that keeps the store in NS, and their removal as in the README
rule_of() { kubectl get "${2:-validatingadmissionpolicy,validatingadmissionpolicybinding}" -l "app.kubernetes.io/instance=openbao,openbao-store-namespace=$1" -o name; }
rule_remove() { [ "$(rule_of "$1" | wc -l)" -eq 2 ] && kubectl delete validatingadmissionpolicybinding,validatingadmissionpolicy -l "app.kubernetes.io/instance=openbao,openbao-store-namespace=$1" >/dev/null; }
by_rule() { local o w=$1; shift; o=$("$@" 2>&1) && return 1; case "$o" in *"$w holds the key store openbao"*) return 0;; esac; return 1; }
step_retained() {
  local ns=$NS_R id before pv claim phase i
  kubectl apply -f - >/dev/null <<EOF
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata: {name: e2e-keep}
provisioner: $(kubectl get sc standard -o jsonpath='{.provisioner}')
volumeBindingMode: WaitForFirstConsumer
reclaimPolicy: Retain
EOF
  store_namespace "$ns"; selfinit_values | sed 's/^storage: {size: 1Gi}/storage: {size: 1Gi, storageClassName: e2e-keep}/' > "$WORK/values-r.yaml"
  grep -q e2e-keep "$WORK/values-r.yaml" || fail "retained: control: the class is not in the values"
  helm install openbao "$CHART" -n "$ns" -f "$WORK/values-r.yaml" -f "$EXAMPLE" --wait --timeout 15m >/dev/null || fail "retained: helm install"
  retry 300 all_unsealed "$ns" || fail "retained: the store did not open"
  id=$(cluster_ids "$ns"); public_key "$ns" > "$WORK/r.pem"; signs "$ns" "$WORK/r.pem" || fail "retained: control: no signature"
  cp "$WORK/sig.der" "$WORK/r.der"

  log "retained: storage.protectFromDeletion refuses to delete the claims and the namespace"
  can_delete() { local i; for i in 0 1 2; do kubectl delete pvc "data-openbao-$i" -n "$ns" --dry-run=server >/dev/null 2>&1 || return 1; done; kubectl delete namespace "$ns" --dry-run=server >/dev/null 2>&1; }
  can_delete || fail "retained: control: without the option the deletion is refused already"
  helm upgrade openbao "$CHART" -n "$ns" -f "$WORK/values-r.yaml" -f "$EXAMPLE" --set storage.protectFromDeletion=true --wait --timeout 15m >/dev/null || fail "retained: helm upgrade with the option"
  kubectl create namespace "$ns-other" >/dev/null
  for i in "data-openbao-0 $ns-other" "data-openbao-3 $ns" "unrelated $ns"; do
    kubectl create -n "${i#* }" -f - >/dev/null <<EOF
{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: ${i% *}}, spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 1Mi}}}}
EOF
  done
  protected() { # WHEN: all three claims one by one and all at once, and the namespace
    local i
    for i in 0 1 2; do retry 60 by_rule "this claim" kubectl delete pvc "data-openbao-$i" -n "$ns" --dry-run=server || fail "retained: $1: the claim of openbao-$i can be deleted"; done
    retry 60 by_rule "this claim" kubectl delete --raw "/api/v1/namespaces/$ns/persistentvolumeclaims?dryRun=All&labelSelector=app.kubernetes.io/name%3Dopenbao" || fail "retained: $1: the claims can be deleted all at once"
    retry 60 by_rule "this namespace" kubectl delete namespace "$ns" --dry-run=server || fail "retained: $1: the namespace can be deleted"
    for i in "data-openbao-0 $ns-other" "data-openbao-3 $ns" "unrelated $ns"; do kubectl delete pvc "${i% *}" -n "${i#* }" --dry-run=server >/dev/null || fail "retained: $1: the rule also refuses the claim $i"; done
    kubectl delete namespace "$ns-other" --dry-run=server >/dev/null || fail "retained: $1: the rule also refuses another namespace"
    log "retained: $1: the three claims and the namespace are refused, other claims and another namespace are not"
  }
  # the objects themselves: for a moment after their deletion the API server still refuses, so a refusal alone proves nothing
  rule_stays() { [ "$(rule_of "$ns" | wc -l)" -eq 2 ] || fail "retained: $1: the rule is gone"; }
  protected "option on"
  [ "$(kubectl get pvc -n "$ns" -l app.kubernetes.io/name=openbao -o name | wc -l | tr -d ' ')" = 3 ] || fail "retained: control: the label does not name the three claims"
  log "retained: the same release in another namespace is a second store with a rule of its own, and neither takes the other's"
  stamp() { kubectl get validatingadmissionpolicy,validatingadmissionpolicybinding -l "app.kubernetes.io/instance=openbao,openbao-store-namespace=$1" -o json | jq -r '.items[] | "\(.kind) \(.metadata.uid) \(.metadata.generation)"' | sort; }
  i=$(stamp "$ns"); store_namespace "$ns-elsewhere"
  helm install openbao "$CHART" -n "$ns-elsewhere" -f "$WORK/values-r.yaml" -f "$EXAMPLE" --set storage.protectFromDeletion=true --wait --timeout 15m > "$WORK/r.out" 2>&1 || { tail -n 5 "$WORK/r.out"; fail "retained: a second store next to the first one"; }
  retry 60 by_rule "this claim" kubectl delete pvc data-openbao-0 -n "$ns-elsewhere" --dry-run=server || fail "retained: the second store's claim can be deleted"
  [ "$(stamp "$ns")" = "$i" ] || fail "retained: the second store changed the rule of the first one"; protected "with a second store"
  helm uninstall openbao -n "$ns-elsewhere" --wait >/dev/null; rule_remove "$ns-elsewhere" || fail "retained: the second store's rule cannot be removed as the README says"
  rule_stays "the second store's rule removed"; protected "the second store's rule removed"
  retry 60 kubectl delete namespace "$ns-elsewhere" --wait=false || fail "retained: without its rule the second namespace cannot be deleted"
  helm uninstall openbao -n "$ns" --wait >/dev/null
  rule_stays "after helm uninstall"; protected "after helm uninstall"
  # once for real, not as a dry run
  by_rule "this claim" kubectl delete pvc data-openbao-0 -n "$ns" --wait=false || fail "retained: after helm uninstall the claim was deleted"
  by_rule "this namespace" kubectl delete namespace "$ns" --wait=false || fail "retained: after helm uninstall the namespace was deleted"
  helm install openbao "$CHART" -n "$ns" -f "$WORK/values-r.yaml" -f "$EXAMPLE" --set storage.protectFromDeletion=true --wait --timeout 15m > "$WORK/r.out" 2>&1 || { tail -n 5 "$WORK/r.out"; fail "retained: helm install next to the rule that stayed"; }
  proves_same "retained, installed again" "$ns" "$id" "$WORK/r.pem" "$WORK/r.der"
  helm upgrade openbao "$CHART" -n "$ns" -f "$WORK/values-r.yaml" -f "$EXAMPLE" --wait --timeout 15m >/dev/null || fail "retained: helm upgrade without the option"
  rule_stays "option off again"; protected "option off again"
  kubectl delete pvc data-openbao-3 unrelated -n "$ns" --wait=false >/dev/null; kubectl delete namespace "$ns-other" --wait=false >/dev/null

  log "retained: an administrator removes the rule, then the whole namespace is deleted"
  rule_remove "$ns" || fail "retained: the rule cannot be removed as the README says"
  retry 60 can_delete || fail "retained: the rule was removed but still refuses"
  before=$(volumes_of "$ns"); [ "$(echo "$before" | grep -c Bound)" = 3 ] || fail "retained: control: not three volumes: $before"
  kubectl delete namespace "$ns" --wait=true --timeout=300s >/dev/null || fail "retained: the namespace could not be deleted"
  sleep 30
  volumes_of "$ns" | sed 's/^/[retained] /'
  [ "$(volumes_of "$ns" | grep -c Released)" = 3 ] || fail "retained: the volumes did not stay"
  # each volume goes back to the claim it had: only the identity of the old claim is removed, its name stays
  volumes_of "$ns" > "$WORK/volumes"
  while read -r pv claim phase; do
    kubectl patch pv "$pv" --type=json -p '[{"op":"remove","path":"/spec/claimRef/uid"},{"op":"remove","path":"/spec/claimRef/resourceVersion"}]' >/dev/null </dev/null || fail "retained: $pv ($claim, $phase) cannot be released"
  done < "$WORK/volumes"
  store_namespace "$ns"
  kubectl create configmap openbao-initialised -n "$ns" --from-literal=initialised-by=kept-volumes >/dev/null   # an empty volume must never become a new store
  helm install openbao "$CHART" -n "$ns" -f "$WORK/values-r.yaml" -f "$EXAMPLE" --wait --timeout 15m > "$WORK/r.out" 2>&1 || { tail -n 5 "$WORK/r.out"; kubectl logs -n "$ns" job/openbao-mark --tail=5 2>&1 || true; fail "retained: helm install on the kept volumes"; }
  [ "$(volumes_of "$ns" | cut -d' ' -f1,2)" = "$(echo "$before" | cut -d' ' -f1,2)" ] || fail "retained: a server did not get its own volume back: $(volumes_of "$ns")"
  proves_same retained "$ns" "$id" "$WORK/r.pem" "$WORK/r.der"
  log "retained: same volumes, same cluster id, same key, the old signature verifies, a new one works"

  if kubectl get namespace "$NS_B" >/dev/null 2>&1; then
    [ "$(volumes_of "$NS_B" | grep -c 'data-openbao-.*Bound')" = 3 ] || fail "retained: control: the store on the usual class has no three volumes"
    kubectl delete namespace "$NS_B" --wait=true --timeout=300s >/dev/null
    gone() { [ -z "$(volumes_of "$NS_B")" ]; }
    retry 180 gone || fail "retained: control: volumes of the usual class stayed: $(volumes_of "$NS_B")"
    log "retained: with the usual class (reclaim policy $(kubectl get sc standard -o jsonpath='{.reclaimPolicy}')) the volumes went with the namespace"
  fi
}

# An interrupted second phase can end like this: back to the first one, which has the request only. The servers go, the claims must not.
step_phaseone() {
  local ns=$NS_I id before key rule i
  settled phaseone "$ns"
  id=$(cluster_ids "$ns"); cp "$WORK/sig.der" "$WORK/p.der"
  phase_two() { helm upgrade openbao "$CHART" -n "$ns" -f "$WORK/values-i1.yaml" -f "$WORK/values-i2.yaml" -f "$EXAMPLE" --set-file unseal.kmip.csr.certificate="$WORK/i-cert.pem" --set storage.protectFromDeletion=true --wait --timeout 15m > "$WORK/p.out" 2>&1; }
  claims() { kubectl get pvc -n "$ns" -o json | jq -r '.items[] | select(.metadata.name | startswith("data-openbao-")) | [.metadata.name, .metadata.uid, .spec.volumeName, (.metadata.deletionTimestamp // "stays")] | join(" ")' | sort; }
  trap 'rule_remove "$NS_I" 2>/dev/null || true' EXIT
  phase_two || { tail -n 5 "$WORK/p.out"; fail "phaseone: helm upgrade with the rule"; }
  before=$(claims); [ "$(echo "$before" | grep -c ' stays$')" = 3 ] || fail "phaseone: control: not three claims: $before"
  key=$(kubectl get secret kmip-client -n "$ns" -o jsonpath='{.metadata.uid} {.metadata.resourceVersion}'); rule_uid() { kubectl get "$(rule_of "$ns" validatingadmissionpolicy)" -o jsonpath='{.metadata.uid}'; }; rule=$(rule_uid); [ -n "$rule" ] || fail "phaseone: control: no rule"
  for i in 0 1 2; do retry 60 by_rule "this claim" kubectl delete pvc "data-openbao-$i" -n "$ns" --dry-run=server || fail "phaseone: control: the rule does not refuse the claim of openbao-$i"; done

  log "phaseone: back to revision 1, the request only"
  helm rollback openbao 1 -n "$ns" > "$WORK/p.out" 2>&1 || { tail -n 5 "$WORK/p.out"; fail "phaseone: helm rollback to the first phase"; }
  no_servers() { [ -z "$(kubectl get statefulset,pod -n "$ns" -l app.kubernetes.io/component=server -o name)" ] && ! kubectl get statefulset openbao -n "$ns"; }
  retry 300 no_servers || { kubectl get statefulset,pod -n "$ns"; fail "phaseone: control: the servers are still there"; }
  sleep 30
  [ "$(claims)" = "$before" ] || fail "phaseone: the claims are not the ones from before: $(claims)"
  for i in 0 1 2; do by_rule "this claim" kubectl delete pvc "data-openbao-$i" -n "$ns" --dry-run=server || fail "phaseone: without servers the rule does not refuse the claim of openbao-$i"; done
  kubectl get cm openbao-initialised -n "$ns" >/dev/null || fail "phaseone: the mark is gone"
  [ "$(kubectl get secret kmip-client -n "$ns" -o jsonpath='{.metadata.uid} {.metadata.resourceVersion}')" = "$key" ] || fail "phaseone: the first phase changed the Secret with the private key"
  log "phaseone: no server, the three claims, the rule, the mark and the private key are untouched"

  phase_two || { tail -n 5 "$WORK/p.out"; fail "phaseone: the second phase over claims and rule that stayed"; }
  [ "$(claims)" = "$before" ] || fail "phaseone: the second phase made new claims: $(claims)"
  [ "$(rule_uid)" = "$rule" ] || fail "phaseone: the rule is not the one that stayed"
  proves_same phaseone "$ns" "$id" "$WORK/i.pem" "$WORK/p.der"
  log "phaseone: same claims, same cluster id, same key, the old signature verifies, a new one works"
}

step_shamir() {
  local i j n ns=$NS_S u0 u1 u2 shares=() root active nonce out new
  { common_values; printf 'unseal: {mode: shamir}\ninit:\n  pgpPublicKeys:\n%s' "$PGP_YAML"; } > "$WORK/values-s.yaml"
  helm install openbao "$CHART" -n "$ns" --create-namespace -f "$WORK/values-s.yaml" --wait --timeout 5m >/dev/null \
    || fail "shamir: helm install --wait did not reach the init Job"
  kubectl get cm openbao-init-output -n "$ns" -o jsonpath='{.data.init-output\.json}' > "$WORK/init-s.json"
  for i in 0 1 2; do shares+=("$(decrypt_b64 "$(jq -r ".unseal_keys_b64[$i]" "$WORK/init-s.json")")"); done
  for i in 0 1 2; do know "share $i of the store opened by hand" "${shares[$i]}"; done
  # with --wait done: openbao-0 is initialised and sealed, the two others wait for it. All three run, so all can be opened.
  sleep 20
  server_state "$ns" | sed 's/^/[shamir, installed] /'
  retry 60 sealed_answer "$ns" 0 || fail "shamir: control: openbao-0 is not sealed after the installation"
  ready "$ns" 0 && fail "shamir: openbao-0 is closed and says it is ready"
  for i in 0 1 2; do [ "$(kubectl get pod "openbao-$i" -n "$ns" -o jsonpath='{.status.phase}')" = Running ] || fail "shamir: openbao-$i does not run while openbao-0 is sealed"; done
  # the shares go in through the internal name, from another server: a sealed server must be reachable for whoever opens it
  give_shares() { # TARGET
    local from=$(( ($1 + 1) % 3 )) s
    for s in "${shares[@]}"; do
      bao0 "$ns" "openbao-$from" bao operator unseal -address="https://openbao-$1.openbao-internal.$ns.svc:8200" -format=json "$s" 2>/dev/null | jq -e '.sealed == false' >/dev/null && return 0
    done
    return 1
  }
  open_by_hand() { retry 180 give_shares "$1" && retry 60 is_open "$ns" "$1"; }
  for i in 0 1 2; do open_by_hand "$i" || fail "shamir: openbao-$i could not be unsealed"; done
  for i in 0 1 2; do retry 60 ready "$ns" "$i" || fail "shamir: openbao-$i is open and not ready"; done
  log "shamir: restore of a snapshot"
  root=$(decrypt_b64 "$(jq -r .root_token "$WORK/init-s.json")"); know "root token of the store opened by hand" "$root"
  retry 120 has_active "$ns" || fail "shamir: no active server"
  as_root() { bao0 "$ns" "$(kubectl get pod -n "$ns" -l openbao-active=true -o jsonpath='{.items[0].metadata.name}')" env "BAO_TOKEN=$root" bao "$@"; }
  as_root write sys/policies/acl/e2e-before policy='path "x" { capabilities = ["read"] }' >/dev/null || fail "shamir: cannot write a policy"
  active=$(kubectl get pod -n "$ns" -l openbao-active=true -o jsonpath='{.items[0].metadata.name}')
  as_root operator raft snapshot save /tmp/e2e.snap >/dev/null || fail "shamir: no snapshot"
  as_root write sys/policies/acl/e2e-after policy='path "x" { capabilities = ["read"] }' >/dev/null
  bao0 "$ns" "$active" env "BAO_TOKEN=$root" bao operator raft snapshot restore -force /tmp/e2e.snap >/dev/null || fail "shamir: the restore was refused"
  sleep 30
  server_state "$ns" | sed 's/^/[shamir, restored] /'
  for i in 0 1 2; do is_open "$ns" "$i" || open_by_hand "$i" || fail "shamir: openbao-$i could not be unsealed after the restore"; done
  for i in 0 1 2; do retry 60 ready "$ns" "$i" || fail "shamir: openbao-$i is not ready after the restore"; done
  restored() { local l; l=$(as_root policy list) || return 1; case "$l" in *e2e-after*) return 1;; *e2e-before*) return 0;; esac; return 1; }
  retry 120 restored || fail "shamir: the store does not hold the state of the snapshot"
  log "shamir: new shares"
  nonce=$(as_root write -format=json sys/rotate/root/init secret_shares=3 secret_threshold=2 | jq -r .data.nonce)
  for i in 0 1 2; do out=$(as_root write -format=json sys/rotate/root/update nonce="$nonce" key="${shares[$i]}") || fail "shamir: a share was refused for the new shares"; done
  new=$(printf '%s' "$out" | jq -r '.data.keys_base64 | length')
  [ "$new" = 3 ] || fail "shamir: no new shares"
  shares=("$(printf '%s' "$out" | jq -r '.data.keys_base64[0]')" "$(printf '%s' "$out" | jq -r '.data.keys_base64[1]')"); unset out
  for i in 0 1 2; do is_open "$ns" "$i" && ready "$ns" "$i" || fail "shamir: openbao-$i is not open and ready after the new shares"; done
  log "shamir: rolling restart, opened with the new shares"
  u0=$(uid "$ns" 0); u1=$(uid "$ns" 1); u2=$(uid "$ns" 2)
  kubectl rollout restart statefulset/openbao -n "$ns"
  for i in 2 1 0; do
    case $i in 2) j=$u2;; 1) j=$u1;; 0) j=$u0;; esac
    restarted() { local u; u=$(uid "$ns" "$i"); [ -n "$u" ] && [ "$u" != "$j" ]; }
    retry 180 restarted || fail "shamir: the rollout did not come to openbao-$i"
    sleep 45
    n=$(closed_count "$ns")
    server_state "$ns" | sed "s/^/[shamir, at openbao-$i] /"
    [ "$n" -eq 1 ] || fail "shamir: the rollout went on: $n of 3 servers are closed, nobody had unsealed openbao-$i"
    open_by_hand "$i" || fail "shamir: openbao-$i could not be unsealed"
  done
  kubectl rollout status statefulset/openbao -n "$ns" --timeout=120s >/dev/null || fail "shamir: the rollout did not finish"
}

# ---- the backup login that is copied from another namespace, and a login that may not delete
backup_job() { # NS NAME: one backup by hand, with the test server's CA; its result, and its log in backup.log
  # the Job keeps its owner, as with the README's command: only then does the CronJob count it as its last success
  kubectl delete job "$2" -n "$1" --ignore-not-found >/dev/null
  kubectl create job "$2" --from=cronjob/openbao-snapshot -n "$1" --dry-run=client -o json | jq '.spec.backoffLimit = 0 | .spec.template.spec.containers[0].env += [{"name":"S3CMD_EXTRA_FLAG","value":"--region=us-east-1 --ca-certs=/openbao/tls/ca.crt"}]' | kubectl create -n "$1" -f - >/dev/null || return 1
  job_ended() { [ -n "$(kubectl get job "$2" -n "$1" -o jsonpath='{.status.conditions[?(@.status=="True")].type}')" ]; }
  retry 240 job_ended "$1" "$2"; kubectl logs -n "$1" "job/$2" --tail=20 > "$WORK/backup.log" 2>&1 || true
  kubectl get job "$2" -n "$1" -o json | jq -e '.status.succeeded == 1' >/dev/null
}
login_source() { # NAME PASSWORD: the Secret of the other namespace, under key names of its own
  kubectl create secret generic bucket-login -n e2e-logins --from-literal=user="$1" --from-literal=pass="$2" --dry-run=client -o yaml | kubectl apply -f - >/dev/null; }
login_right() { # the owner of that namespace lets the chart's ServiceAccount get this one Secret
  kubectl create role bucket-login -n e2e-logins --verb=get --resource=secrets --resource-name=bucket-login --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  kubectl create rolebinding bucket-login -n e2e-logins --role=bucket-login --serviceaccount="$NS_L:openbao-backup-login" --dry-run=client -o yaml | kubectl apply -f - >/dev/null; }
login_state() { kubectl get externalsecret openbao-backup-login -n "$NS_L" -o json | jq -r '[.status.conditions[]? | select(.type == "Ready")][0] | "\(.status)/\(.reason)"'; }
login_phase_two() { helm upgrade openbao "$CHART" -n "$NS_L" -f "$WORK/values-l1.yaml" -f "$WORK/values-l2.yaml" -f "$EXAMPLE" --set-file unseal.kmip.csr.certificate="${1:-$WORK/l-cert.pem}" --wait --timeout 15m > "$WORK/l.out" 2>&1; }
uids() { echo "$(uid "$1" 0) $(uid "$1" 1) $(uid "$1" 2)"; }
step_login() {
  local ns=$NS_L p1 p2 n u obj line
  kubectl get namespace "$NS_3" >/dev/null 2>&1 || s3_server || fail "login: control: the test S3 server does not work"
  p1=$(openssl rand -hex 16); p2=$(openssl rand -hex 16); s3_login add store-one "$p1" || fail "login: control: no login at the test S3 server"
  helm install external-secrets oci://ghcr.io/external-secrets/charts/external-secrets --version "$ESO_VERSION" -n external-secrets --create-namespace --wait --timeout 8m >/dev/null || fail "login: control: external-secrets"
  kubectl create namespace e2e-logins >/dev/null; kubectl create namespace "$ns" >/dev/null
  kubectl create configmap kmip-ca -n "$ns" --from-file=ca.crt="$WORK/kmip-ca.crt" >/dev/null
  { common_values; cat <<EOF
init: {enabled: false}
selfInit: {enabled: true}
unseal: {mode: kmip, kmip: {clientSecretRef: {name: kmip-client}, csr: {enabled: true, keyType: ecdsa-p256, subject: {commonName: openbao-unseal}}}}
backup:
  enabled: true
  schedule: "17 3 29 2 *"
  s3:
    {host: "$S3_HOST", region: us-east-1, bucket: backups, uri: "s3://backups/login/", expireDays: 3650, requireLogin: true,
     login: {enabled: true, refreshInterval: 15s, source: {namespace: e2e-logins, secretName: bucket-login, accessKeyIdKey: user, secretAccessKeyKey: pass}}}
EOF
  } > "$WORK/values-l1.yaml"; kmip_values > "$WORK/values-l2.yaml"

  log "login: phase 1, with the login's objects and without its source"
  helm install openbao "$CHART" -n "$ns" -f "$WORK/values-l1.yaml" -f "$EXAMPLE" --wait --timeout 5m >/dev/null || fail "login: phase 1"
  kubectl wait --for=condition=complete job/openbao-kmip-csr -n "$ns" --timeout=300s >/dev/null || fail "login: the request Job did not complete"
  kubectl get serviceaccount/openbao-backup-login secretstore/openbao-backup-login externalsecret/openbao-backup-login -n "$ns" >/dev/null || fail "login: phase 1 does not bring the login's objects"
  [ -z "$(kubectl get role,rolebinding,clusterrole,clusterrolebinding -A -o json | jq -r '.items[] | select(any(.subjects[]?; .name == "openbao-backup-login")) | .metadata.name')" ] || fail "login: the chart gave its ServiceAccount a right"
  kubectl get cm kmip-client-csr -n "$ns" -o jsonpath='{.data.request\.csr}' > "$WORK/l.csr"; sign_with_test_ca "$ns" "$WORK/l.csr" l-client "$WORK/l-cert.pem" >/dev/null

  log "login: phase 2 without the login"
  ! login_phase_two || fail "login: a new store was made without the login of its backup"
  log "login: helm says: $(grep -i error "$WORK/l.out" | tail -n 1 | cut -c1-240)"
  kubectl logs -n "$ns" job/openbao-needs-backup-login > "$WORK/l.log" 2>&1; sed 's/^/[login] /' "$WORK/l.log" | cut -c1-330
  for n in "Secret openbao-backup-login in namespace $ns" "Missing in it: AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY" "copied from Secret bucket-login in namespace e2e-logins"; do grep -qF "$n" "$WORK/l.log" || fail "login: the check does not say: $n"; done
  [ -z "$(kubectl get statefulset,pvc -n "$ns" -o name)" ] || fail "login: the refused second phase made servers or volumes"

  log "login: the source comes, the same command again"
  login_source store-one "$p1"; login_right; n=$(date +%s)
  # after failed tries the External Secrets Operator pauses longer and longer, up to 7 minutes, for the SecretStore and for the ExternalSecret
  # each on its own: the README says so, and that the command is repeated when the copy is there
  kubectl wait --for=condition=Ready externalsecret/openbao-backup-login -n "$ns" --timeout=960s >/dev/null || { kubectl get secretstore,externalsecret openbao-backup-login -n "$ns" -o json | jq -r '.items[] | .kind + ": " + ([.status.conditions[]? | "\(.status) \(.reason) \(.message)"] | join("; "))' | cut -c1-400 | sed 's/^/[login] /'; kubectl get events -n "$ns" -o json | jq -r '.items[] | select(.involvedObject.name == "openbao-backup-login") | "\(.lastTimestamp) \(.involvedObject.kind) \(.reason) \(.message)"' | tail -n 8 | cut -c1-300 | sed 's/^/[login] /'; fail "login: the login was not copied within 16 minutes after its source came"; }
  log "login: copied $(($(date +%s) - n)) s after the source came, nobody touched it"
  login_phase_two || { tail -n 5 "$WORK/l.out"; kubectl logs -n "$ns" job/openbao-needs-backup-login 2>&1 | tail -n 5; kubectl get externalsecret -n "$ns"; fail "login: phase 2 with the login there"; }
  retry 300 all_unsealed "$ns" || fail "login: the store did not open"; retry 120 has_active "$ns"
  public_key "$ns" > "$WORK/l.pem"; signs "$ns" "$WORK/l.pem" || fail "login: control: no signature"; u=$(uids "$ns")
  s3_as() { kubectl exec -n "$NS_3" s3-tools -- env AWS_ACCESS_KEY_ID="$1" AWS_SECRET_ACCESS_KEY="$2" s3cmd --region=us-east-1 --host="$S3_HOST" --host-bucket=backups --ca-certs=/ca/ca.crt "${@:3}" </dev/null; }
  backup_job "$ns" by-hand-1 || { sed 's/^/[login] /' "$WORK/backup.log"; fail "login: the backup with a login that may not delete did not succeed"; }
  obj=$(s3 ls s3://backups/login/ | awk '{print $4}' | tail -n 1); case "$obj" in s3://backups/login/bao_2[0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]-[0-9][0-9][0-9][0-9].snapshot) ;; *) fail "login: the backup has no name with date and time: '$obj'";; esac
  ! s3_as store-one "$p1" del "$obj" > "$WORK/del.out" 2>&1 || fail "login: control: this login may delete"
  grep -qi 'denied\|403' "$WORK/del.out" || { cat "$WORK/del.out"; fail "login: control: the deletion failed for another reason"; }
  s3 ls "$obj" | grep -cF "$obj" >/dev/null || fail "login: control: the backup is gone"
  log "login: $obj written and the clean-up went through; the same login may not delete it"

  log "login: another login in the source, the old one is switched off"
  s3_login add store-two "$p2" && s3_login remove store-one || fail "login: control: the logins at the test S3 server"
  login_source store-two "$p2"
  copied() { [ "$(kubectl get secret openbao-backup-login -n "$ns" -o jsonpath='{.data.AWS_ACCESS_KEY_ID}' | base64 -d)" = "$1" ]; }
  retry 120 copied store-two || fail "login: the changed login was not copied"
  backup_job "$ns" by-hand-2 || { sed 's/^/[login] /' "$WORK/backup.log"; fail "login: the next backup does not use the changed login"; }

  log "login: the source cannot be read any more"
  kubectl delete rolebinding bucket-login -n e2e-logins >/dev/null
  not_synced() { case "$(login_state)" in False/*) return 0;; *) return 1;; esac; }; retry 180 not_synced || fail "login: control: the source is still read: $(login_state)"
  log "login: ExternalSecret: $(login_state)"; sleep 45
  copied store-two || fail "login: the last login did not stay"
  backup_job "$ns" by-hand-3 || fail "login: without its source the backup does not go on with the last login"

  log "login: the store refuses the login"
  s3_login remove store-two || fail "login: control: the login cannot be removed"
  obj=$(kubectl get job by-hand-3 -n "$ns" -o jsonpath='{.status.completionTime}'); [ -n "$obj" ] || fail "login: control: no backup has succeeded so far"
  counted() { [ "$(last_success "$ns")" = "$obj" ]; }; retry 60 counted || fail "login: the last backup by hand is not counted: $(last_success "$ns"), it ended $obj"
  ! backup_job "$ns" by-hand-4 || fail "login: control: the backup goes through with a login that does not exist"
  line=$(status_line "$ns") || fail "login: no status line"; log "login: refused, the last good backup stays $obj: $line"
  [ "$(last_backup "$line")" = "$obj" ] || fail "login: after a refused login the status line does not carry the time of the last good backup"
  sed 's/^/[login] /' "$WORK/backup.log" | tail -n 2 | cut -c1-240
  kubectl delete secret openbao-backup-login -n "$ns" >/dev/null; sleep 30
  ! kubectl get secret openbao-backup-login -n "$ns" >/dev/null 2>&1 || fail "login: control: the Secret is back"
  login_phase_two || { tail -n 5 "$WORK/l.out"; fail "login: an initialised store is held up by the missing login"; }
  [ "$(uids "$ns")" = "$u" ] || fail "login: servers were restarted: $(uids "$ns"), before $u"
  all_unsealed "$ns" && signs "$ns" "$WORK/l.pem" || fail "login: the store does not serve without a backup login"
  log "login: backups fail, the store was never restarted and signs, and an upgrade goes through"

  log "login: no server answers the status job: how late is its line?"
  kubectl get networkpolicy openbao -n "$ns" -o json | jq 'del(.metadata.uid, .metadata.resourceVersion, .metadata.creationTimestamp, .metadata.managedFields)' > "$WORK/netpol.json"
  jq '.spec.ingress = []' "$WORK/netpol.json" | kubectl replace -f - >/dev/null || fail "login: control: the network rule cannot be changed"; sleep 15
  p1=$(status_line "$ns") || fail "login: no status line while no server answers"
  n=$(($(date -d "$(jq -r .time <<< "$p1")" +%s) - $(date -d "$(kubectl get job e2e-status -n "$ns" -o jsonpath='{.metadata.creationTimestamp}')" +%s)))
  kubectl replace -f "$WORK/netpol.json" >/dev/null
  log "login: the line came $n s after the start of the Job: $p1"
  printf '%s' "$p1" | jq -e '.status == "problem" and .unreachable_pods == 3' >/dev/null || fail "login: control: the servers did answer"
  [ "$n" -ge 15 ] && [ "$n" -le 150 ] || fail "login: the line needs $n s: not a wait for silent servers, or too close to the window's end"
  retry 120 all_unsealed "$ns" && retry 120 has_active "$ns" && signs "$ns" "$WORK/l.pem" || fail "login: the store does not sign after the network rule is back"
}

# cert_until FILE SECONDS: the same request, signed by the test CA with an end that many seconds from now (cert-manager gives an hour at least)
cert_until() {
  local d="$WORK/ca"; mkdir -p "$d"; rm -f "$d"/index* "$d"/serial*; : > "$d/index.txt"; openssl rand -hex 12 > "$d/serial"
  kubectl get secret e2e-ca -n cert-manager -o jsonpath='{.data.tls\.key}' | base64 -d > "$d/ca.key"; kubectl get secret e2e-ca -n cert-manager -o jsonpath='{.data.tls\.crt}' | base64 -d > "$d/ca.crt"
  printf '[ca]\ndefault_ca=c\n[c]\ndatabase=%s/index.txt\nserial=%s/serial\nnew_certs_dir=%s\ndefault_md=sha256\npolicy=p\nx509_extensions=e\n[p]\ncommonName=supplied\norganizationName=optional\n[e]\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' "$d" "$d" "$d" > "$d/ca.cnf"
  openssl ca -batch -config "$d/ca.cnf" -cert "$d/ca.crt" -keyfile "$d/ca.key" -in "$WORK/l.csr" -out "$1" -notext -startdate "$(date -u -d '-1 hour' +%Y%m%d%H%M%SZ)" -enddate "$(date -u -d "+$2 seconds" +%Y%m%d%H%M%SZ)" 2> "$d/ca.err" || { cat "$d/ca.err"; rm -f "$d/ca.key"; return 1; }
  rm -f "$d/ca.key"
}
# cert_line NS: the line of the status Job about the certificate; the Job ends red when the certificate is near its end
cert_line() {
  status_line "$1" >/dev/null || return 1
  has_cert() { kubectl logs -n "$1" job/e2e-status -c publish > "$WORK/cert.log" 2>/dev/null; grep -q '"msg":"openbao client certificate"' "$WORK/cert.log"; }
  retry 120 has_cert "$1" || return 1; grep '"msg":"openbao client certificate"' "$WORK/cert.log" | head -n 1
}
cert_alert() { # LINE: would the Alert fire after two runs with this line?
  helm template openbao "$CHART" -n "$NS_L" -f "$WORK/values-l1.yaml" -f "$WORK/values-l2.yaml" -f "$EXAMPLE" --set-file unseal.kmip.csr.certificate="$WORK/l-cert.pem" --set alerts.enabled=true -s templates/alerts.yaml > "$WORK/alerts.yaml" </dev/null
  printf '60\t%s\n360\t%s\n' "$1" "$1" | sh "$here/hack/alert-fires.sh" "$WORK/alerts.yaml" openbao-certificate "$NS_L"
}
step_certificate() {
  local ns=$NS_L id u line end left i
  retry 300 all_unsealed "$ns" && retry 120 has_active "$ns" && signs "$ns" "$WORK/l.pem" || fail "certificate: control: no store that signs"
  id=$(cluster_ids "$ns"); SIG="$WORK/l.der" signs "$ns" "$WORK/l.pem"
  line=$(cert_line "$ns") || fail "certificate: no line about the certificate"; log "certificate: $line"
  [ "$(cert_alert "$line")" = quiet ] || fail "certificate: the Alert fires with a certificate of 90 days"
  log "certificate: the same request, signed for 20 minutes only"
  cert_until "$WORK/l-short.pem" 1200 || fail "certificate: control: the short certificate was not signed"; end=$(($(date +%s) + 1200))
  u=$(uids "$ns"); login_phase_two "$WORK/l-short.pem" || { tail -n 5 "$WORK/l.out"; fail "certificate: upgrade to the new certificate"; }
  for i in $(uids "$ns"); do case " $u " in *" $i "*) fail "certificate: a server still runs with the old certificate";; esac; done
  retry 300 all_unsealed "$ns" || fail "certificate: the store did not open with the new certificate"
  [ "$(date +%s)" -lt "$end" ] || fail "certificate: control: the upgrade took longer than the certificate is valid"
  line=$(cert_line "$ns") || fail "certificate: no line about the certificate"; log "certificate: $line"
  [ "$(jq -r .level <<< "$line")" = WARN ] && [ "$(cert_alert "$line")" = fires ] || fail "certificate: near its end and the Alert stays quiet"
  [ "$(jq -r .days_left <<< "$line")" = 0 ] && [ "$(date +%s)" -lt "$end" ] || fail "certificate: control: the certificate had already expired when the Alert fired"
  log "certificate: the Alert fires $((end - $(date +%s))) s before the end"
  u=$(uids "$ns"); left=$((end + 720 - $(date +%s))); log "certificate: waiting until 12 minutes after its end, $left s"; sleep "$left"
  [ "$(uids "$ns")" = "$u" ] && all_unsealed "$ns" && signs "$ns" "$WORK/l.pem" || { server_state "$ns"; fail "certificate: the running store did not go on after the certificate's end"; }
  line=$(cert_line "$ns"); log "certificate: 12 minutes after its end all three servers are open and sign: $line"
  [ "$(jq -r .days_left <<< "$line")" = -1 ] || fail "certificate: the line does not say that it has expired"
  ! login_phase_two "$WORK/l-short.pem" || fail "certificate: an upgrade with the expired certificate went through"
  kubectl logs -n "$ns" job/openbao-kmip-cert > "$WORK/l.log" 2>&1; grep -q 'it has expired' "$WORK/l.log" || { cat "$WORK/l.log"; fail "certificate: the refusal does not name the reason"; }

  log "certificate: one server restarts with the expired certificate"
  kubectl delete pod openbao-2 -n "$ns" --wait=true >/dev/null; sleep 120
  ! is_open "$ns" 2 || fail "certificate: control: a restarted server opened with an expired certificate"
  kubectl logs -n "$ns" openbao-2 -c openbao --tail=40 2>/dev/null | grep -i 'expired\|certificate\|kmip' | tail -n 2 | cut -c1-260 | sed 's/^/[certificate] /' || true
  is_open "$ns" 0 && is_open "$ns" 1 && retry 180 signs "$ns" "$WORK/l.pem" || fail "certificate: the two other servers do not sign"
  log "certificate: openbao-2 stays closed, the two others sign; now a new certificate for the same request"
  login_phase_two "$WORK/l-cert.pem" || { tail -n 5 "$WORK/l.out"; server_state "$ns"; fail "certificate: the renewal did not finish"; }
  proves_same certificate "$ns" "$id" "$WORK/l.pem" "$WORK/l.der"
  line=$(cert_line "$ns"); [ "$(cert_alert "$line")" = quiet ] || fail "certificate: the Alert still fires after the renewal: $line"
  log "certificate: renewed, the same store, all three open"
}

# ---------------------------------------------------------------- no secret in any log
# logs_start: from now on every node keeps a copy of the container logs, and the values of all Secrets are noted
logs_start() {
  : > "$WORK/known"; kubectl create namespace e2e-logs >/dev/null
  kubectl apply -n e2e-logs -f - >/dev/null <<'EOF'
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: keeper}
spec:
  selector: {matchLabels: {app: keeper}}
  template:
    metadata: {labels: {app: keeper}}
    spec:
      tolerations: [{operator: Exists}]
      terminationGracePeriodSeconds: 1
      containers:
        - name: keeper
          image: mirror.gcr.io/library/busybox:1.37
          command:
            - sh
            - -c
            # a hard link, no copy: it is the very file the container writes to, so nothing is missing, also when the Pod is gone. Its name ends
            # with the file's number, so that a log that was rotated is not taken twice
            - |
              cd /var/log/pods
              look() { find bao-* -type f 2>/dev/null | while read -r f; do n=$(stat -c %i "$f" 2>/dev/null) || continue; t=/var/log/e2e-keep/${f%/*}
                ls "$t"/*."$n" >/dev/null 2>&1 || { mkdir -p "$t"; ln "$f" "$t/${f##*/}.$n" 2>/dev/null; }; done; }
              mkdir -p /var/log/e2e-keep; while [ ! -e /tmp/stop ]; do look; usleep 200000; done; look; touch /tmp/stopped; sleep 86400
          volumeMounts: [{name: log, mountPath: /var/log}]
      volumes: [{name: log, hostPath: {path: /var/log}}]
EOF
  kubectl rollout status daemonset/keeper -n e2e-logs --timeout=180s >/dev/null || fail "logs: control: nobody keeps the logs"
  python3 "$here/hack/log-secrets.py" watch "$WORK/known" 2> "$WORK/watch.err" & LOG_WATCH=$!
}
know() { [ "$LOG_SEARCH" != true ] || printf '%s' "$2" | python3 "$here/hack/log-secrets.py" add "$WORK/known" "$1"; }
# own_counts: how many lines Kubernetes itself says each container of a bao- namespace has written, for every one that is still there
own_counts() {
  kubectl get pod -A -o json | jq -r '.items[] | select(.metadata.namespace | startswith("bao-")) | .metadata as $m | ((.status.initContainerStatuses // []) + (.status.containerStatuses // []))[] | select(.state.waiting | not) | [$m.namespace, $m.name, $m.uid, .name, .restartCount] | @tsv' > "$WORK/there"
  local ns p u c r; while IFS=$'\t' read -r ns p u c r; do kubectl logs -n "$ns" "$p" -c "$c" --tail=-1 </dev/null > "$WORK/one" 2>/dev/null || continue; echo "${ns}_${p}_$u/$c $r $(wc -l < "$WORK/one")"; done < "$WORK/there"
}
# planted NAME VALUE: a container that writes the value into its log; the search has to find each of them
planted() {
  kubectl create secret generic "$1" -n bao-planted --from-literal=v="$2" >/dev/null
  kubectl apply -n bao-planted -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1}
spec:
  restartPolicy: Never
  containers: [{name: $1, image: "mirror.gcr.io/library/busybox:1.37", command: [sh, -c, 'echo "value: \$V"'], env: [{name: V, valueFrom: {secretKeyRef: {name: $1, key: v}}}]}]
EOF
  kubectl wait -n bao-planted "pod/$1" --for=jsonpath='{.status.phase}'=Succeeded --timeout=120s >/dev/null || fail "logs: control: the container $1 did not run"
}
step_logs() {
  local ns t='' key p x
  kill -0 "$LOG_WATCH" 2>/dev/null || { cat "$WORK/watch.err"; fail "logs: control: the values of the Secrets were not watched to the end"; }
  kubectl create namespace bao-planted >/dev/null
  for ns in "$NS_I" "$NS_L" "$NS_B" "$NS_F"; do t=$(consumer_token "$ns" krateo-audit-worm-seal consumer-audit-seal audit-worm-sign 2>/dev/null) && [ -n "$t" ] && break; t=; done
  # without a store that gives a token (only some steps ran) the planted one has a token's form
  [ -n "$t" ] || { t="s.$(openssl rand -hex 12)"; log "logs: no store gives a token now, the planted one is made up"; }
  key=$(openssl ecparam -name prime256v1 -genkey -noout); x=$(openssl rand -hex 16); know "a value only the test knows" "$x"
  planted planted-store-token "$t"; planted planted-serviceaccount-token "$(kubectl create token default -n bao-planted)"
  planted planted-private-key "$key"; planted planted-known-value "$x"; planted planted-known-value-base64 "$(printf '%s' "$x" | base64)"
  sleep 5; rm -rf "$WORK/logs"; mkdir "$WORK/logs"; own_counts > "$WORK/own.before"
  for p in $(kubectl get pod -n e2e-logs -l app=keeper -o name); do
    kubectl exec -n e2e-logs "$p" -- sh -c 'touch /tmp/stop; while [ ! -e /tmp/stopped ]; do sleep 1; done' </dev/null
    kubectl exec -n e2e-logs "$p" -- tar -cf - -C /var/log/e2e-keep . </dev/null > "$WORK/l.tar" && tar -xf "$WORK/l.tar" -C "$WORK/logs" || fail "logs: control: the logs kept by $p cannot be read"
    [ "$(tar -tf "$WORK/l.tar" | grep -vc '/$')" = "$(kubectl exec -n e2e-logs "$p" -- find /var/log/e2e-keep -type f </dev/null | wc -l | tr -d ' ')" ] || fail "logs: control: not all logs kept by $p arrived"
  done
  own_counts > "$WORK/own.after"
  # the README on the audit log: the path in plain text, the token that came with it as a hash
  case " $STEPS " in *" selfinit "*|*" login "*|*" backup "*)
    grep -rhF '"path":"auth/kubernetes/login"' "$WORK/logs" > "$WORK/audit" || fail "logs: control: no sign-in in the audit log"
    grep -F '"jwt":"hmac-sha256:' "$WORK/audit" > "$WORK/audit.hashed" || fail "logs: the audit log does not hash the token of a sign-in"
    ! grep -F '"jwt":' "$WORK/audit" | grep -vF '"jwt":"hmac-sha256:' > "$WORK/audit.plain" || fail "logs: the audit log has $(wc -l < "$WORK/audit.plain") sign-ins whose token is no hash"
    log "logs: $(wc -l < "$WORK/audit.hashed" | tr -d ' ') sign-ins in the audit log, every token only as a hash";; esac
  # which containers must have been seen, by the steps that ran
  { printf '%s\n' '^openbao/openbao$' '-ca/ca$' 'reconcile.*/reconcile$' '-status/collect$' '-status/publish$'
    for p in store-token serviceaccount-token private-key known-value known-value-base64; do echo "^bao-planted planted-.*$p\$"; done
    case " $STEPS " in *" selfinit "*|*" login "*) printf '%s\n' '-mark/mark$' '-kmip-csr/generate$' '-kmip-csr/publish$' '-kmip-cert/verify$';; esac
    case " $STEPS " in *" selfinit "*) echo '-conformance.*/probe$';; esac
    case " $STEPS " in *" shamir "*) printf '%s\n' '-init/init$' '-init/publisher$';; esac
    case " $STEPS " in *" backup "*|*" login "*) printf '%s\n' '/snapshot$' '/last-backup$';; esac
    case " $STEPS " in *" login "*) echo '-needs-backup-login/check$';; esac; } > "$WORK/expected"
  python3 "$here/hack/log-secrets.py" search "$WORK/known" "$WORK/logs" "$WORK/expected" "$WORK/own.before" "$WORK/own.after" || fail "logs: a container wrote a secret into its log, or a log is missing: see the rows above"
  # control: with one line less in one kept file the count has to notice
  p=$(find "$WORK/logs" -path '*planted-known-value/*' -type f | head -n 1); [ -n "$p" ] && sed -i '$d' "$p" || fail "logs: control: no kept file to shorten"
  ! python3 "$here/hack/log-secrets.py" search "$WORK/known" "$WORK/logs" "$WORK/expected" "$WORK/own.before" "$WORK/own.after" > "$WORK/short" || fail "logs: control: a missing line was not noticed"
  grep -F 'line count: bao-planted_planted-known-value_' "$WORK/short" > "$WORK/one" || fail "logs: control: the missing line was not counted"
  log "logs: control: a kept file with one line less is noticed"
  log "logs: no container of the chart wrote a secret; each of the five planted ones was found, and no line is missing"
}

# ---------------------------------------------------------------- run
diag() {
  set +e
  kubectl get pods -A -o wide 2>&1 | grep -E 'bao-|e2e-' | head -40
  for ns in $NS_U $NS_I $NS_F $NS_B $NS_R $NS_L $NS_S; do
    for i in 0 1 2; do kubectl get pod "openbao-$i" -n "$ns" >/dev/null 2>&1 || continue; echo "-- $ns openbao-$i"; kubectl logs -n "$ns" "openbao-$i" -c openbao --tail=15 2>&1 | grep -v '"auth":' | cut -c1-300; done
  done
}
planned=0; passed=0; ended=no
trap '[ "$ended" = yes ] || { echo "[e2e] FAIL: ended early, $passed of $(echo "$STEPS" | wc -w | tr -d " ") steps passed"; diag; }' EXIT

make_pgp_keys
install_cert_manager
kubectl create namespace "$NS_K"
kubectl create namespace "$NS_C"
for sa in krateo-audit-worm-seal krateo-audit-worm-verify; do kubectl create serviceaccount "$sa" -n "$NS_C"; done
log "a KMIP server (PyKMIP $PYKMIP_VERSION, test only) and its wrapping key"
install_kmip_server "$NS_K"
KMIP_KEY_ID=$(create_kmip_key "$NS_K")
[ -n "$KMIP_KEY_ID" ] || fail "the KMIP server did not return a key id"
kubectl get secret kmip-server-tls -n "$NS_K" -o jsonpath='{.data.ca\.crt}' | base64 -d > "$WORK/kmip-ca.crt"

LOG_WATCH=''; RUN=$STEPS
[ "$LOG_SEARCH" != true ] || { logs_start; trap 'kill "$LOG_WATCH" 2>/dev/null || true; [ "$ended" = yes ] || { echo "[e2e] FAIL: ended early, $passed of $(echo "$RUN" | wc -w | tr -d " ") steps passed"; diag; }' EXIT; RUN="$STEPS logs"; }
for s in $RUN; do
  planned=$((planned + 1)); log "==== $s"
  set +e; ( set -e; "step_$s" ); rc=$?; set -e
  if [ "$rc" -eq 0 ]; then passed=$((passed + 1)); log "PASS $s"; else echo "[e2e] STEP FAILED: $s"; diag; fi
done
ended=yes
log "ended: $passed of $planned steps passed"
[ "$passed" -eq "$planned" ] || exit 1
log "ALL GREEN"
