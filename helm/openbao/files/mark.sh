#!/bin/sh
# Self-initialisation, after the store reports itself initialised:
#  1. sign in with the role "mark", the LAST request of the initialize stanza: a successful sign-in proves that the whole
#     stanza ran. If it never works, the message depends on what is known about this store (see not_complete below); only a
#     store without the mark and without a trace of a manual initialisation is ever said to be safe to delete.
#  2. leave a lasting mark (a ConfigMap) that this release was initialised once. Pod 0 reads it at start: a mark together with an
#     empty store and no initialised peer means the data is gone, and pod 0 then refuses to create a new store.
#  3. wait until every peer is a voter (joined peers start as non-voters and are promoted shortly after), so that an install is
#     reported done only for a store that has quorum on its own.
# The token is read-only, short-lived, revoked at the end and never printed.
set -eu
: "${MARK_CM:?}" "${INIT_OUTPUT_CM:?}" "${NS:?}" "${ADDR:?}" "${WAIT:?}" "${REPLICAS:?}" "${MODE:?}"
CA=/openbao/tls/ca.crt
end=$(( $(date +%s) + WAIT ))
until curl -fsS --cacert "$CA" "$ADDR/v1/sys/health?standbyok=true&sealedcode=200&uninitcode=200" 2>/dev/null | jq -e '.initialized == true' >/dev/null 2>&1; do
  [ "$(date +%s)" -ge "$end" ] && { echo "mark: the store is not initialised after ${WAIT}s"; exit 1; }
  sleep 3
done
# Read before judging. A failed read ends the Job here (set -e): it must never count as "there is no mark".
mark=$(kubectl get configmap "$MARK_CM" -n "$NS" --ignore-not-found -o name)
manual=$(kubectl get configmap "$INIT_OUTPUT_CM" -n "$NS" --ignore-not-found -o name)
if [ -n "$mark" ] && [ "$(kubectl get configmap "$MARK_CM" -n "$NS" -o jsonpath='{.data.initialised-by}')" = hand ]; then
  echo "mark: ConfigMap $MARK_CM says this store was initialised by hand: nothing to check"; exit 0
fi
not_complete() {
  if [ -n "$mark" ]; then
    echo "mark: the sign-in role of the self-initialisation does not work, but ConfigMap $MARK_CM says this store was complete before."
    echo "mark: Do not delete its volumes. Restore it from a snapshot or repair the sign-in."
  elif [ -n "$manual" ]; then
    echo "mark: ConfigMap $INIT_OUTPUT_CM shows that this release was once initialised by hand, but this Job cannot tell whether the store is still that one."
    echo "mark: Do not delete any volume before you know. If it is the store you initialised by hand, confirm it and upgrade again:"
    echo "mark:   kubectl create configmap $MARK_CM -n $NS --from-literal=initialised-by=hand"
    echo "mark: If it is a new store installed with selfInit on, the initialisation was interrupted: remove the release, delete its volumes and install again."
  else
    echo "mark: the store is initialised but the sign-in role of the last initialize request does not work: the initialisation was interrupted."
    if [ "$MODE" = install ]; then
      echo "mark: nothing can have been stored in it. Remove the release, delete its volumes and install again; no mark was written."
      echo "mark: (not for volumes that hold a store you initialised by hand: keep those and create ConfigMap $MARK_CM with initialised-by=hand)"
    else
      echo "mark: if it was installed with selfInit on and never completed, nothing can have been stored in it: remove the release, delete its volumes and install again."
      echo "mark: if it was initialised by hand, do not delete anything: create ConfigMap $MARK_CM with initialised-by=hand. No mark was written."
    fi
  fi
}
tok=""; tries=0
until [ -n "$tok" ]; do
  tok=$(printf '{"role":"mark","jwt":"%s"}' "$(cat /var/run/secrets/kubernetes.io/serviceaccount/token)" \
    | curl -fsS --cacert "$CA" -X PUT -d @- "$ADDR/v1/auth/kubernetes/login" 2>/dev/null | jq -r '.auth.client_token // empty' 2>/dev/null || true)
  [ -n "$tok" ] && break
  tries=$((tries+1))
  # a store initialised by hand (selfInit switched on later) never gets the role: say so without waiting the full time
  if [ "$MODE" = upgrade ] && [ -z "$mark" ] && [ -n "$manual" ] && [ "$tries" -ge 12 ]; then not_complete; exit 1; fi
  if [ "$(date +%s)" -ge "$end" ]; then not_complete; exit 1; fi
  echo "mark: waiting for the initialize stanza to finish"; sleep 5
done
if kubectl get configmap "$MARK_CM" -n "$NS" >/dev/null 2>&1; then echo "mark: $MARK_CM exists already"
else
  kubectl create configmap "$MARK_CM" -n "$NS" --from-literal=initialised-at="$(date -u +%FT%TZ)"
  kubectl label configmap "$MARK_CM" -n "$NS" app.kubernetes.io/name=openbao app.kubernetes.io/component=init-mark --overwrite >/dev/null
  kubectl annotate configmap "$MARK_CM" -n "$NS" --overwrite openbao.krateo.io/contents="Mark that this store was initialised once. Delete it only to start a new, empty store on purpose." >/dev/null
  echo "mark: wrote ConfigMap $MARK_CM"
fi
vend=$(( $(date +%s) + 300 ))
while :; do
  v=$(printf 'header = "X-Vault-Token: %s"\n' "$tok" | curl -fsS -K - --cacert "$CA" "$ADDR/v1/sys/storage/raft/configuration" 2>/dev/null \
    | jq -r '[.data.config.servers[] | select(.voter == true)] | length' 2>/dev/null || echo 0)
  if [ "${v:-0}" -ge "$REPLICAS" ]; then
    printf 'header = "X-Vault-Token: %s"\n' "$tok" | curl -fsS -K - --cacert "$CA" -X POST "$ADDR/v1/auth/token/revoke-self" >/dev/null 2>&1 || true
    echo "mark: all $REPLICAS peers are voters"; exit 0
  fi
  echo "mark: $v of $REPLICAS peers are voters, waiting"
  [ "$(date +%s)" -ge "$vend" ] && { echo "mark: the peers are not all voters after 300s (a peer that stays at \"cluster already has state\" is repaired by deleting its volume and its pod; a snapshot restore is the way out if pod 0's volume is lost now)"; exit 1; }
  sleep 5
done
