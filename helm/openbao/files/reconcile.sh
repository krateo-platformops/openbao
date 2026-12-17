#!/bin/sh
# Reconciling job: runs on every install and upgrade and makes OpenBao match the values.
# Identity: it logs in with Kubernetes auth as role `reconciler` (created once by the init job) and gets a
# short lived token scoped by policy `reconciler`. No root token exists anywhere; the token is revoked on exit.
set -eu
. /scripts/common.sh
: "${BAO_ADDR:?}" "${WAIT:?}" "${PRUNE:?}" "${UNSEAL_MODE:?}"
export BAO_CACERT=/openbao/tls/ca.crt

# Shamir: a sealed cluster has no active node, so the active Service has no endpoints. That is a wait for a
# human, not a failure, and must not hold the release until the timeout.
if [ "$UNSEAL_MODE" = shamir ]; then
  wait_api "$BAO_ADDR" 20 || { log "shamir: no active node (sealed, not bootstrapped yet); skipping (see docs/design.md)"; exit 0; }
else
  wait_api "$BAO_ADDR" "$WAIT" || { log "API at $BAO_ADDR not reachable"; exit 1; }
fi

# Shamir: nothing can be reconciled until an operator has unsealed and bootstrapped once. That is a wait,
# not a failure of the release.
if [ "$UNSEAL_MODE" = shamir ]; then
  if bao status -address="$BAO_ADDR" -format=json 2>/dev/null | grep -q '"sealed": *true' || ! BAO_TOKEN=$(k8s_login reconciler 2>/dev/null); then
    log "shamir: cluster is sealed or the reconciler role is not bootstrapped yet; skipping (see docs/design.md)"
    exit 0
  fi
else
  _deadline=$(( $(now) + WAIT ))
  until BAO_TOKEN=$(k8s_login reconciler 2>/dev/null); do
    [ "$(now)" -ge "$_deadline" ] && { log "cannot log in as the reconciler (is the cluster initialised, unsealed and bootstrapped?)"; exit 1; }
    sleep 5
  done
fi
export BAO_TOKEN
trap 'bao token revoke -self >/dev/null 2>&1 || true' EXIT
log "logged in as reconciler"

# transit engine
bao secrets list -format=json | grep -q '"transit/"' || bao secrets enable -path=transit transit

# keys: create when absent, never change type or exportability, never delete
while read -r name type period; do
  [ -n "$name" ] || continue
  if bao read -format=json "transit/keys/$name" >/dev/null 2>&1; then
    have=$(bao read -field=type "transit/keys/$name")
    [ "$have" = "$type" ] || { log "key $name exists as $have, declared $type: refusing to change a key's type"; exit 1; }
    [ "$(bao read -field=exportable "transit/keys/$name")" = "false" ] || { log "key $name is exportable: refusing"; exit 1; }
  else
    bao write -f "transit/keys/$name" type="$type" exportable=false
    log "created key $name ($type)"
  fi
  bao write "transit/keys/$name/config" auto_rotate_period="$period" >/dev/null
done < /ops/keys.tsv

# consumers: one policy each, one Kubernetes auth role for each that has a ServiceAccount
WANT=" "
while read -r name sa ns; do
  [ -n "$name" ] || continue
  bao policy write "consumer-$name" "/ops/policy-consumer-$name.hcl" >/dev/null
  WANT="$WANT$name "
  if [ -n "$sa" ]; then
    AUD=""; [ -n "${K8S_AUDIENCE:-}" ] && AUD="audience=$K8S_AUDIENCE"
    # shellcheck disable=SC2086
    bao write "auth/kubernetes/role/consumer-$name" bound_service_account_names="$sa" \
      bound_service_account_namespaces="$ns" token_policies="consumer-$name" token_ttl="$TOKEN_TTL" token_max_ttl=1h $AUD >/dev/null
  fi
  log "consumer $name reconciled"
done < /ops/consumers.tsv

# prune consumer roles and policies that are no longer declared. Keys are never pruned.
if [ "$PRUNE" = true ]; then
  for kind in "auth/kubernetes/role" "sys/policies/acl"; do
    bao list "$kind" 2>/dev/null | sed -n 's/^consumer-//p' | while read -r n; do
      case "$WANT" in *" $n "*) ;; *) bao delete "$kind/consumer-$n" >/dev/null && log "pruned $kind/consumer-$n";; esac
    done
  done
fi
log "reconcile complete"
