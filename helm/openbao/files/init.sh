#!/bin/sh
# One-time initialisation. Runs as a post-install/post-upgrade hook and is idempotent: an initialised
# cluster is left alone.
#
# Key material rules (see docs/design.md):
#  - recovery shares (auto-unseal) or unseal shares (shamir) are PGP encrypted by `bao operator init` itself
#    to the public keys given as values; the only thing written anywhere is that ciphertext, to a ConfigMap.
#  - with auto-unseal the root token exists only in a shell variable of this process (never a file, Secret
#    or log); it is used to create the chart's own auth roles and then revoked.
#  - with shamir the root token is PGP encrypted to the first supplied key as well, so even this process
#    never sees it.
set -eu
. /scripts/common.sh

: "${INIT_ADDR:?}" "${UNSEAL_MODE:?}" "${SHARES:?}" "${THRESHOLD:?}" "${WAIT:?}" "${RELEASE_NS:?}"
export BAO_CACERT=/openbao/tls/ca.crt
trap 'touch /out/done' EXIT

# The publisher container checks it can write the ConfigMap BEFORE we initialise: a failure to publish
# after init would lose the (encrypted) shares.
log "waiting for the publisher to confirm it can write the init output"
_i=0; while [ ! -f /out/ready ]; do _i=$((_i+1)); [ "$_i" -gt 120 ] && { log "publisher never became ready"; exit 1; }; sleep 1; done

wait_api "$INIT_ADDR" "$WAIT" || { log "API at $INIT_ADDR not reachable"; exit 1; }
if bao status -address="$INIT_ADDR" -format=json 2>/dev/null | grep -q '"initialized": *true'; then
  log "already initialised: nothing to do"
  touch /out/skip
  exit 0
fi

KEYS=$(ls /pgp/key-* | tr '\n' ',' | sed 's/,$//')
log "initialising ($UNSEAL_MODE, $SHARES shares, threshold $THRESHOLD)"
if [ "$UNSEAL_MODE" = shamir ]; then
  FIRST=$(ls /pgp/key-* | head -n 1)
  out=$(bao operator init -address="$INIT_ADDR" -format=json -key-shares="$SHARES" -key-threshold="$THRESHOLD" \
        -pgp-keys="$KEYS" -root-token-pgp-key="$FIRST")
else
  out=$(bao operator init -address="$INIT_ADDR" -format=json -recovery-shares="$SHARES" -recovery-threshold="$THRESHOLD" \
        -recovery-pgp-keys="$KEYS")
fi

# Split the output: the plaintext root token (auto-unseal only) stays in memory; everything else is ciphertext.
if [ "$UNSEAL_MODE" = shamir ]; then
  # every field, root_token included, is already PGP ciphertext: publish it as it is
  printf '%s\n' "$out" > /out/init-output.json
  root=""
else
  root=$(printf '%s' "$out" | sed -n 's/.*"root_token": *"\([^"]*\)".*/\1/p')
  printf '%s\n' "$out" | sed 's/"root_token": *"[^"]*"/"root_token": "<held in memory only and revoked>"/' > /out/init-output.json
fi
unset out
[ -s /out/init-output.json ] || { log "no init output"; exit 1; }
log "init output written (ciphertext only); waiting for the publisher"
_i=0; while [ ! -f /out/published ]; do _i=$((_i+1)); [ "$_i" -gt 120 ] && { log "init output was not published"; exit 1; }; sleep 1; done

if [ "$UNSEAL_MODE" = shamir ]; then
  log "shamir: initialised, sealed. Decrypt your shares, unseal every pod, then follow docs/design.md (bootstrap)."
  exit 0
fi

# ---- auto-unseal: bootstrap the chart's own auth, then revoke the root token ----
export BAO_TOKEN="$root"; unset root
export BAO_ADDR="$INIT_ADDR"
trap 'bao token revoke -self >/dev/null 2>&1 || true; touch /out/done' EXIT
_i=0; until bao auth list >/dev/null 2>&1; do _i=$((_i+1)); [ "$_i" -gt 120 ] && { log "node did not unseal"; exit 1; }; sleep 3; done
log "unsealed; bootstrapping auth"

bao auth list -format=json | grep -q '"kubernetes/"' || bao auth enable kubernetes
# No reviewer JWT or CA given: the server uses its own pod's ServiceAccount token (system:auth-delegator) and CA.
bao write auth/kubernetes/config kubernetes_host="https://${KUBERNETES_SERVICE_HOST}:${KUBERNETES_SERVICE_PORT}"
bao secrets list -format=json | grep -q '"transit/"' || bao secrets enable -path=transit transit

for p in reconciler status snapshot; do
  bao policy write "$p" "/ops/policy-$p.hcl"
done
# the chart's own jobs log in with their default ServiceAccount token: auth.kubernetes.audience applies to consumer roles only
for r in reconciler status snapshot; do
  # shellcheck disable=SC2086
  bao write "auth/kubernetes/role/$r" bound_service_account_names="${SA_PREFIX}-$r" \
    bound_service_account_namespaces="$RELEASE_NS" token_policies="$r" token_ttl="$TOKEN_TTL" token_max_ttl=30m
done
log "bootstrap done; the root token is revoked on exit"
