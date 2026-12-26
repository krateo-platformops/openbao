#!/bin/sh
# Collects the status values into /out/status.env. The publisher container turns them into the ConfigMap.
set -eu
. /scripts/common.sh
export BAO_CACERT=/openbao/tls/ca.crt
sealed=0; reach=0
i=0
while [ "$i" -lt "$REPLICAS" ]; do
  a="https://${FULLNAME}-${i}.${FULLNAME}-internal.${RELEASE_NS}.svc:8200"
  _rc=0; s=$(bao status -address="$a" -format=json 2>/dev/null) || _rc=$?
  if [ "$_rc" -eq 1 ]; then :; else
    reach=$((reach+1))
    printf '%s' "$s" | grep -q '"sealed": *true' && sealed=$((sealed+1))
  fi
  i=$((i+1))
done
unreachable=$((REPLICAS-reach))
[ $((sealed+unreachable)) -gt 0 ] && anysealed=true || anysealed=false
peers=unknown; keys=unknown
export BAO_ADDR="$ACTIVE_ADDR"
if t=$(k8s_login status 2>/dev/null); then
  export BAO_TOKEN="$t"; unset t
  peers=$(bao operator raft list-peers -format=json 2>/dev/null | grep -c '"node_id"' || true)
  keys=$(bao list -format=json transit/keys 2>/dev/null | tr -d '[]" \n' || true)
  [ -n "$keys" ] || keys=none
  if [ "${JWT_PINNED:-false}" = true ]; then bao read -format=json auth/jwt/config > /out/jwt-config.json 2>/dev/null || rm -f /out/jwt-config.json; fi
  bao token revoke -self >/dev/null 2>&1 || true
fi
{
  echo "unsealMode=$UNSEAL_MODE"
  echo "sealed=$anysealed"
  echo "sealedPods=$sealed"
  echo "unreachablePods=$unreachable"
  echo "raftPeers=$peers"
  echo "transitKeys=$keys"
  echo "updatedAt=$(date -u +%FT%TZ)"
} > /out/status.env
touch /out/collected
