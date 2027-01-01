#!/bin/sh
# Collects the status values into /out/status.env. The publisher container turns them into the ConfigMap.
set -eu
SCRIPTS_DIR=${SCRIPTS_DIR:-/scripts}; OUT_DIR=${OUT_DIR:-/out}
export BAO_CACERT=${BAO_CACERT:-/openbao/tls/ca.crt}
# a server that does not answer must not hold the Job past its deadline: the line below has to come
export BAO_CLIENT_TIMEOUT=10s BAO_MAX_RETRIES=0

# One JSON line at every run, also when all is well: what a log-based alert reads. It is printed by this first container,
# before the ConfigMap is written. status: ok | problem (a pod sealed or unreachable) | unknown (this Job could not ask:
# no numbers then, never zeros). Every number is checked before it is printed. With backups on the line also carries
# last_backup, from last-backup.sh: a UTC time, never, or unknown (also when that file is missing or says anything else). Only
# with never, backup_cronjob_created says since when there could have been one.
is_number() { case "$1" in ''|*[!0-9]*) return 1 ;; *) return 0 ;; esac; }
backup_field=
if [ "${BACKUP_ENABLED:-false}" = true ]; then
  is_time() { case "$1" in [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z) return 0 ;; *) return 1 ;; esac; }
  last_backup=$(cat "$OUT_DIR/last-backup" 2>/dev/null) || last_backup=unknown
  created=
  case "$last_backup" in "never "*) created=${last_backup#never }; last_backup=never ;; esac
  if [ "$last_backup" = never ]; then is_time "$created" || last_backup=unknown
  else is_time "$last_backup" || last_backup=unknown; fi
  backup_field=",\"last_backup\":\"$last_backup\""
  [ "$last_backup" != never ] || backup_field="$backup_field,\"backup_cronjob_created\":\"$created\""
fi
printed=0
status_line() { # ok|problem SEALED UNREACHABLE  |  unknown
  printed=1; _level=INFO; [ "$1" = ok ] || _level=WARN
  if [ $# -eq 3 ] && is_number "$2" && is_number "$3" && is_number "$REPLICAS"; then
    printf '{"time":"%s","level":"%s","msg":"openbao status","status":"%s","sealed_pods":%s,"unreachable_pods":%s,"replicas":%s%s}\n' \
      "$(date -u +%FT%TZ)" "$_level" "$1" "$2" "$3" "$REPLICAS" "$backup_field"
  else
    printf '{"time":"%s","level":"WARN","msg":"openbao status","status":"unknown"%s}\n' "$(date -u +%FT%TZ)" "$backup_field"
  fi
}
trap '[ "$printed" = 1 ] || status_line unknown' EXIT
. "$SCRIPTS_DIR/common.sh"

# Per server: it answered (sealed or not), it did not answer (unreachable), or this Job could not ask (a certificate it
# cannot verify, name resolution that does not work at all).
sealed=0; reach=0; noask=0
i=0
while [ "$i" -lt "$REPLICAS" ]; do
  a="https://${FULLNAME}-${i}.${FULLNAME}-internal.${RELEASE_NS}.svc:8200"
  _rc=0; s=$(bao status -address="$a" -format=json 2>"$OUT_DIR/status.err") || _rc=$?
  if printf '%s' "$s" | grep -q '"sealed":'; then
    reach=$((reach+1))
    if printf '%s' "$s" | grep -q '"sealed": *true'; then sealed=$((sealed+1)); fi
  elif [ "$_rc" -ne 1 ] || grep -Eq 'x509:|lookup .*(i/o timeout|server misbehaving|connection refused)' "$OUT_DIR/status.err"; then
    noask=$((noask+1))
  fi
  i=$((i+1))
done
unreachable=$((REPLICAS-reach))
[ $((sealed+unreachable)) -gt 0 ] && anysealed=true || anysealed=false
if [ ! -s "$BAO_CACERT" ] || [ "$noask" -eq "$REPLICAS" ]; then
  status_line unknown
  anysealed=unknown; sealed=unknown; unreachable=unknown
elif [ "$anysealed" = true ]; then status_line problem "$sealed" "$unreachable"
else status_line ok "$sealed" "$unreachable"; fi
peers=unknown; keys=unknown
export BAO_ADDR="$ACTIVE_ADDR"
if t=$(k8s_login status 2>/dev/null); then
  export BAO_TOKEN="$t"; unset t
  peers=$(bao operator raft list-peers -format=json 2>/dev/null | grep -c '"node_id"' || true)
  keys=$(bao list -format=json transit/keys 2>/dev/null | tr -d '[]" \n' || true)
  [ -n "$keys" ] || keys=none
  if [ "${JWT_PINNED:-false}" = true ]; then bao read -format=json auth/jwt/config > "$OUT_DIR/jwt-config.json" 2>/dev/null || rm -f "$OUT_DIR/jwt-config.json"; fi
  bao token revoke -self >/dev/null 2>&1 || true
fi
{
  echo "unsealMode=$UNSEAL_MODE"
  echo "sealed=$anysealed"
  echo "sealedPods=$sealed"
  echo "unreachablePods=$unreachable"
  echo "raftPeers=$peers"
  echo "transitKeys=$keys"
  [ -z "$backup_field" ] || echo "lastBackup=$last_backup"
  echo "updatedAt=$(date -u +%FT%TZ)"
} > "$OUT_DIR/status.env"
touch "$OUT_DIR/collected"
