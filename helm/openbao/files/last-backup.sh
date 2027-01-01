#!/bin/sh
# When the last backup succeeded, for the status line: a UTC time, `never` or `unknown`. `never` only if the CronJob was read
# and carries no such time; the time the CronJob was created follows it, so that a new one can be told from one that never
# worked. The limit is `timeout`, not --request-timeout: with that option kubectl no longer takes the pod's own ServiceAccount and
# asks localhost. Whatever could not be read is `unknown`. Always exits 0: the status line must come either way.
set -eu
: "${CRONJOB:?}" "${NS:?}"
OUT_DIR=${OUT_DIR:-/out}
last=unknown
if answer=$(timeout 30 kubectl get cronjob "$CRONJOB" -n "$NS" -o jsonpath='{.metadata.name}={.metadata.creationTimestamp}={.status.lastSuccessfulTime}'); then
  case "$answer" in
    "$CRONJOB="?*=) last="never ${answer#*=}"; last=${last%=} ;;
    "$CRONJOB="?*=?*) last=${answer##*=} ;;
  esac
fi
printf '%s\n' "$last" > "$OUT_DIR/last-backup"
