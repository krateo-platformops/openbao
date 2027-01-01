#!/bin/sh
# When the last backup succeeded, for the status line: a UTC time, `never` or `unknown`. `never` only if the CronJob was read
# and carries no such time; whatever could not be read is `unknown`. Always exits 0: the status line must come either way.
set -eu
: "${CRONJOB:?}" "${NS:?}"
OUT_DIR=${OUT_DIR:-/out}
last=unknown
if answer=$(timeout 30 kubectl get cronjob "$CRONJOB" -n "$NS" --request-timeout=10s -o jsonpath='{.metadata.name}={.status.lastSuccessfulTime}'); then
  case "$answer" in
    "$CRONJOB=") last=never ;;
    "$CRONJOB="*) last=${answer#*=} ;;
  esac
fi
printf '%s\n' "$last" > "$OUT_DIR/last-backup"
