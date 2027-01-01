#!/bin/sh
# Is the login of the backup bucket there? Asked before a store is made: a new store waits for it, one that is already initialised
# never does (only its backups need the login, and a missing one shows there). Prints names, never a value.
# Env: LOGIN_SECRET, NS, SOURCE (where the login is copied from, empty when it is not copied), WAIT (seconds).
set -eu
: "${LOGIN_SECRET:?}" "${NS:?}"
LOGIN_DIR=${LOGIN_DIR:-/login}; MARK_DIR=${MARK_DIR:-/mark}; WAIT=${WAIT:-150}
missing() { m=; for k in AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY; do [ -s "$LOGIN_DIR/$k" ] || m="$m $k"; done; printf '%s' "${m# }"; }
# a login that was copied a moment ago reaches this pod about a minute later
end=$(($(date +%s) + WAIT))
while m=$(missing); [ -n "$m" ]; do
  # the files of a ConfigMap volume are links: any name that is not hidden is a key of the mark
  if [ -n "$(ls "$MARK_DIR" 2>/dev/null)" ]; then
    echo "WARNING: Secret $LOGIN_SECRET in namespace $NS lacks: $m. This store is already initialised, so the release goes on; its backups fail until the login is there."
    exit 0
  fi
  if [ "$(date +%s)" -ge "$end" ]; then
    echo "ERROR: the login for the backup bucket is missing, so no store was made and nothing was changed."
    echo "Needed: Secret $LOGIN_SECRET in namespace $NS. Missing in it: $m."
    [ -z "${SOURCE:-}" ] || echo "It is copied from Secret $SOURCE. Look at its state: kubectl describe externalsecret $LOGIN_SECRET -n $NS. If there is no such ExternalSecret, the first phase (the certificate request) was installed without these backup values: install it with them first."
    echo "Once it is there, repeat the same install or upgrade; a controller that repeats it by itself needs nothing else."
    exit 1
  fi
  sleep 5
done
echo "the login for the backup bucket is there: Secret $LOGIN_SECRET in namespace $NS"
