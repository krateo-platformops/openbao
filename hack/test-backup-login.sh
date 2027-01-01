#!/bin/sh
# What files/backup-login.sh says and does in every state of the Secret and of the store. Needs no cluster.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd); t=$(mktemp -d); trap 'rm -rf "$t"' EXIT; rc=0
check() { # NAME EXIT TEXT ID-VALUE SECRET-VALUE MARK(yes|no) SOURCE ("-": no such key)
  rm -rf "$t/login" "$t/mark"; mkdir "$t/login" "$t/mark"
  [ "$4" = - ] || printf '%s' "$4" > "$t/login/AWS_ACCESS_KEY_ID"; [ "$5" = - ] || printf '%s' "$5" > "$t/login/AWS_SECRET_ACCESS_KEY"
  if [ "$6" = yes ]; then mkdir "$t/mark/..data"; echo x > "$t/mark/..data/initialised-by"; ln -s ..data/initialised-by "$t/mark/initialised-by"; fi
  code=0; LOGIN_SECRET=the-login NS=keystore SOURCE="$7" LOGIN_DIR="$t/login" MARK_DIR="$t/mark" WAIT=0 sh "${BACKUP_LOGIN:-$here/helm/openbao/files/backup-login.sh}" > "$t/out" 2>&1 || code=$?
  if [ "$code" = "$2" ] && grep -qF "$3" "$t/out" && ! grep -q 'hidden-value' "$t/out"; then echo "ok   $1"; else echo "FAIL $1 (exit $code)"; cat "$t/out"; rc=1; fi
}
src="bucket-login in namespace logins"
check "complete" 0 "is there: Secret the-login in namespace keystore" hidden-value hidden-value no "$src"
check "no Secret, new store" 1 "Missing in it: AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY." - - no "$src"
check "no Secret, the source is named" 1 "copied from Secret bucket-login in namespace logins" - - no "$src"
check "one key missing" 1 "Missing in it: AWS_SECRET_ACCESS_KEY." hidden-value - no "$src"
check "one key empty" 1 "Missing in it: AWS_ACCESS_KEY_ID." "" hidden-value no "$src"
check "no Secret, but an initialised store" 0 "already initialised, so the release goes on" - - yes "$src"
check "complete and initialised" 0 "is there" hidden-value hidden-value yes "$src"
check "a Secret of one's own" 1 "no store was made and nothing was changed" - - no ""
if grep -q 'copied from' "$t/out"; then echo "FAIL a Secret of one's own: names a source"; rc=1; fi
# it waits: a login that comes later is seen
rm -rf "$t/login" "$t/mark"; mkdir "$t/login" "$t/mark"; ( sleep 3; echo v > "$t/login/AWS_ACCESS_KEY_ID"; echo v > "$t/login/AWS_SECRET_ACCESS_KEY" ) &
if LOGIN_SECRET=s NS=n LOGIN_DIR="$t/login" MARK_DIR="$t/mark" WAIT=40 sh "${BACKUP_LOGIN:-$here/helm/openbao/files/backup-login.sh}" >/dev/null; then echo "ok   a login that comes later"; else echo "FAIL a login that comes later"; rc=1; fi
wait; exit "$rc"
