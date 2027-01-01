#!/bin/sh
# The status line of files/status.sh in every state, with stand-ins for `bao` and `kubectl`. No cluster needed.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
t=$(mktemp -d); mkdir -p "$t/bin" "$t/out"; echo ca > "$t/ca.crt"
# STATES holds one word per server: ok sealed down nodns badcert
cat > "$t/bin/bao" <<'FAKE'
#!/bin/sh
[ "$1" = status ] || exit 1
for a in "$@"; do case "$a" in -address=*) n=${a#-address=https://rel-}; n=${n%%.*} ;; esac; done
set -- $STATES; shift "$n"
case "$1" in
  ok) echo '{"sealed": false}' ;;
  sealed) echo '{"sealed": true}'; exit 2 ;;
  down) echo 'dial tcp: lookup rel-0.rel-internal on 10.0.0.10:53: no such host' >&2; exit 1 ;;
  nodns) echo 'dial tcp: lookup rel-0.rel-internal on 10.0.0.10:53: read udp: i/o timeout' >&2; exit 1 ;;
  badcert) echo 'tls: failed to verify certificate: x509: certificate signed by unknown authority' >&2; exit 1 ;;
esac
FAKE
chmod +x "$t/bin/bao"
rc=0
check() { # NAME STATES CA-FILE EXPECTED-REST-OF-LINE
  got=$(PATH="$t/bin:$PATH" STATES="$2" BAO_CACERT="$3" SCRIPTS_DIR="$here/helm/openbao/files" OUT_DIR="$t/out" \
    FULLNAME=rel RELEASE_NS=ns REPLICAS=3 UNSEAL_MODE=kmip ACTIVE_ADDR=https://active:8200 sh "$here/helm/openbao/files/status.sh" 2>/dev/null | grep '"msg":"openbao status"' || true)
  rest=$(printf '%s' "$got" | sed 's/^{"time":"[0-9TZ:-]*",//')
  if [ "$rest" = "$4" ] && [ "$(printf '%s\n' "$got" | wc -l | tr -d ' ')" = 1 ]; then echo "ok   $1: $got"; else echo "FAIL $1: got '$got'"; rc=1; fi
}
m='"msg":"openbao status"'
check "all well" "ok ok ok" "$t/ca.crt" "\"level\":\"INFO\",$m,\"status\":\"ok\",\"sealed_pods\":0,\"unreachable_pods\":0,\"replicas\":3}"
check "one sealed" "ok sealed ok" "$t/ca.crt" "\"level\":\"WARN\",$m,\"status\":\"problem\",\"sealed_pods\":1,\"unreachable_pods\":0,\"replicas\":3}"
check "all sealed" "sealed sealed sealed" "$t/ca.crt" "\"level\":\"WARN\",$m,\"status\":\"problem\",\"sealed_pods\":3,\"unreachable_pods\":0,\"replicas\":3}"
check "one not there" "ok ok down" "$t/ca.crt" "\"level\":\"WARN\",$m,\"status\":\"problem\",\"sealed_pods\":0,\"unreachable_pods\":1,\"replicas\":3}"
check "none there" "down down down" "$t/ca.crt" "\"level\":\"WARN\",$m,\"status\":\"problem\",\"sealed_pods\":0,\"unreachable_pods\":3,\"replicas\":3}"
check "one bad certificate among good ones" "ok badcert ok" "$t/ca.crt" "\"level\":\"WARN\",$m,\"status\":\"problem\",\"sealed_pods\":0,\"unreachable_pods\":1,\"replicas\":3}"
check "no name resolution" "nodns nodns nodns" "$t/ca.crt" "\"level\":\"WARN\",$m,\"status\":\"unknown\"}"
check "certificate authority not the issuer" "badcert badcert badcert" "$t/ca.crt" "\"level\":\"WARN\",$m,\"status\":\"unknown\"}"
check "no certificate authority file" "ok ok ok" "$t/absent" "\"level\":\"WARN\",$m,\"status\":\"unknown\"}"

# with backups on: the same line with last_backup, whatever the servers say
ok3="\"level\":\"INFO\",$m,\"status\":\"ok\",\"sealed_pods\":0,\"unreachable_pods\":0,\"replicas\":3"
backup() { # NAME STATES FILE-CONTENT(- for no file) EXPECTED-REST-OF-LINE
  rm -f "$t/out/last-backup" "$t/out/status.env"; [ "$3" = - ] || printf '%s\n' "$3" > "$t/out/last-backup"
  export BACKUP_ENABLED=true; check "$1" "$2" "$t/ca.crt" "$4"; unset BACKUP_ENABLED
  want=$(printf '%s' "$4" | sed 's/.*"last_backup":"\([^"]*\)".*/\1/')
  [ "$(grep '^lastBackup=' "$t/out/status.env" 2>/dev/null)" = "lastBackup=$want" ] || { echo "FAIL $1: the status values do not say lastBackup=$want"; rc=1; }
}
backup "backup: a time" "ok ok ok" 2027-01-01T06:17:09Z "$ok3,\"last_backup\":\"2027-01-01T06:17:09Z\"}"
backup "backup: never" "ok ok ok" "never 2027-01-01T00:00:00Z" "$ok3,\"last_backup\":\"never\",\"backup_cronjob_created\":\"2027-01-01T00:00:00Z\"}"
backup "backup: never, since an unknown time" "ok ok ok" never "$ok3,\"last_backup\":\"unknown\"}"
backup "backup: not read" "ok ok ok" unknown "$ok3,\"last_backup\":\"unknown\"}"
backup "backup: no file" "ok ok ok" - "$ok3,\"last_backup\":\"unknown\"}"
backup "backup: not a time" "ok ok ok" '2027","status":"ok' "$ok3,\"last_backup\":\"unknown\"}"
backup "backup: servers could not be asked" "nodns nodns nodns" "never 2027-01-01T00:00:00Z" "\"level\":\"WARN\",$m,\"status\":\"unknown\",\"last_backup\":\"never\",\"backup_cronjob_created\":\"2027-01-01T00:00:00Z\"}"
rm -f "$t/out/status.env"; echo never > "$t/out/last-backup"; check "backups off: no field" "ok ok ok" "$t/ca.crt" "$ok3}"
if grep -q '^lastBackup=' "$t/out/status.env"; then echo "FAIL backups off: the status values carry lastBackup"; rc=1; fi

# files/last-backup.sh: never only if the CronJob was read
cat > "$t/bin/kubectl" <<'FAKE'
#!/bin/sh
# as the real one in a pod: an option that changes the connection makes it ask localhost instead of the cluster
case " $* " in *" --request-timeout"*|*" --server"*) echo 'The connection to the server localhost:8080 was refused' >&2; exit 1 ;; esac
case "$ANSWER" in
  refused) echo 'Error from server (Forbidden): cronjobs.batch "rel-snapshot" is forbidden' >&2; exit 1 ;;
  absent) echo 'Error from server (NotFound): cronjobs.batch "rel-snapshot" not found' >&2; exit 1 ;;
  *) printf '%s' "$ANSWER" ;;
esac
FAKE
chmod +x "$t/bin/kubectl"
last() { # NAME ANSWER EXPECTED
  rm -f "$t/out/last-backup"
  PATH="$t/bin:$PATH" ANSWER="$2" CRONJOB=rel-snapshot NS=ns OUT_DIR="$t/out" sh "${LAST_BACKUP:-$here/helm/openbao/files/last-backup.sh}" 2>/dev/null || { echo "FAIL $1: the script failed"; rc=1; }
  got=$(cat "$t/out/last-backup" 2>/dev/null || true)
  if [ "$got" = "$3" ]; then echo "ok   $1: $got"; else echo "FAIL $1: got '$got'"; rc=1; fi
}
last "last backup: a time" "rel-snapshot=2027-01-01T00:00:00Z=2027-01-01T06:17:09Z" 2027-01-01T06:17:09Z
last "last backup: none yet" "rel-snapshot=2027-01-01T00:00:00Z=" "never 2027-01-01T00:00:00Z"
last "last backup: no creation time" "rel-snapshot==" unknown
last "last backup: may not read" refused unknown
last "last backup: no CronJob" absent unknown
last "last backup: an empty answer" "" unknown
exit $rc
