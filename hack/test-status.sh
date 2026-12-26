#!/bin/sh
# The status line of files/status.sh in every state, with a stand-in for `bao`. No cluster needed.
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
exit $rc
