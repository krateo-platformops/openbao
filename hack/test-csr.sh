#!/bin/sh
# Tests the scripts of the KMIP certificate request (helm/openbao/files/csr/*.sh) with real openssl and a stub kubectl:
# the key is created and never printed; an existing Secret is never replaced; a certificate for another key, an expired one
# and one that carries a private key are refused; the right one is accepted. Needs openssl; no cluster.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
s="${CSR_SCRIPTS:-$here/helm/openbao/files/csr}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0
bad() { echo "FAIL $1"; fail=1; }
ok() { echo "ok   $1"; }

# a CA that signs requests the way a KMIP service would, with a chosen validity window
mkdir -p "$work/ca"; : > "$work/ca/index.txt"; echo 1000 > "$work/ca/serial"
cat > "$work/ca/ca.cnf" <<CNF
[ca]
default_ca = c
[c]
dir = $work/ca
database = \$dir/index.txt
new_certs_dir = \$dir
serial = \$dir/serial
default_md = sha256
policy = p
unique_subject = no
copy_extensions = none
[p]
commonName = supplied
[req]
distinguished_name = dn
[dn]
CNF
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/ca/ca.key" -out "$work/ca/ca.crt" -subj "/CN=test ca" -days 3650 >/dev/null 2>&1
# sign CSR OUT START END
sign() { openssl ca -batch -config "$work/ca/ca.cnf" -cert "$work/ca/ca.crt" -keyfile "$work/ca/ca.key" -in "$1" -out "$2" -startdate "$3" -enddate "$4" -notext >/dev/null 2>&1; }

# a kubectl stub: create secret fails with AlreadyExists when $work/exists is present; every call is logged (arguments only)
mkdir -p "$work/bin"
cat > "$work/bin/kubectl" <<'STUB'
#!/bin/sh
echo "$*" >> "$STUB_LOG"
case "$1 $2" in
  "create secret")
    [ -e "$STUB_DIR/exists" ] && { echo 'error: failed to create secret secrets "x" already exists' >&2; exit 1; }
    [ -e "$STUB_DIR/forbidden" ] && { echo 'Error from server (Forbidden): denied by policy' >&2; exit 1; }
    exit 0 ;;
  "get configmap") [ -e "$STUB_DIR/cm" ] ;;
  "create configmap") echo "kind: ConfigMap" ;;
  "apply -n") cat >/dev/null ;;
  "patch secret") [ -e "$STUB_DIR/nosecret" ] && { echo 'Error from server (NotFound)' >&2; exit 1; }; exit 0 ;;
  *) exit 0 ;;
esac
STUB
chmod +x "$work/bin/kubectl"
cat > "$work/bin/curl" <<'STUB'
#!/bin/sh
echo "curl $*" >> "$STUB_LOG"
cat > "$STUB_DIR/hdr"
out=; data=
while [ $# -gt 0 ]; do
  case "$1" in -o) out=$2; shift;; --data-binary) data=${2#@}; shift;; esac
  shift
done
[ -n "$data" ] && cp "$data" "$STUB_DIR/body"
if [ -e "$STUB_DIR/nosecret" ]; then echo '{"kind":"Status","reason":"NotFound"}' > "$out"; printf 404; else echo '{"kind":"Secret","data":{"tls.key":"SECRETKEYDATA"}}' > "$out"; printf 200; fi
STUB
chmod +x "$work/bin/curl"
mkdir -p "$work/sa"; echo tok-123 > "$work/sa/token"; echo ca > "$work/sa/ca.crt"
export STUB_DIR="$work/stub" STUB_LOG="$work/stub/log" PATH="$work/bin:$PATH"
reset_stub() { rm -rf "$work/stub"; mkdir -p "$work/stub"; }

gen() { # DIR KEYTYPE
  mkdir -p "$1"; WORK_DIR="$1" KEY_TYPE="$2" SUBJECT="/CN=test-client/O=Example" sh "$s/generate.sh" > "$1/gen.out" 2>&1
}

for kt in ecdsa-p256 ecdsa-p384 rsa-2048; do
  d="$work/g-$kt"
  if gen "$d" "$kt" && openssl req -in "$d/request.csr" -noout -subject | grep -q 'test-client' && [ -s "$d/key.pem" ]; then ok "generate: $kt key and a verifying request with the subject"; else bad "generate $kt"; fi
  grep -q 'PRIVATE KEY' "$d/gen.out" && bad "generate printed key material ($kt)"
done
if KEY_TYPE=dsa SUBJECT=/CN=x WORK_DIR="$work/g-bad" sh "$s/generate.sh" >/dev/null 2>&1; then bad "generate: an unknown key type was accepted"; else ok "generate: an unknown key type is refused"; fi

# ---- publish
publish() { WORK_DIR="$1" SECRET_NAME=kmip-client KEY_KEY=tls.key CM_NAME=kmip-client-csr KEY_TYPE=ecdsa-p256 NAMESPACE=ns sh "$s/publish.sh"; }
reset_stub; d="$work/g-ecdsa-p256"
out=$(publish "$d" 2>&1) && rc=0 || rc=$?
if [ "$rc" -eq 0 ] && [ ! -e "$d/key.pem" ] && grep -q '^create secret generic kmip-client -n ns --from-file=tls.key=' "$STUB_LOG" && grep -q '^create configmap kmip-client-csr' "$STUB_LOG"; then ok "publish: Secret created first with the key only, request published, key file removed"; else bad "publish happy path (rc=$rc)"; fi
[ "$(grep -n 'create secret' "$STUB_LOG" | cut -d: -f1)" -lt "$(grep -n 'create configmap' "$STUB_LOG" | cut -d: -f1)" ] || bad "publish: the ConfigMap came before the Secret"
case "$out" in *"PRIVATE KEY"*) bad "publish printed key material";; esac
grep -E 'get secret|get secrets|-o yaml.*secret' "$STUB_LOG" >/dev/null && bad "publish tried to read a Secret"

reset_stub; touch "$STUB_DIR/exists" "$STUB_DIR/cm"; gen "$work/g2" ecdsa-p256
out=$(publish "$work/g2" 2>&1) && rc=0 || rc=$?
if [ "$rc" -eq 0 ] && ! grep -q 'configmap\|apply' "$STUB_LOG" | grep -v 'get configmap' >/dev/null 2>&1 && [ ! -e "$work/g2/key.pem" ] && echo "$out" | grep -q 'nothing was changed'; then ok "publish: an existing Secret with its request is left alone (exit 0), the new key is dropped"; else bad "publish existing+cm (rc=$rc): $out"; fi
grep -q '^apply\|^create configmap' "$STUB_LOG" && bad "publish touched the ConfigMap although the Secret exists"

reset_stub; touch "$STUB_DIR/exists"; gen "$work/g3" ecdsa-p256
out=$(publish "$work/g3" 2>&1) && rc=0 || rc=$?
if [ "$rc" -eq 1 ] && echo "$out" | grep -q 'To start over' && echo "$out" | grep -q 'cannot read Secrets'; then ok "publish: an existing Secret without its request fails and says how to start over"; else bad "publish existing, no cm (rc=$rc): $out"; fi

reset_stub; touch "$STUB_DIR/forbidden"; gen "$work/g4" ecdsa-p256
out=$(publish "$work/g4" 2>&1) && rc=0 || rc=$?
if [ "$rc" -eq 1 ] && echo "$out" | grep -q 'denied by policy' && [ ! -e "$work/g4/key.pem" ]; then ok "publish: another refusal (admission policy) is shown and the key file removed"; else bad "publish forbidden (rc=$rc)"; fi

# ---- verify
d="$work/v"; mkdir -p "$d/csr" "$d/w"; gen "$work/vk" ecdsa-p256
cp "$work/vk/request.csr" "$d/csr/request.csr"
sign "$work/vk/request.csr" "$work/good.pem" 20200101000000Z 20990101000000Z
gen "$work/vk2" ecdsa-p256
sign "$work/vk2/request.csr" "$work/other.pem" 20200101000000Z 20990101000000Z
sign "$work/vk/request.csr" "$work/expired.pem" 20200101000000Z 20200102000000Z
verify() { rm -f "$d/w/cert.pem"; CERT_PEM=$(cat "$1") WORK_DIR="$d/w" CSR_DIR="$d/csr" CM_NAME=kmip-client-csr sh "$s/verify.sh" 2>&1; }
out=$(verify "$work/good.pem") && rc=0 || rc=$?
if [ "$rc" -eq 0 ] && [ -s "$d/w/cert.pem" ] && echo "$out" | grep -q accepted; then ok "verify: the certificate for the request's key is accepted"; else bad "verify good (rc=$rc): $out"; fi
out=$(verify "$work/other.pem") && rc=0 || rc=$?
if [ "$rc" -ne 0 ] && [ ! -e "$d/w/cert.pem" ] && echo "$out" | grep -q 'not issued for the key of the request'; then ok "verify: a certificate for another key is refused with the reason"; else bad "verify other key (rc=$rc): $out"; fi
out=$(verify "$work/expired.pem") && rc=0 || rc=$?
if [ "$rc" -ne 0 ] && echo "$out" | grep -q 'has expired'; then ok "verify: an expired certificate is refused with the reason"; else bad "verify expired (rc=$rc): $out"; fi
{ cat "$work/good.pem"; cat "$work/vk/key.pem"; } > "$work/withkey.pem"
out=$(verify "$work/withkey.pem") && rc=0 || rc=$?
if [ "$rc" -ne 0 ] && echo "$out" | grep -q 'private key'; then ok "verify: a value that carries a private key is refused"; else bad "verify private key (rc=$rc): $out"; fi
printf 'hello\n' > "$work/junk.pem"
out=$(verify "$work/junk.pem") && rc=0 || rc=$?
if [ "$rc" -ne 0 ] && echo "$out" | grep -q 'not a PEM certificate'; then ok "verify: text that is not a certificate is refused"; else bad "verify junk (rc=$rc): $out"; fi
mv "$d/csr/request.csr" "$d/csr/gone"
out=$(verify "$work/good.pem") && rc=0 || rc=$?
if [ "$rc" -ne 0 ] && echo "$out" | grep -q 'run the request phase first'; then ok "verify: a missing request is refused with the reason"; else bad "verify no request (rc=$rc): $out"; fi
mv "$d/csr/gone" "$d/csr/request.csr"
# chain: leaf first then the CA is accepted, leaf second is not the leaf
{ cat "$work/good.pem"; cat "$work/ca/ca.crt"; } > "$work/chain.pem"
out=$(verify "$work/chain.pem") && rc=0 || rc=$?
[ "$rc" -eq 0 ] && ok "verify: a chain with the leaf first is accepted" || bad "verify chain (rc=$rc): $out"

# ---- install
reset_stub; cp "$work/good.pem" "$d/w/cert.pem"
out=$(WORK_DIR="$d/w" SA_DIR="$work/sa" SECRET_NAME=kmip-client CERT_KEY=tls.crt NAMESPACE=ns sh "$s/install.sh" 2>&1) && rc=0 || rc=$?
want=$(base64 < "$work/good.pem" | tr -d '\n')
if [ "$rc" -eq 0 ] && grep -q 'curl .*-X PATCH .*application/merge-patch+json' "$STUB_LOG" && grep -q 'api/v1/namespaces/ns/secrets/kmip-client$' "$STUB_LOG" && [ "$(cat "$STUB_DIR/body")" = "{\"data\":{\"tls.crt\":\"$want\"}}" ]; then ok "install: the certificate is sent as a raw merge patch to that one Secret under certKey"; else bad "install (rc=$rc): $out"; fi
grep -q 'tok-123' "$STUB_LOG" && bad "install put the token on a command line"
grep -q 'Bearer tok-123' "$STUB_DIR/hdr" || bad "install did not send the token as a header on stdin"
case "$out" in *SECRETKEYDATA*) bad "install printed the object the API returned";; esac
[ -e "$d/w/patch.out" ] && bad "install left the API answer on disk"
grep -E '^kubectl (get|describe|patch) secret' "$STUB_LOG" >/dev/null && bad "install used kubectl on the Secret (it reads first)"
reset_stub; touch "$STUB_DIR/nosecret"
out=$(WORK_DIR="$d/w" SA_DIR="$work/sa" SECRET_NAME=kmip-client CERT_KEY=tls.crt NAMESPACE=ns sh "$s/install.sh" 2>&1) && rc=0 || rc=$?
if [ "$rc" -ne 0 ] && echo "$out" | grep -q 'request phase has not run'; then ok "install: a missing Secret fails with the reason"; else bad "install no secret (rc=$rc)"; fi

# ---- the scripts never print or trace the key
if grep -nE 'set -x|set -o xtrace|(cat|echo|printf|base64)[^|#]*key\.pem|(cat|echo|printf)[^|#]*\$KEY_PEM' "$s"/*.sh; then bad "a csr script prints or traces the key"; else ok "no csr script prints or traces the key"; fi
[ "$fail" -eq 0 ] && echo "certificate request scripts: all good"
[ "$fail" -eq 0 ]
