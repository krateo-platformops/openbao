#!/bin/sh
# Local and CI test run: lint every fixture, render every unseal mode, helm-unittest, and the "no key
# material in any render" grep tests. Needs helm and the helm-unittest plugin; no cluster, no containers.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
c=$("$here/hack/stamp.sh")
out=$(mktemp -d)
fixtures="shamir gcpckms awskms azurekeyvault pkcs11 transit kmip kmip-csr kmip-csr-cert selfinit selfinit-csr custom full"

echo "== helm lint (every fixture)"
for f in $fixtures; do
  # not straight into grep: the exit status of helm would be lost in the pipe
  rc=0; helm lint "$c" -f "$c/ci/values-$f.yaml" > "$out/lint" 2>&1 </dev/null || rc=$?
  grep -E 'ERROR|chart\(s\)' "$out/lint" || true
  [ "$rc" -eq 0 ] || { echo "FAIL: helm lint with values-$f.yaml"; exit 1; }
done
cp -R "$c" "$out/broken"; sed -i.bak 's/^version: .*/version: not-a-version/' "$out/broken/Chart.yaml"
if helm lint "$out/broken" -f "$c/ci/values-shamir.yaml" </dev/null >/dev/null 2>&1; then echo "FAIL control: helm lint accepts a broken chart"; exit 1; fi

echo "== helm template (every fixture)"
for f in $fixtures; do helm template openbao "$c" -n krateo-system -f "$c/ci/values-$f.yaml" > "$out/$f.yaml" </dev/null; echo "$f: $(grep -c '^kind:' "$out/$f.yaml") objects"; done

echo "== defaults refuse to render (no operator keys, no issuer)"
if helm template openbao "$c" </dev/null >/dev/null 2>&1; then echo "FAIL: default values rendered"; exit 1; fi
echo "refused, as designed"

echo "== no Secret and no key material in any render (detector proven on a planted control first)"
# scan FILE: print a line per finding
scan() {
  grep -q '^kind: Secret' "$1" && echo "a Secret is rendered"
  grep -Eq 'BEGIN PGP|BEGIN (RSA |EC )?PRIVATE KEY|"root_token": "[sh]\.|hvs\.[A-Za-z0-9]{20}|"(recovery|unseal)_keys_(b64|hex)": \[ *"[A-Za-z0-9+/=]{20}' "$1" && echo "key or token material"
  return 0
}
printf 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: planted\n' > "$out/planted-secret.yaml"
printf '"root_token": "s.abcdefghijklmnopqrstuvwx"\n' > "$out/planted-token.yaml"
[ -n "$(scan "$out/planted-secret.yaml")" ] && [ -n "$(scan "$out/planted-token.yaml")" ] || { echo "FAIL: the detector missed a planted Secret or token"; exit 1; }
echo "detector flags the planted Secret and the planted token"
fail=0
for f in $fixtures; do
  r=$(scan "$out/$f.yaml"); [ -z "$r" ] || { echo "FAIL $f: $r"; fail=1; }
done
# the scripts handle tokens: they must never echo them, trace, or create a Secret
if grep -nE 'set -x|set -o xtrace|echo[^|]*\$(out|root|BAO_TOKEN|t)\b|printf[^|]*\$(root|BAO_TOKEN)\b|create secret|kind: Secret' "$here"/helm/openbao/files/*.sh; then echo "FAIL: a script prints, traces or stores a secret"; fail=1; fi
[ "$fail" -eq 0 ] && echo "clean"
[ "$fail" -eq 0 ]

echo "== helm unittest"
helm unittest "$c" </dev/null

echo "== the audit signer example fits krateo-audit-worm"
sh "$here/hack/test-audit-example.sh"

echo "== when pod 0 may initialise, waits, joins or refuses"
sh "$here/hack/test-selfinit-start.sh"

echo "== what the mark Job advises when the self-initialisation did not complete"
sh "$here/hack/test-mark.sh"

echo "== KMIP certificate request scripts"
sh "$here/hack/test-csr.sh"

echo "== status line in every state"
sh "$here/hack/test-status.sh"

echo "== the login of the backup bucket: when a new store waits for it"
sh "$here/hack/test-backup-login.sh"

echo "== KMIP client certificate expiry check"
sh "$here/hack/test-certcheck.sh"

echo "== mutation proof (every seal rule is killed by disabling it)"
sh "$here/hack/mutation-proof.sh"
