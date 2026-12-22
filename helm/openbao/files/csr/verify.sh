#!/bin/sh
# Phase 2 (openssl container, before the platform is installed or upgraded): the certificate is PUBLIC and arrives in
# CERT_PEM. It is refused unless it is a certificate, was issued for the key behind the published request (the public
# keys are compared, the private key is never read) and has not expired. The accepted certificate goes to /work/cert.pem.
# Env: CERT_PEM, CM_NAME (for messages). The request is mounted at /csr/request.csr.
set -eu
W=${WORK_DIR:-/work}
CSR_DIR=${CSR_DIR:-/csr}
: "${CM_NAME:?}"
fail() { echo "client certificate refused: $*" >&2; exit 1; }
[ -n "${CERT_PEM:-}" ] || fail "unseal.kmip.csr.certificate is empty"
case "$CERT_PEM" in *"PRIVATE KEY"*) fail "the value holds a private key block; give the signed certificate only" ;; esac
printf '%s\n' "$CERT_PEM" > "$W/given.pem"
awk '/-----BEGIN CERTIFICATE-----/{n++} n==1{print} /-----END CERTIFICATE-----/{if(n==1) exit}' "$W/given.pem" > "$W/leaf.pem"
openssl x509 -in "$W/leaf.pem" -noout 2>/dev/null || fail "the value is not a PEM certificate"
[ -s "$CSR_DIR/request.csr" ] || fail "the request ConfigMap $CM_NAME is missing or empty: run the request phase first (it is where the key's public half comes from)"
want=$(openssl req -in "$CSR_DIR/request.csr" -noout -pubkey | openssl dgst -sha256 -r | cut -d' ' -f1)
have=$(openssl x509 -in "$W/leaf.pem" -noout -pubkey | openssl dgst -sha256 -r | cut -d' ' -f1)
if [ "$want" != "$have" ]; then
  fail "it was not issued for the key of the request in ConfigMap $CM_NAME (public key sha256 $have, the request has $want). Sign the request from that ConfigMap, or start over with a new request"
fi
if ! openssl x509 -in "$W/leaf.pem" -noout -checkend 0 >/dev/null; then
  fail "it has expired ($(openssl x509 -in "$W/leaf.pem" -noout -enddate)). Request a new certificate for the same request"
fi
cp "$W/given.pem" "$W/cert.pem"
echo "client certificate accepted: $(openssl x509 -in "$W/leaf.pem" -noout -enddate), issued for the key of ConfigMap $CM_NAME"
