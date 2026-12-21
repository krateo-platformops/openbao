#!/bin/sh
# Phase 1, step 1 (openssl container): creates the private key and the certificate request in /work, a memory backed
# volume that only this pod sees. The key is written to that file and nowhere else: never printed, never logged.
# Env: KEY_TYPE (ecdsa-p256|ecdsa-p384|rsa-2048|rsa-3072|rsa-4096), SUBJECT (/CN=.../O=...; validated by the chart).
set -eu
W=${WORK_DIR:-/work}
umask 077
: "${KEY_TYPE:?}" "${SUBJECT:?}"
case "$KEY_TYPE" in
  ecdsa-p256) openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$W/key.pem" ;;
  ecdsa-p384) openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$W/key.pem" ;;
  rsa-2048|rsa-3072|rsa-4096) openssl genpkey -algorithm RSA -pkeyopt "rsa_keygen_bits:${KEY_TYPE#rsa-}" -out "$W/key.pem" ;;
  *) echo "unsupported key type: $KEY_TYPE" >&2; exit 1 ;;
esac
openssl req -new -key "$W/key.pem" -subj "$SUBJECT" -out "$W/request.csr"
openssl req -in "$W/request.csr" -noout -verify 2>&1 | grep -q 'verify OK' || { echo "the certificate request does not verify" >&2; exit 1; }
openssl req -in "$W/request.csr" -noout -pubkey | openssl dgst -sha256 -r | cut -d' ' -f1 > "$W/pubkey.sha256"
echo "created a $KEY_TYPE key in memory and its certificate request (public key sha256 $(cat "$W/pubkey.sha256"))"
