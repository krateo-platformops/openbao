#!/bin/sh
# Tests the KMIP client certificate expiry check (helm/openbao/files/kmip-cert.sh) with throwaway certificates:
# 5 days left must fail and name the date, 90 days must pass, an expired or unreadable file must fail, and the threshold
# (not something else) must decide. Needs openssl; no cluster.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# shellcheck source=../helm/openbao/files/kmip-cert.sh
# shellcheck disable=SC2154  # CERT_* are set by kmip_cert_report in the sourced file
. "${KMIP_CERT_LIB:-$here/helm/openbao/files/kmip-cert.sh}"

# mkcert DAYS FILE: a self-signed certificate valid for DAYS days from now (the key is discarded: only the cert is read)
mkcert() {
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/k.pem" -out "$2" -subj "/CN=t" -days "$1" >/dev/null 2>&1
  rm -f "$work/k.pem"
}
fail=0
check() { # NAME EXPECT(pass|fail) FILE WARN [PATTERN]
  kmip_cert_report "$3" || true
  rc=0; msg=$(kmip_cert_verdict "$4") || rc=$?
  case "$2:$rc" in pass:0|fail:1) ;; *) echo "FAIL $1: expected $2, got rc=$rc ($msg)"; fail=1; return 0;; esac
  if [ -n "${5:-}" ]; then case "$msg" in *"$5"*) ;; *) echo "FAIL $1: message lacks '$5': $msg"; fail=1; return 0;; esac; fi
  echo "ok   $1 (days left: $CERT_DAYS_LEFT)"
}

mkcert 5 "$work/c5.pem"; mkcert 90 "$work/c90.pem"; mkcert 400 "$work/c400.pem"
notafter5=$(openssl x509 -in "$work/c5.pem" -noout -enddate | sed 's/^notAfter=//')
check "5 days left, warn 30: fails and names the date" fail "$work/c5.pem" 30 "$notafter5"
check "90 days left, warn 30: passes" pass "$work/c90.pem" 30
check "400 days left, warn 30: passes" pass "$work/c400.pem" 30
check "90 days left, warn 100: fails" fail "$work/c90.pem" 100
check "5 days left, warn 3: passes (the threshold decides)" pass "$work/c5.pem" 3
# the line a log-based alert reads: WARN exactly when the verdict fails, and valid JSON in every case
line() { # NAME FILE WARN LEVEL DAYS-PATTERN
  kmip_cert_report "$2" || true; l=$(kmip_cert_line "$3")
  if printf '%s' "$l" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); sys.exit(not (d["level"]==sys.argv[1] and d["msg"]=="openbao client certificate" and d["warn_days"]==int(sys.argv[2]) and str(d["days_left"]) in sys.argv[3].split()))' "$4" "$3" "$5"; then echo "ok   line: $1"; else echo "FAIL line: $1: $l"; fail=1; fi
}
line "5 days left" "$work/c5.pem" 30 WARN "4 5"
line "90 days left" "$work/c90.pem" 30 INFO "89 90"
line "cannot be read" "$work/none.pem" 30 WARN None
kmip_cert_report "$work/c90.pem"
[ "$CERT_DAYS_LEFT" -ge 89 ] && [ "$CERT_DAYS_LEFT" -le 90 ] || { echo "FAIL: days left of the 90 day certificate is $CERT_DAYS_LEFT"; fail=1; }
printf 'not a certificate\n' > "$work/bad.pem"
check "unreadable content: fails" fail "$work/bad.pem" 30 "could not be read"
check "missing file: fails" fail "$work/none.pem" 30 "could not be read"
# a key file must never be needed: a cert-only file works, which is all the job mounts
grep -q 'PRIVATE KEY' "$work/c5.pem" && { echo "FAIL: fixture holds a private key"; fail=1; }
[ "$fail" -eq 0 ] && echo "certificate expiry check: all good"
[ "$fail" -eq 0 ]
