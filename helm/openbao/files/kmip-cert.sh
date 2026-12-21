#!/bin/sh
# shellcheck disable=SC2034,SC2154  # CERT_NOT_AFTER and CERT_DAYS_LEFT are read by the scripts that source this file
# Reads ONLY a client certificate file (never the private key) and reports when it expires.
# kmip_cert_report FILE sets CERT_NOT_AFTER (text from openssl, GMT) and CERT_DAYS_LEFT (whole days, -1 when already
# expired, "unknown" when the file cannot be read). Days are found with `openssl x509 -checkend`, so no date
# arithmetic is needed and the result is the same on every platform.
kmip_cert_report() {
  _f=$1
  CERT_NOT_AFTER=unreadable; CERT_DAYS_LEFT=unknown
  [ -r "$_f" ] || return 1
  _end=$(openssl x509 -in "$_f" -noout -enddate 2>/dev/null) || return 1
  CERT_NOT_AFTER=${_end#notAfter=}
  if ! openssl x509 -in "$_f" -noout -checkend 0 >/dev/null 2>&1; then CERT_DAYS_LEFT=-1; return 0; fi
  _lo=0; _hi=36500
  while [ "$_lo" -lt "$_hi" ]; do
    _mid=$(( (_lo + _hi + 1) / 2 ))
    if openssl x509 -in "$_f" -noout -checkend $((_mid * 86400)) >/dev/null 2>&1; then _lo=$_mid; else _hi=$((_mid - 1)); fi
  done
  CERT_DAYS_LEFT=$_lo
}

# kmip_cert_verdict WARN_DAYS: prints the failure message and returns 1 when fewer than WARN_DAYS days are left (or the
# certificate cannot be read); prints nothing and returns 0 otherwise. Needs kmip_cert_report to have run.
kmip_cert_verdict() {
  case "$CERT_DAYS_LEFT" in
    unknown) echo "ERROR: the KMIP client certificate could not be read (expiry unknown); an expired certificate leaves OpenBao sealed after the next restart"; return 1 ;;
  esac
  if [ "$CERT_DAYS_LEFT" -lt "$1" ]; then
    echo "ERROR: the KMIP client certificate expires at $CERT_NOT_AFTER ($CERT_DAYS_LEFT day(s) left, warning below $1). An expired certificate leaves OpenBao sealed after the next restart; rotate it as described in docs/design.md. OpenBao keeps serving."
    return 1
  fi
  return 0
}
