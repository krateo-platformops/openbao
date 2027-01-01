#!/bin/sh
# shellcheck disable=SC2034,SC2154  # CERT_NOT_AFTER and CERT_DAYS_LEFT are read by the scripts that source this file
# Reads ONLY a client certificate file (never the private key) and reports when it expires.
# kmip_cert_report FILE sets CERT_NOT_AFTER (text as printed by openssl, GMT) and CERT_DAYS_LEFT (whole days, negative
# when already expired, "unknown" when the file cannot be read). It uses the python3 of the tools image (its ssl module
# decodes the certificate); that image has no openssl binary.
kmip_cert_report() {
  _f=$1
  CERT_NOT_AFTER=unreadable; CERT_DAYS_LEFT=unknown
  [ -r "$_f" ] || return 1
  _out=$(python3 -I - "$_f" 2>/dev/null <<'PY'
import ssl, sys, time
na = ssl._ssl._test_decode_cert(sys.argv[1])["notAfter"]
print(na)
print(int((ssl.cert_time_to_seconds(na) - time.time()) // 86400))
PY
  ) || return 1
  CERT_NOT_AFTER=$(printf '%s\n' "$_out" | sed -n 1p)
  CERT_DAYS_LEFT=$(printf '%s\n' "$_out" | sed -n 2p)
  case "$CERT_DAYS_LEFT" in ''|*[!0-9-]*) CERT_NOT_AFTER=unreadable; CERT_DAYS_LEFT=unknown; return 1 ;; esac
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

# kmip_cert_line WARN_DAYS: one JSON line for a log-based alert, level WARN exactly when kmip_cert_verdict fails. days_left is null
# when the certificate could not be read. Its msg is not the one of the status line, so the two are never counted together.
kmip_cert_line() {
  _level=INFO; kmip_cert_verdict "$1" >/dev/null || _level=WARN
  _days=$CERT_DAYS_LEFT; [ "$_days" != unknown ] || _days=null
  printf '{"time":"%s","level":"%s","msg":"openbao client certificate","days_left":%s,"warn_days":%s,"not_after":"%s"}\n' "$(date -u +%FT%TZ)" "$_level" "$_days" "$1" "$CERT_NOT_AFTER"
}
