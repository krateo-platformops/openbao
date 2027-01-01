#!/bin/sh
# The Alerts on status lines in every state, evaluated by a real ClickHouse. Needs helm, docker and jq; no cluster.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
c=$("$here/hack/stamp.sh"); t=$(mktemp -d)
helm template openbao "$c" -n ns -f "$c/ci/values-full.yaml" --set alerts.enabled=true -s templates/alerts.yaml > "$t/alerts.yaml" </dev/null
at() { date -u -d "@$(($(date +%s) - $1))" +%FT%TZ; }   # the time that many seconds ago
line() { # AGE STATUS LAST-BACKUP (- leaves the field out; "never TIME" also says when the CronJob was created)
  if [ "$3" = - ]; then b=; else b=",\"last_backup\":\"${3%% *}\""; fi
  case "$3" in "never "*) b="$b,\"backup_cronjob_created\":\"${3#never }\"" ;; esac
  printf '%s\t{"time":"x","level":"INFO","msg":"openbao status","status":"%s"%s}\n' "$1" "$2" "$b"
}
check() { # NAME ALERT EXPECTED < lines
  # ClickHouse's own words are shown; a failure is kept in a file, because this runs in a pipe
  got=$(sh "$here/hack/alert-fires.sh" "$t/alerts.yaml" "openbao-$2" ns 2> "$t/err") || got="no answer ($(tr '\n' ' ' < "$t/err" | cut -c1-200))"
  if [ "$got" = "$3" ]; then echo "ok   $2, $1: $got"; else echo "FAIL $2, $1: $got, expected $3"; : > "$t/failed"; fi
}
helm template openbao "$c" -n ns -f "$c/ci/values-kmip.yaml" --set alerts.enabled=true -s templates/alerts.yaml > "$t/kmip.yaml" </dev/null
awk '/^---/{d=$0 ORS; next} {d=d $0 ORS} /^  name: openbao-certificate$/{on=1} on{printf "%s", d; d=""}' "$t/kmip.yaml" >> "$t/alerts.yaml"
cert() { printf '%s\t{"time":"x","level":"%s","msg":"openbao client certificate","days_left":%s,"warn_days":30,"not_after":"x"}\n' "$1" "$2" "$3"; }
two() { line 60 ok "$1"; line 360 ok "$2"; }   # the two newest runs, newest first
fresh=$(at 3600); late=$(at 46000); old=$(at 47400)
two "$fresh" "$fresh" | check "a fresh backup" backup-old quiet
two "$late" "$late" | check "just below the limit" backup-old quiet
two "$old" "$old" | check "just above the limit" backup-old fires
two "never $fresh" "never $fresh" | check "a new CronJob without a backup" backup-old quiet
two "never $late" "never $late" | check "no backup yet, just below the limit" backup-old quiet
two "never $old" "never $old" | check "an old CronJob without a backup" backup-old fires
two never never | check "never, without the CronJob's age" backup-old fires
two unknown unknown | check "could not find out" backup-old fires
two "" "" | check "an empty value" backup-old fires
two nonsense nonsense | check "not a time" backup-old fires
two unknown "$old" | check "two different reasons" backup-old fires
two unknown "$fresh" | check "one run could not find out" backup-old quiet
two "$fresh" "never $old" | check "the first backup has come" backup-old quiet
two "never $old" - | check "one line only carries the field" backup-old quiet
{ line 60 ok "$old"; line 90 ok "$old"; } | check "two lines in one window, as from a retried pod" backup-old quiet
two - - | check "lines without the field" backup-old quiet
two "never $old" "never $old" | sed 's/openbao status/another status/' | check "lines of something else" backup-old quiet
two "never $old" "never $old" | check "a missing backup is not a closed store" sealed quiet
{ line 60 problem "$fresh"; line 360 unknown "$fresh"; } | check "two bad runs" sealed fires
{ line 60 ok "$fresh"; line 360 problem "$fresh"; } | check "one bad run" sealed quiet
{ line 60 problem "$fresh"; line 360 ok "$fresh"; line 660 problem "$fresh"; } | check "bad, good, bad" sealed quiet
{ line 60 problem "$fresh"; line 90 problem "$fresh"; line 360 ok "$fresh"; } | check "two bad lines in one window" sealed quiet
{ cert 60 WARN 29; cert 360 WARN 29; } | check "fewer days than the limit" certificate fires
{ cert 60 WARN null; cert 360 WARN -1; } | check "expired, or not readable" certificate fires
{ cert 60 INFO 31; cert 360 INFO 31; } | check "enough days" certificate quiet
{ cert 60 INFO 364; cert 360 WARN 29; } | check "renewed" certificate quiet
{ line 60 problem "$old"; line 360 problem "$old"; } | sed 's/INFO/WARN/' | check "bad status lines are not about the certificate" certificate quiet
{ cert 60 WARN 29; cert 360 WARN 29; } | check "the certificate is not a closed store" sealed quiet
{ cert 60 INFO 364; cert 360 INFO 364; } | check "a certificate line is no status line" status-silent fires
LINES_NAMESPACE=other; export LINES_NAMESPACE
{ line 60 problem "$old"; line 360 problem "$old"; } | check "bad lines of another namespace" sealed quiet
two "$old" "$old" | check "old backups of another namespace" backup-old quiet
two "$fresh" "$fresh" | check "only another namespace has lines" status-silent fires
unset LINES_NAMESPACE
two "$fresh" "$fresh" | check "lines come" status-silent quiet
line 840 ok "$fresh" | check "the last line is 14 minutes old" status-silent quiet
line 960 ok "$fresh" | check "the last line is 16 minutes old" status-silent fires
: | check "there never was a line" status-silent fires
# an older ClickHouse (README): without its setting it refuses the query, in its own words, and with the setting the Alert works
CLICKHOUSE_IMAGE=docker.io/clickhouse/clickhouse-server:25.12@sha256:8a790dd3468db22b1d4e7b18a176f378ff5ff6053b9c48dd4ea1fa71a24c5ba6; export CLICKHOUSE_IMAGE
for a in backup-old sealed status-silent; do
  if two "never $old" "never $old" | sh "$here/hack/alert-fires.sh" "$t/alerts.yaml" "openbao-$a" ns > "$t/out" 2> "$t/err"; then echo "FAIL $a, ClickHouse 25.12 without the setting: $(cat "$t/out"), expected a refusal"; : > "$t/failed"
  elif grep -q "Enable the setting 'enable_full_text_index' to use function hasAllTokens" "$t/err"; then echo "ok   $a, ClickHouse 25.12 without the setting: refused, and it names the setting"
  else echo "FAIL $a, ClickHouse 25.12 without the setting: $(tr '\n' ' ' < "$t/err" | cut -c1-200)"; : > "$t/failed"; fi
done
CLICKHOUSE_ARGS=--enable_full_text_index=1; export CLICKHOUSE_ARGS
two "never $old" "never $old" | check "ClickHouse 25.12 with the setting" backup-old fires
two "$fresh" "$fresh" | check "ClickHouse 25.12 with the setting, a fresh backup" backup-old quiet
unset CLICKHOUSE_IMAGE CLICKHOUSE_ARGS
if [ -e "$t/failed" ]; then failed=yes; else failed=no; fi; rm -f "$t/failed"
# control: a wrong expectation must be noticed, or a red row above would not count either
two "$fresh" "$fresh" | check "control, wrong on purpose" backup-old fires > "$t/control"
grep -q '^FAIL backup-old, control, wrong on purpose: quiet' "$t/control" && [ -e "$t/failed" ] || { echo "FAIL control: a red row goes unnoticed"; exit 1; }
[ "$failed" = no ] || exit 1
echo "ok   control: a red row is noticed"
