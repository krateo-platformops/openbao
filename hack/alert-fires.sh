#!/bin/sh
# Does a rendered Alert fire on these log lines? Runs its `where` in ClickHouse. Needs docker and jq.
# usage: alert-fires.sh RENDERED-ALERTS.yaml ALERT-NAME NAMESPACE < lines "AGE-IN-SECONDS<tab>BODY"; prints "fires" or "quiet"
set -eu
DOCKER=${DOCKER:-docker}
CLICKHOUSE_IMAGE=${CLICKHOUSE_IMAGE:-docker.io/clickhouse/clickhouse-server:26.10.3.7@sha256:739e099abd1157390960a59e4532d21781d8fde57e6e4151cb920ea02c30b1ce}
field() { awk -v name="  name: $2" -v key="  $3: " '/^---/{on=0} $0==name{on=1} on && index($0,key)==1 {print substr($0,length(key)+1); exit}' "$1"; }
where=$(field "$1" "$2" where | jq -r .); type=$(field "$1" "$2" thresholdType)
[ -n "$where" ] && [ -n "$type" ] || { echo "no Alert $2 in $1" >&2; exit 2; }
# one line of another pod is always there, as in a real log store: the Alert counts the rows of the last 15 minutes
# shellcheck disable=SC2086  # DOCKER may be "sudo docker", CLICKHOUSE_ARGS several arguments
n=$({ cat; printf '30\tanother pod says hello\n'; } | $DOCKER run --rm -i --entrypoint clickhouse-local "$CLICKHOUSE_IMAGE" ${CLICKHOUSE_ARGS:-} --input-format TSVRaw --structure 'age Int64, body String' --table lines --query "
  CREATE TABLE otel_logs (Timestamp DateTime64(9), Body String, ResourceAttributes Map(String, String)) ENGINE = Memory;
  INSERT INTO otel_logs SELECT now64(9) - toIntervalSecond(age), body, map('k8s.namespace.name', '$3') FROM lines;
  SELECT count() FROM otel_logs WHERE Timestamp >= now() - INTERVAL 15 MINUTE AND $where")
case "$n" in ''|*[!0-9]*) echo "ClickHouse gave no number: $n" >&2; exit 2 ;; esac
if [ "$type" = above ]; then [ "$n" -ge 1 ] && echo fires || echo quiet; else [ "$n" -lt 1 ] && echo fires || echo quiet; fi
