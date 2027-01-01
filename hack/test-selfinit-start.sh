#!/bin/sh
# The start command of the servers with selfInit on, taken from the rendered StatefulSet and run with a stand-in for `bao`: when
# pod 0 initialises, waits, starts without the initialize stanza, or refuses. Then every rule is broken once in a copy, and the
# same table must go red at the named row. Needs helm; no cluster.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
chart=$("$here/hack/stamp.sh")
t=$(mktemp -d); mkdir -p "$t/bin"
helm template openbao "$chart" -n ns -f "$chart/ci/values-selfinit.yaml" -s templates/statefulset.yaml > "$t/sts.yaml" </dev/null
# the block after "args: - |", without its indentation, on this test's own directories
awk '/^          args:$/ {a = 1; next} a == 1 && /^            - \|$/ {a = 2; next} a == 2 && /^          [^ ]/ {exit} a == 2 {sub(/^              /, ""); print}' "$t/sts.yaml" \
  | sed "s#/openbao/mark#$t/mark#g; s#/openbao/data#$t/data#g" > "$t/start.sh"
grep -q '^exec bao server' "$t/start.sh" || { echo "FAIL: the start command was not found in the StatefulSet"; exit 1; }

# PEERS holds one word per peer (openbao-1, openbao-2): holds (a store), empty (not initialised), silent
cat > "$t/bin/bao" <<'FAKE'
#!/bin/sh
if [ "$1" = server ]; then case "$*" in *selfinit.hcl*) echo "RESULT initialise";; *) echo "RESULT start";; esac; exit 0; fi
for a in "$@"; do case "$a" in -address=*) n=${a#-address=https://openbao-}; n=${n%%.*} ;; esac; done
set -- $PEERS; shift $((n - 1))
case "$1" in holds) echo '{"initialized": true, "sealed": true}'; exit 2 ;; empty) echo '{"initialized": false, "sealed": true}'; exit 2 ;; esac
echo 'dial tcp: i/o timeout' >&2; exit 1
FAKE
# the third pause ends the start command: it is waiting
cat > "$t/bin/sleep" <<'FAKE'
#!/bin/sh
echo x >> "$PAUSES"; [ "$(wc -l < "$PAUSES")" -lt 3 ] || { echo "RESULT wait"; kill "$PPID"; }
FAKE
chmod +x "$t/bin/bao" "$t/bin/sleep"

# result SCRIPT POD PEERS MARK(none|job|hand) VOLUME(empty|data): start, initialise, wait or refuse
result() {
  rm -rf "$t/mark" "$t/data" "$t/pauses"; mkdir -p "$t/mark" "$t/data"; : > "$t/pauses"
  case "$4" in job) echo now > "$t/mark/initialised-at" ;; hand) echo hand > "$t/mark/initialised-by" ;; esac
  [ "$5" = empty ] || : > "$t/data/vault.db"
  rc=0; PATH="$t/bin:$PATH" PEERS="$3" PAUSES="$t/pauses" POD_NAME="openbao-$2" sh "$1" > "$t/out" 2>&1 || rc=$?
  r=$(sed -n 's/^RESULT //p' "$t/out")
  if [ -z "$r" ] && [ "$rc" = 1 ] && grep -q 'initialised before, but its storage is empty' "$t/out"; then r=refuse; fi
  echo "${r:-nothing (exit $rc)}"
}
# table SCRIPT: one line per row, "ok ..." or "FAIL ..."
table() {
  while IFS='|' read -r name pod peers mark volume want; do
    [ -n "$name" ] || continue
    got=$(result "$1" "$pod" "$peers" "$mark" "$volume")
    if [ "$got" = "$want" ]; then echo "ok   $name: $got"; else echo "FAIL $name: $got, expected $want"; fi
  done <<'ROWS'
first start, all peers empty|0|empty empty|none|empty|initialise
one peer holds the store, the other is silent|0|holds silent|none|empty|start
a silent peer, the next one holds the store|0|silent holds|none|empty|start
one peer holds the store, mark, own volume empty|0|silent holds|job|empty|start
mark and own data, all peers silent|0|silent silent|job|data|start
mark by hand and own data, all peers silent|0|silent silent|hand|data|start
mark and own data, the peers are empty|0|empty empty|job|data|start
no mark, a peer is silent|0|empty silent|none|empty|wait
no mark, own data, a peer is silent|0|empty silent|none|data|wait
no mark, all peers silent|0|silent silent|none|empty|wait
mark, own volume empty, no peer holds a store|0|empty empty|job|empty|refuse
mark by hand, own volume empty, no peer holds a store|0|empty empty|hand|empty|refuse
mark, own volume empty, a peer is silent|0|empty silent|job|empty|wait
another pod never asks and never initialises|1|silent silent|none|empty|start
ROWS
}
table "$t/start.sh" > "$t/table"; cat "$t/table"
! grep -q '^FAIL' "$t/table" || exit 1

bad=0
# planted NAME OLD NEW ROW RESULT: with OLD replaced by NEW the row must turn to RESULT
planted() {
  OLD=$2 NEW=$3 python3 - "$t/start.sh" "$t/broken.sh" <<'PY' || { echo "FAIL $1: the fault was not planted"; bad=1; return 0; }
import os, sys
s = open(sys.argv[1]).read()
if s.count(os.environ["OLD"]) != 1: sys.exit(1)
open(sys.argv[2], "w").write(s.replace(os.environ["OLD"], os.environ["NEW"]))
PY
  table "$t/broken.sh" > "$t/table"
  if grep -qF "FAIL $4: $5," "$t/table"; then echo "ok   planted: $1 ($4: $5)"; else echo "FAIL planted: $1: the row '$4' did not turn to '$5'"; bad=1; fi
}
wait_ends='if [ -n "$held" ] || [ -z "$missing" ]; then break; fi'
planted "the wait ends with a silent peer" "$wait_ends" 'break' "no mark, a peer is silent" initialise
planted "one peer with a store does not end the wait" "$wait_ends" 'if [ -z "$missing" ]; then break; fi' "a silent peer, the next one holds the store" wait
planted "the peer with a store is not joined" 'if [ -n "$held" ]; then' 'if false; then' "one peer holds the store, the other is silent" initialise
own="if [ -n \"\$(ls $t/mark 2>/dev/null)\" ] && [ -f $t/data/vault.db ]; then break; fi"
planted "mark and own data do not end the wait" "$own" ':' "mark and own data, all peers silent" wait
planted "own data alone ends the wait" "$own" "if [ -f $t/data/vault.db ]; then break; fi" "no mark, own data, a peer is silent" initialise
planted "the mark alone ends the wait" "$own" "if [ -n \"\$(ls $t/mark 2>/dev/null)\" ]; then break; fi" "mark, own volume empty, a peer is silent" refuse
planted "the mark is not looked at after the wait" "elif [ -n \"\$(ls $t/mark 2>/dev/null)\" ]; then" 'elif false; then' "mark and own data, all peers silent" initialise
rm -rf "$t"
exit "$bad"
