#!/bin/sh
# What files/mark.sh advises when the self-initialisation did not complete, in every case, with stand-ins for `curl` and `kubectl`:
# the restore comes first, and deleting volumes is only ever advised together with its condition. Needs jq; no cluster.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
t=$(mktemp -d); mkdir -p "$t/bin"
cat > "$t/bin/curl" <<'FAKE'
#!/bin/sh
case "$*" in *sys/health*) echo '{"initialized": true}' ;; *) exit 22 ;; esac
FAKE
cat > "$t/bin/kubectl" <<'FAKE'
#!/bin/sh
case "$*" in *jsonpath*) ;; *) case " $EXISTS " in *" $3 "*) echo "configmap/$3" ;; esac ;; esac
FAKE
chmod +x "$t/bin/curl" "$t/bin/kubectl"
condition='Only if nothing has ever been signed or stored with this store: '
# advice FILE: "kept" (no advice to delete), "conditional" (restore first, then deletion with its condition) or what is wrong
advice() {
  grep -n -i 'delet.*volume' "$1" | grep -v -i 'do not delete' > "$t/deletes" || true
  [ -s "$t/deletes" ] || { echo kept; return; }
  if grep -vF "$condition" "$t/deletes" >/dev/null; then echo "deletion without its condition"; return; fi
  restore=$(grep -n -i 'first: restore the store from a backup' "$1" | head -n 1 | cut -d: -f1)
  if [ -n "$restore" ] && [ "$restore" -lt "$(head -n 1 "$t/deletes" | cut -d: -f1)" ]; then echo conditional; else echo "deletion before the restore"; fi
}
rc=0
check() { # NAME EXISTING-CONFIGMAPS MODE EXPECTED TEXT
  code=0; PATH="$t/bin:$PATH" EXISTS="$2" MARK_CM=the-mark INIT_OUTPUT_CM=the-output NS=ns ADDR=https://a WAIT=0 REPLICAS=3 MODE="$3" \
    sh "$here/helm/openbao/files/mark.sh" > "$t/out" 2>/dev/null || code=$?
  got=$(advice "$t/out")
  if [ "$code" = 1 ] && [ "$got" = "$4" ] && grep -qF "$5" "$t/out"; then echo "ok   $1: $got"; else echo "FAIL $1: $got (exit $code)"; cat "$t/out"; rc=1; fi
}
check "no mark, install" "" install conditional "the initialisation was interrupted"
check "no mark, upgrade" "" upgrade conditional "the initialisation was interrupted"
check "initialised by hand once" "the-output" upgrade conditional "Do not delete any volume before you know"
check "the mark exists" "the-mark" upgrade kept "Do not delete its volumes. Restore it from a backup"
check "the mark and a manual output" "the-mark the-output" install kept "Do not delete its volumes. Restore it from a backup"
# control: the check itself must catch both faults
control() { got=$(advice "$t/control"); if [ "$got" = "$2" ]; then echo "ok   control, $1: $got"; else echo "FAIL control, $1: $got"; rc=1; fi; }
echo "mark: nothing can have been stored in it. Remove the release, delete its volumes and install again" > "$t/control"
control "no condition" "deletion without its condition"
printf 'mark: %sremove the release, delete its volumes\nmark: First: restore the store from a backup\n' "$condition" > "$t/control"
control "wrong order" "deletion before the restore"
exit $rc
