#!/bin/sh
# Holds examples/audit-checkpoint-signer.yaml against what the chart krateo-audit-worm needs from the key store (its README:
# an ecdsa-p256 key that cannot be exported, two minimal policies, two Kubernetes roles with an audience), as this chart
# renders it. Then the same check must go red, by the right line, for every planted fault. Needs helm; no cluster.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
chart=$("$here/hack/stamp.sh")
work=$(mktemp -d)
example="$here/examples/audit-checkpoint-signer.yaml"

# policy FILE NAME: the policy consumer-NAME, one "path capabilities" per line
policy() {
  awk -v want="  policy-$2.hcl: |" '$0 == want {on = 1; next} on && /^  [^ ]/ {on = 0} on' "$1" \
    | tr -d '\n' | tr '}' '\n' | sed -n 's/.*path "\([^"]*\)" *{ *capabilities = \[\([^]]*\)\].*/\1 \2/p' | tr -d '",' | sort
}
# check FILE: prints a FAIL line per difference
check() {
  helm template openbao "$chart" -n openbao -f "$chart/ci/values-selfinit.yaml" -f "$1" \
    -s templates/ops-configmaps.yaml -s templates/reconcile-job.yaml > "$work/out.yaml" 2> "$work/err" </dev/null \
    || { echo "FAIL render: $(head -c 300 "$work/err")"; return 0; }
  key=$(sed -n 's/^    \(audit-checkpoint .*\)$/\1/p' "$work/out.yaml" | head -n 1)
  [ "$(echo "$key" | cut -d' ' -f2)" = ecdsa-p256 ] || echo "FAIL key type: '$key', krateo-audit-worm accepts only ecdsa-p256"
  [ "$(echo "$key" | cut -d' ' -f3)" = 0 ] || echo "FAIL key rotation: '$key', a new version must be pinned before it signs, so the period must be 0"
  printf '%s\n' 'secret/data/audit-worm/head create read update' 'secret/metadata/audit-worm/head read' 'transit/keys/audit-checkpoint read' \
    'transit/sign/audit-checkpoint update' 'transit/sign/audit-checkpoint/* update' | sort > "$work/seal.want"
  printf '%s\n' 'secret/data/audit-worm/head read' 'secret/metadata/audit-worm/head read' 'transit/keys/audit-checkpoint read' \
    'transit/verify/audit-checkpoint update' 'transit/verify/audit-checkpoint/* update' | sort > "$work/verify.want"
  for r in seal verify; do
    policy "$work/out.yaml" "consumer-audit-$r" > "$work/$r.have"
    cmp -s "$work/$r.want" "$work/$r.have" || echo "FAIL $r policy: $(tr '\n' ';' < "$work/$r.have")"
    grep -q "^    audit-$r krateo-audit-worm-$r krateo-system\$" "$work/out.yaml" || echo "FAIL $r role: not bound to the ServiceAccount krateo-audit-worm-$r"
  done
  grep -Eq 'name: K8S_AUDIENCE, value: "[^"]+"' "$work/out.yaml" || echo "FAIL audience: empty, krateo-audit-worm requires one"
}

r=$(check "$example")
if [ -n "$r" ]; then echo "$r"; exit 1; fi
echo "ok   the example gives krateo-audit-worm what it needs"

bad=0
# planted NAME SED-EXPRESSION EXPECTED-START-OF-THE-FAIL-LINE: exactly this one line must appear
planted() {
  sed "$2" "$example" > "$work/planted.yaml"
  if cmp -s "$example" "$work/planted.yaml"; then echo "FAIL $1: the fault was not planted"; bad=1; return 0; fi
  r=$(check "$work/planted.yaml")
  case "$r" in "$3"*) [ "$(echo "$r" | wc -l | tr -d ' ')" = 1 ] && { echo "ok   planted: $1"; return 0; } ;; esac
  echo "FAIL $1: expected one line '$3...', got '$r'"; bad=1
}
planted "an ed25519 key"               's/type: ecdsa-p256/type: ed25519/'                      'FAIL key type:'
planted "automatic rotation"           's/rotationPeriod: "0"/rotationPeriod: 720h/'            'FAIL key rotation:'
planted "the seal job cannot write"    's/\[create, read, update\]/[read]/'                     'FAIL seal policy:'
planted "the verify job may sign"      's/operations: \[verify\]/operations: [sign, verify]/'   'FAIL verify policy:'
planted "another ServiceAccount"       's/serviceAccount: krateo-audit-worm-seal/serviceAccount: other/' 'FAIL seal role:'
planted "no audience"                  's/audience: audit-worm-sign/audience: ""/'              'FAIL audience:'
rm -rf "$work"
exit "$bad"
