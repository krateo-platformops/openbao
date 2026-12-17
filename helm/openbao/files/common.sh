# Shared helpers, sourced by every job script. POSIX sh (busybox ash). Tracing is never enabled: these scripts
# handle tokens and must never echo them.
log() { echo "$(date -u +%FT%TZ) $*"; }
now() { date +%s; }

# wait_api ADDR TIMEOUT: succeed once the API answers (any seal state). `bao status` exits 0 unsealed,
# 2 sealed or not initialised, 1 on a transport error.
wait_api() {
  _deadline=$(( $(now) + $2 ))
  while :; do
    _rc=0; bao status -address="$1" -format=json >/dev/null 2>&1 || _rc=$?
    [ "$_rc" -ne 1 ] && return 0
    [ "$(now)" -ge "$_deadline" ] && return 1
    sleep 3
  done
}

# k8s_login ROLE: print a short lived token obtained with this pod's ServiceAccount token. The token is
# only ever held in a variable of the calling shell.
k8s_login() {
  bao write -address="$BAO_ADDR" -field=token auth/kubernetes/login role="$1" \
    jwt="$(cat /var/run/secrets/kubernetes.io/serviceaccount/token)"
}
