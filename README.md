# openbao

A Krateo platform chart that runs [OpenBao](https://openbao.org) (the open-source, Linux Foundation fork of Vault)
as the platform's own key service. The chart is **hosting independent**: the only hosting-specific part is the
*unseal profile*, one value (`unseal.mode`) with a typed block per mode.

What it gives you:

- three-node (odd, never fewer) integrated-raft HA on PVCs, PodDisruptionBudget, required anti-affinity,
  API TLS from a cert-manager issuer you name, no dev mode, no single-node mode;
- unseal by `gcpckms`, `awskms`, `azurekeyvault`, `pkcs11`, `transit`, `kmip` (any KMIP 1.2+ key service, built into
  OpenBao), `custom` (any other seal type) or `shamir`; cloud credentials only by workload identity or by reference to an
  existing Secret, and an empty reference is refused unless you choose the platform identity explicitly
  (`ambientIdentity: true`). **The chart renders no Secret at all.**
- a one-time init Job whose shares are PGP-encrypted to public keys you supply and published only as ciphertext;
  the root token never leaves the Job's memory and is revoked at the end;
- the transit engine and Kubernetes auth, declaratively: `transit.keys[]` and `consumers[]`, reconciled on every
  upgrade by a Job that logs in with its own ServiceAccount and revokes its token when done;
- a status ConfigMap, a `helm test` conformance probe (sign + verify round trip, and a refused outsider), a
  NetworkPolicy, optional raft snapshots to S3, optional KMS v2 plugin artifacts for controlled clusters (third-party, Vault-targeted, OpenBao compatibility unverified, not part of the conformance claim).

Read [docs/design.md](docs/design.md) for the threat model, the unseal profiles, exactly where every secret lives,
upgrades and backup.

## Install

```sh
helm install openbao oci://ghcr.io/krateo-platformops/charts/openbao -n krateo-system -f my-values.yaml
```

The default values deliberately **do not render**: you must name a cert-manager issuer (`tls.certManager.issuerRef.name`)
and give one base64 PGP public key per init share (`init.pgpPublicKeys`). See [examples/](examples/).

```sh
gpg --export <key id> | base64 -w0     # one value of init.pgpPublicKeys
```

## Ready means open

A server pod is Ready when its store is open (unsealed). A sealed one runs, shows `0/1` and is never restarted for being sealed.
One exception: before the very first initialisation a server is Ready too, so that `helm install --wait` gets as far as the init Job.

* **A rolling update stops at the first server that does not open.** The other two stay open and serve. When the seal key can be
  used again the sealed server opens by itself and the update goes on; nothing has to be started by hand. A `helm upgrade --wait`
  that runs out of time meanwhile reports a failure: run it again afterwards.
* **Known limit.** If the key service is unreachable in a way that connections hang, and the leading server is restarted in that
  time, signing can pause for about two minutes; it resumes by itself.
  Both must come together: when connections are refused instead, the pause was about 1 second in tests, and when another server
  than the leading one restarts first there was none.
* **When the key service is back** a restart of all servers finishes by itself. In tests all three were ready after 17 to 43 seconds
  if connections had been hanging, and after about 3.5 to 5 minutes if they had been refused: a server that cannot reach the key
  service ends and is started again, and Kubernetes waits longer before each new start.
* **With `unseal.mode: shamir`** an update waits at every server until you have unsealed it.
* **Node drains**: while one server is sealed the PodDisruptionBudget refuses to evict an open one. A sealed one may always be evicted.

What shows the state:

```sh
kubectl exec -n <ns> <release>-0 -c openbao -- bao status | grep '^Sealed'        # one pod
kubectl get cm openbao-status -n <ns> -o jsonpath='{.data}'                       # all pods, at most 5 minutes old
```

The status job also prints one JSON line at every run (`"msg":"openbao status"`, `status` `ok`, `problem` or `unknown`);
`alerts.enabled` adds Alerts on it, a third one only with backups on (next section). Two are about the servers: one when two runs in a row (about 10 minutes) say `problem` or `unknown`, one
for no line in a whole window of `alerts.silentAfterSeconds` (900, the default, 1800 or 3600). These windows follow the clock, so with the default it fires 15 to 30 minutes after the last line, plus a few minutes. A single bad run raises nothing, and neither does a
server that is bad in every other run: such flapping shows only in the lines.

The Alerts count runs in windows of 5 minutes, so they need `status.enabled` and the schedule `*/5 * * * *`: with `alerts.enabled` the chart
refuses to render anything else, also when the schedule is changed later. Each Alert is a plain condition on one log line, without a query of its own, and reads only the lines of its own namespace.

With `unseal.mode: kmip` one more Alert, `<release>-certificate`, reads a line of its own (`"msg":"openbao client certificate"`, `days_left`): it fires when the client certificate
has fewer than `unseal.kmip.clientCertificate.warnDays` days left, has expired or can't be read.

The first Alert clears with the first window of 5 minutes without a bad line. That is also so when the job stops while the store is
sealed; the Alert for the missing line then takes over after its own time. The rows the first Alert shows are the bad status
lines themselves. All of them, in the platform's log store:

```sql
SELECT Timestamp, Body FROM otel_logs
WHERE JSONExtractString(Body, 'msg') = 'openbao status' AND ResourceAttributes['k8s.namespace.name'] = '<ns>'
  AND ResourceAttributes['telemetry.source'] = '' AND Timestamp >= now() - INTERVAL 1 DAY
ORDER BY Timestamp DESC LIMIT 12
```

The line comes early in its window also when no server answers: the job reads the time of the last backup for at most 30 seconds, asks each
server for at most 20, and then prints the line (three servers: 90 seconds and the start of the pod). Kubernetes ends the whole job after 240 seconds. So a slow run stays in its own window of 5 minutes.

Every Alert has the label `observability.krateo.io/analysis: "human"`: an alert provider that knows it opens the incident for a person and gives the key store's log
lines to no model. The label is fixed. One that doesn't know it ignores it.

All Alerts read the lines from that log store, a ClickHouse in which the function `hasAllTokens` can be used: from 26.2 on as it is, in 25.12 with the setting
`enable_full_text_index`. **If the log store refuses a query, the Alert stays quiet:** it keeps its last state and opens nothing. Only its condition
says so, `Evaluating` is then `False` with the reason `QueryFailing`. Look once after switching the Alerts on:
`kubectl get alerts.observability.krateo.io -n <ns> -o custom-columns='NAME:.metadata.name,EVALUATING:.status.conditions[?(@.type=="Evaluating")].status'`. Where the container logs are not collected, leave `alerts.enabled`
off, which switches off all of them: the Alert for the missing line would fire permanently and the others never could.
Nothing watches the key store there then. After a new installation the Alert for the missing line opens nothing during the alert provider's warm-up time.

### The last backup

With `backup.enabled` the same line carries `last_backup`: the UTC time of the last successful backup, `never`, or `unknown` when
the status job could not read it. With `never` the line also says when the backup CronJob was created (`backup_cronjob_created`). The ConfigMap has it as `lastBackup`. With `alerts.enabled` the Alert `<release>-backup-old` fires
when two runs in a row (two windows of 5 minutes) say that it is older than `alerts.backupMaxAgeSeconds` or `unknown`, or still `never` that long after the CronJob was created. The default, 13 hours, is
a bit more than twice the default schedule of 6 hours: one failed run raises nothing, two do. Set it to match your `backup.schedule`.

**What it says and what not.** A backup counts as successful when the store has given a complete snapshot and the S3 server has confirmed the upload with the
checksum of what it received (of each part, for a snapshot above 15 MB); otherwise the job fails. It doesn't say that the file is still in the bucket, or that it can be restored: only a restore test shows that.

The first scheduled backup of a new installation can be hours away. We recommend to start it by hand before the store holds anything that matters; it also shows at once whether the bucket and its login work:

```sh
kubectl create job first-backup --from=cronjob/<release>-snapshot -n <ns>
```

**The login of the bucket** is a Secret with `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` in the release namespace, named in
`backup.s3.credentialsSecretName`. Instead, the chart can copy it from a Secret of another namespace (External Secrets Operator needed):

```yaml
backup:
  s3:
    requireLogin: true          # no new store before its backup has a login
    login:
      enabled: true
      source: {namespace: my-logins, secretName: my-bucket-login, accessKeyIdKey: AWS_ACCESS_KEY_ID, secretAccessKeyKey: AWS_SECRET_ACCESS_KEY}
```

This makes a ServiceAccount, a SecretStore and an ExternalSecret, all named `<release>-backup-login`, in the release namespace. The chart gives that
ServiceAccount **no right**: whoever owns `my-logins` adds a Role with `get` on exactly that Secret and binds it to the ServiceAccount.
Set these values in the first phase of the certificate request already, so that the login is there before the store. Best make the source Secret and
the Role before that: after failed tries the External Secrets Operator pauses longer and longer, up to 7 minutes, for the SecretStore and for the
ExternalSecret each on its own. So a login whose source or right comes later can take about a quarter of an hour. Wait for the copy with
`kubectl wait --for=condition=Ready externalsecret/<release>-backup-login -n <ns> --timeout=16m`.

With `requireLogin` a Job runs before anything is changed. Without a complete Secret a **new** store isn't made: the release stops, and
`kubectl logs job/<release>-needs-backup-login -n <ns>` names the Secret, the missing keys and the source. Once the login is there, repeat the same
command. A store that is already initialised is never held up by it. A changed login is used by the first backup after `login.refreshInterval`. If the source
can't be read any more, the last login stays in use and the backups go on. To see that, look at the ExternalSecret: `kubectl get externalsecret <release>-backup-login -n <ns>`
shows `READY` `False` then. It is no Alert, and the release itself stays as it is.

**A login that may not delete.** The backup job deletes files older than `backup.s3.expireDays` itself. If the bucket removes old files by a rule of its
own, set `expireDays` far above that rule (for example 3650): the job then never deletes, and the login needs only list, read and write. Keep old
versions in the bucket too, because whoever may write can also overwrite. **The rule goes on deleting when backups have stopped:** the last good one is gone when it reaches the age of the rule, in a bucket with versions when its
old version does too. The Alert `<release>-backup-old` comes long before (13 hours by default); nothing else stops the deletion.
Every file has the date and the time of its backup (UTC, to the minute) in its name.

The time of the last backup is the CronJob's own. A CronJob that was deleted and created again (also by `helm uninstall` and a new installation) starts at `never`,
whatever is in the bucket, and its age starts again too. It says that the upload succeeded, not that the file can be restored: test a restore.

## Keeping the volumes

`storage.protectFromDeletion: true` installs an admission policy that refuses to delete the volume claims of this release
(`data-<release>-0`, `-1`, ... one per server) and the release namespace, for everybody. Other claims, in this namespace
or another, are not affected. Whoever installs the chart needs the right to create a `ValidatingAdmissionPolicy` and its binding.

* **It stays on purpose** after `helm uninstall` and after the value is switched off: the claims outlive the release, so the rule does
  too. A new installation with the same name and namespace takes it over.
* **Every store has its own rule**, named after its namespace and release and labelled `openbao-store-namespace`. A second store in the cluster, also
  one with the same release name in another namespace, does not touch it. The rule does not stop such an installation either: it is a new, empty
  store with a new key, not the old one moved. If both have consumers in the same namespace, give the second one its own `ca.configMapName`.
* **To remove it**, for example to delete the store for good, an administrator deletes both objects, after the release is uninstalled or
  with the value off (otherwise the next upgrade brings them back):

  ```sh
  kubectl delete validatingadmissionpolicybinding,validatingadmissionpolicy \
    -l app.kubernetes.io/instance=<release>,openbao-store-namespace=<ns>
  ```
* **It covers the claims and the namespace only**, not the volumes themselves. Use a storage class with `reclaimPolicy: Retain`
  (`storage.storageClassName`) as well: then a volume stays also when its claim is gone. Look at what the volumes really have:

  ```sh
  kubectl get pv -o custom-columns=CLAIM:.spec.claimRef.name,NS:.spec.claimRef.namespace,POLICY:.spec.persistentVolumeReclaimPolicy
  ```
* With `replicas` reduced, the claims of the removed servers are no longer covered.

## The seal key (auto-unseal)

**Keep the seal key for as long as the data exists or any backup made with it may still be restored. Do not delete or destroy
it earlier: that makes the data and those backups worthless.** Without the key the store does not open again, neither after a
restart nor after a restore, and there is no way round that. The release's client must also keep the right to use it.
A snapshot restored into a release that uses another key still needs the key of the release it came from
(docs/design.md, "Backup").

**The restore command ends without an error also when the store then stays sealed.** After a restore wait a minute and look
at every pod:

```sh
for i in 0 1 2; do echo "<release>-$i $(kubectl exec -n <ns> <release>-$i -c openbao -- bao status | grep '^Sealed')"; done
```

`Sealed  false` on all three means open; `Sealed  true` means the restore did not succeed. The check that ends with an error
is in docs/design.md, "Backup".

## Values at a glance

| Block | Purpose |
| --- | --- |
| `replicas` | 3, 5 or 7 raft voters |
| `tls.certManager` | issuer, duration, extra DNS names |
| `unseal.mode` + `unseal.<mode>` | the hosting profile (closed schema per mode) |
| `init` | shares, threshold, PGP public keys |
| `selfInit` | off by default: the store initialises itself at first start, no recovery keys and no root token exist (needs auto-unseal) |
| `transit.keys[]` | `{name, type: ed25519 \| ecdsa-p256 \| ecdsa-p384 \| aes256-gcm96, exportable: false, rotationPeriod}` |
| `transit.disableUpsert` | default `true`: `encrypt` never creates a missing key (a deleted key stays deleted even under a token that holds `create`) |
| `kv` | opt-in KV v2 engine (`enabled`, `mount`, default `secret`) for consumers' exact-path secrets |
| `consumers[]` | `{name, serviceAccount, namespace, policy: {operations: [sign\|verify\|encrypt\|decrypt], keys: [...], listKeys: false, kv: [{path, capabilities: [create\|read\|update]}]}}`; `listKeys` adds `list` on `transit/keys` (names only); `kv` paths are exact (no `*`, `+`, `..`), grant `data/<path>` plus read-only `metadata/<path>`, never delete or list |
| `storage` | size, class and access mode of the volumes; `protectFromDeletion` (off by default) refuses to delete their claims and the namespace |
| `status` | the `openbao-status` ConfigMap CronJob |
| `alerts` | Alerts on the status line (off by default): `silentEnabled`, `silentAfterSeconds`, `backupMaxAgeSeconds` |
| `conformanceProbe` | the `helm test` probe |
| `networkPolicy` | ingress to 8200/8201; opt-in egress (`egress.enabled`, `egress.apiServer` (required with egress: `mode` address or port), `kmipTo`, `extra`) |
| `backup` | raft snapshots to an S3 bucket (off by default) |
| `kmsPlugin` | apiserver Secret encryption artifacts (off by default, controlled clusters only) |

`values.schema.json` is closed (`additionalProperties: false`): an unknown or misspelt key is refused.

## For a platform installer: the fields to declare for `unseal.mode: kmip`

| Path | Type | Required | Note |
| --- | --- | --- | --- |
| `tls.certManager.issuerRef.name` | string | yes | cert-manager issuer for the API certificate |
| `init.pgpPublicKeys` | list of base64 strings | yes, unless `selfInit` | exactly `init.shares` (default 5) keys |
| `init.enabled`, `selfInit.enabled` | bool | no | `false` and `true`: the store initialises itself, no PGP keys (see "Self-initialisation") |
| `unseal.mode` | `kmip` | yes | |
| `unseal.kmip.endpoint` | string `host:port` | yes | the KMIP server |
| `unseal.kmip.kmsKeyId` | string | yes | id of the active wrapping key on the KMIP server |
| `unseal.kmip.clientSecretRef.name` | string | yes | Secret with `tls.crt` and `tls.key` (see below for how it is created) |
| `unseal.kmip.caSecretRef` or `caConfigMapRef` | `{name, key}` | no | CA of the server certificate; not both |
| `unseal.kmip.csr.enabled` | bool | no | create the client key in the cluster (two phases) |
| `unseal.kmip.csr.certificate` | PEM string | phase 2 | the signed, public certificate |
| `unseal.kmip.clientCertificate.warnDays` | int | no | default 30; below it the status job fails and the Alert `<release>-certificate` fires |

Every other `unseal.kmip` key (`serverName`, `timeout`, `encryptAlg`, `tls12Ciphers`, `certKey`, `keyKey`) is optional.

```yaml
tls: {certManager: {issuerRef: {name: platform-ca, kind: ClusterIssuer}}}
init: {pgpPublicKeys: [<base64 key 1>, <base64 key 2>, <base64 key 3>, <base64 key 4>, <base64 key 5>]}
unseal:
  mode: kmip
  kmip:
    endpoint: kmip.example.internal:5696
    kmsKeyId: "<key id>"
    clientSecretRef: {name: openbao-kmip-client}
    caConfigMapRef: {name: kmip-server-ca, key: ca.crt}
```

## Self-initialisation: a key store without recovery keys

`selfInit.enabled: true` replaces the manual init Job. With auto-unseal (`unseal.mode: kmip`, or another non-Shamir mode) OpenBao
initialises itself at its first start from an `initialize` stanza that only pod 0 carries. No recovery keys are generated and no
root token is ever handed out: the stanza runs once with a root token that is revoked afterwards and never leaves the process.
The stanza creates what the init Job and the reconciler create today (Kubernetes auth, the transit mount, the reconciler, status
and snapshot policies and roles) and ONE administration role. The render refuses `selfInit` together with `init.enabled`, and
without auto-unseal.

* **Administration role** `admin`, bound to one dedicated ServiceAccount (`selfInit.admin.serviceAccount`, default
  `<release>-admin`) that no workload uses; the render refuses a chart workload ServiceAccount here. Its tokens live
  `selfInit.admin.tokenTtl` (default 10m, never longer than `tokenMaxTtl`). It may manage policies, auth roles, mounts and
  transit keys, seal the store, take and restore snapshots and start a recovery-key rotation. It has no right to sign, none on
  any KV path and none to delete or export a key.
* **Head-record repair roles** (`selfInit.repairRoles`, each `{name, kvPath}`): the role `repair-<name>` may read the record and
  its versions, write it with the version check and undelete it, on exactly that one KV path. It is bound to nothing
  (`_unbound_`). To repair, an operator binds it with the administration role to a ServiceAccount, repairs, and binds it back:

  ```sh
  bao write auth/kubernetes/role/repair-head bound_service_account_names=<sa> bound_service_account_namespaces=<ns> \
      token_policies=repair-head token_ttl=10m token_max_ttl=30m
  # ... repair, then unbind
  bao write auth/kubernetes/role/repair-head bound_service_account_names=_unbound_ bound_service_account_namespaces=_unbound_ \
      token_policies=repair-head token_ttl=10m token_max_ttl=30m
  ```
* **Audit log**: with `selfInit.audit.stdout` (default true) every request is written to the pod's standard output with tokens
  and JWTs as `hmac-sha256:` values, so a use of the administration role or of a repair role shows up in the log stream.
  Who may read the pod's log reads this:
  - **Only as `hmac-sha256:` hash:** tokens and their accessors, and every text value in the data of a request or an answer: JWTs, the
    data to sign, signatures, the values of KV records. The hash is keyed with a salt that stays in the store. Equal values have
    equal hashes.
  - **In plain text:** time, operation, path (so also the names of keys, roles and KV records), the names of the data fields, numbers,
    yes/no values and times in the data, role and policy names, the caller's ServiceAccount, its namespace and UID, the client's
    address, lease ids, and the text of an error. So don't put anything secret into a name or a path.

  This is how OpenBao writes it by default. The chart sets neither `log_raw` nor an exception for a field; whoever administers the store can.
* **Only pod 0 initialises, and only when it is sure.** It starts the stanza only when every other peer has answered "not
  initialised". A peer that does not answer (not started, name not resolved) means pod 0 waits and says which one
  (`self-initialisation: waiting, no answer yet from: ...`). It waits only while initialising is possible: one peer that holds a
  store is enough to join it, and with the mark (below) and data on its own volume pod 0 starts at once, whatever the peers say.
* **A mark that the release was initialised once.** After the first success a hook Job writes the ConfigMap
  `<release>-initialised`. If the mark exists and pod 0 finds its own volume empty and no peer holding a store, pod 0
  refuses to start with: "This key store was initialised before, but its storage is empty. Restore it from a snapshot." To start
  a new, empty store on purpose, delete that ConfigMap first. `helm uninstall` keeps the mark (and the volumes); a reinstall
  with the volumes kept finds the same store.
* **A store initialised by hand is left alone** when the value is switched on: the stanza never runs on an initialised store.
  The mark Job cannot tell such a store from a half-made one, so confirm it before (or after the first, refused) upgrade:
  `kubectl create configmap <release>-initialised -n <ns> --from-literal=initialised-by=hand`

**Limit.** Whoever may create pods in the key store's namespace, or tokens for the administration ServiceAccount, administers
the key store; in effect every cluster administrator. The administration role can write policies and bind roles, so it can give
itself rights it does not hold (for example signing); that is a use of the role, it appears in the audit log, and it is not
prevented technically.

### A second sign-in for the administration role: pinned cluster key

`selfInit.admin.jwt.enabled: true` (off by default) adds an independent way in: `auth/jwt` with the public key(s) of the cluster's
ServiceAccount token signer, pinned in the store, and one role `admin-bootstrap` (policy `admin`). It does not depend on the
store's `auth/kubernetes/config`, so a broken Kubernetes sign-in (wrong host, wrong issuer) has a way out without a restore. A token
is accepted only if it is issued for the ServiceAccount `selfInit.admin.serviceAccount` AND for the dedicated audience
(`selfInit.admin.jwt.audience`, default `<release>-admin-bootstrap`); a plain token of that account, or a token of any other account,
is refused.

```sh
kubectl create token <release>-admin -n <ns> --audience <release>-admin-bootstrap --duration 10m \
  | bao write auth/jwt/login role=admin-bootstrap jwt=-      # read from standard input: not in the process list
```

* **Who can use it**: whoever can create a token for the administration ServiceAccount, the same people as for the Kubernetes
  sign-in (see the limit above). Nobody else is added.
* **What is recorded**: the audit log on standard output holds the login on `auth/jwt/login` with the role name and every later
  request under the token; token values and JWTs appear only as `hmac-sha256:` values.
* **Getting the keys for the values**: the cluster publishes its signing keys at `/openid/v1/jwks` (`kubectl get --raw /openid/v1/jwks`);
  with kubeadm the file is also `/etc/kubernetes/pki/sa.pub` on the control plane. An RSA JWKS key becomes a PEM with
  openssl:

  ```sh
  hex=$(jq -r '.keys[0].n' jwks.json | tr -- '-_' '+/' | base64 -d 2>/dev/null | od -An -v -tx1 | tr -d ' \n')
  printf 'asn1=SEQUENCE:spki\n[spki]\nalg=SEQUENCE:alg\nkey=BITWRAP,SEQUENCE:rsa\n[alg]\noid=OID:rsaEncryption\nnull=NULL\n[rsa]\nn=INTEGER:0x%s\ne=INTEGER:0x010001\n' "$hex" > pin.cnf
  openssl asn1parse -genconf pin.cnf -noout -out pin.der && openssl pkey -pubin -inform DER -in pin.der -out pin.pem
  ```
  Give the PEM(s) as `selfInit.admin.jwt.publicKeys`. (A base64url value whose length is not a multiple of 4 needs `=` padding first.)
* **Update the pinned key when the cluster changes its signing key.** The key is stored once, at the first start; a later
  `helm upgrade` does not change it. Update it with the administration role: `bao write auth/jwt/config jwt_validation_pubkeys=@new.pem`
  (keep the old key in the file as long as old tokens must verify). The status ConfigMap carries `adminSignInKeyPinned`
  (`ok`, `differs`, `unknown`); with `differs` the status Job fails, so an alert on it says that the pinned keys no longer
  contain every key the cluster signs with. After the cluster has rotated its key and before the pinned key is updated, the Kubernetes
  sign-in still works; if both are broken the way out is the snapshot restore.

**If the Kubernetes sign-in in the store is broken** (wrong `kubernetes_host` or issuer written into `auth/kubernetes/config`) every
role is refused, the administration role too. Without recovery keys and without the pinned-key sign-in above there is no other way in: restarting does not help and
`sys/generate-root` is off. Repair it with an administration token that is still alive (at most `tokenTtl`), or restore a snapshot taken
before the fault into a new, empty store (`helm uninstall`, delete the volumes and the mark, install, restore; the snapshot
needs the same seal key to be readable).

**Before any restore**, compare the checksum of the snapshot file in the pod with the one you hold: a file piped in with
`kubectl exec -i` can arrive cut short. The steps are in [docs/design.md](docs/design.md), "Backup".

**If pods are killed during the very first initialisation** (a node restart or an eviction while installing), the result was measured
by killing all pods at many points of the first start. Pod 0 never clears its own storage by itself: from the outside a complete store
killed before its mark was written looks the same as an interrupted one, and a complete store must never be cleared. The
outcomes:

* **The store is complete**: nothing to do.
* **Nothing was initialised** (killed in the first seconds): pod 0 crash-loops with "cluster already has state", the peers retry
  "failed to get raft challenge", and every pod's `bao status` says `Initialized false`. The mark Job fails with "the store is not
  initialised". If there is a backup of this store, restore it. Only if nothing has ever been signed or stored with this store, and every pod says
  `Initialized false`: delete the volumes of all pods of the release (`data-<release>-0`, `-1`, `-2`) and the pods; the first start then runs again.
* **The store is initialised but the `initialize` stanza stopped part way**: the pods open, but the administration role is refused
  and roles are missing. The post-install and post-upgrade mark Job detects it (its sign-in with the last request's role never
  works), fails and writes no mark. What it tells you to do depends on what is known about the store:

  | What exists | The Job says | What to do |
  |---|---|---|
  | No mark, no `<release>-init-output` | the initialisation was interrupted | First: restore it from a backup. Only if nothing has ever been signed or stored with this store: remove the release, delete its volumes and install again |
  | The mark `<release>-initialised` | this store was complete before | Do **not** delete the volumes. Restore a snapshot or repair the sign-in |
  | No mark, `<release>-init-output` | it cannot tell whether this is still the store initialised by hand | If it is, confirm it with the mark (below) and upgrade again. If not: restore it from a backup. Only if nothing has ever been signed or stored with this store: remove the release, delete its volumes and install again |

  With `storage.protectFromDeletion` on, the claims can be deleted only after an administrator has removed the rule ("Keeping the volumes").

  Confirm a store you initialised by hand before you switch `selfInit` on, and it is never judged: `kubectl create configmap <release>-initialised -n <ns> --from-literal=initialised-by=hand`
* **A peer was killed while joining**: it stays at "cluster already has state" and does not open; the store itself is fine. Check first that the other pods
  are open (`bao status`) and take a snapshot. Then delete that one peer's volume and the pod, never those of a second one, and run `helm upgrade` so that the mark Job runs.
  If both other pods are stuck and `<release>-0` is open: the same, one after the other. Touch the second peer only when the first one is open (`Sealed false`).

A stuck peer and a half-made store can look alike (a pod at "cluster already has state"). One sign-in on an open pod tells them
apart; it prints the policies of the role, never a token:

```sh
kubectl create token <release>-init -n <ns> \
  | kubectl exec -i -n <ns> <release>-0 -c openbao -- bao write -field=token_policies auth/kubernetes/login role=mark jwt=-
```

It answers: the store is complete, only the stuck peer needs the repair. It is refused: the initialisation was interrupted
(table above). No pod is open at all: see "Nothing was initialised".

**Install reports done only with quorum.** Joined peers start as non-voters and are promoted shortly after. The post-install mark Job
reads the raft configuration with a read-only role (policy `status`, bound to the init ServiceAccount) and waits until every
peer is a voter; if that does not happen within 5 minutes the Job fails and says so.

With node-local volumes, a re-created volume may bind to another node; with `antiAffinity.mode: required` a peer can then stay
Pending. Use network storage, or `preferred`.

**Together with the certificate request** (`unseal.kmip.csr`, next section): set both from the start. Phase 1 installs only the
request, no server and no mark; the store initialises itself in phase 2, at the first start with the signed certificate. The
end-to-end gate runs this combination.

## Request the KMIP client certificate in the cluster

Some KMIP services sign the client certificate from a certificate request, so the private key never has to leave you. With
`unseal.mode: kmip`, `unseal.kmip.csr.enabled: true` creates the key **inside the cluster**, where nobody sees it, in two phases:

1. Install with `csr.enabled: true` and `unseal.kmip.clientSecretRef.name` (nothing else is needed). **Only** a one-time Job and its RBAC
   render, no OpenBao server. The Job writes the key into the Secret of that name (key only, never printed) and publishes the request in
   the ConfigMap `<name>-csr`. It never reads or replaces a Secret: a rerun with the Secret in place changes nothing.
2. Sign the request (`kubectl get cm <name>-csr -n <ns> -o jsonpath='{.data.request\.csr}'`) with your KMIP service. The certificate it
   returns is public. Run `helm upgrade ... -f my-values.yaml --set-file unseal.kmip.csr.certificate=cert.pem` with the full kmip values:
   a hook first checks that the certificate belongs to the request's key and has not expired (otherwise the release fails and the hook's
   log says why), and the platform installs with the certificate in its own ConfigMap `<name>-cert`, mounted next to the key (the
   certificate is public and never enters the Secret, so nothing can read the key through it). The request Job and its RBAC disappear
   with that upgrade. A new certificate for the same key: `helm upgrade` with it again; the pods restart one at a time. **Renew while the old one is
   still valid:** running servers stay open after it has expired, but a server that restarts then stays closed until the new one is there.

### Renew the client certificate

The Alert `<release>-certificate` comes `unseal.kmip.clientCertificate.warnDays` days (30) before the end. It clears only when the status job reads a
certificate that is valid for longer, or when that job stops (then `<release>-status-silent` comes).

1. Have the request in the ConfigMap `<name>-csr` signed again. It stays there; the private key stays the same.
2. `helm upgrade` with the new `unseal.kmip.csr.certificate`. A Job checks it first, then the servers restart one at a time.
3. Check that all servers are open, and only then withdraw the old certificate at the KMIP service.

After the expiry the same steps bring a closed server back, with all data. Until then every upgrade with the expired certificate is refused. For a new private key see
[docs/design.md](docs/design.md).

If the Secret exists but the ConfigMap `<name>-csr` is lost, the Job fails and says so: delete the Secret (only if nothing uses the key) and run step 1 again, or restore the ConfigMap from a copy of the request.

| Value | Default | Meaning |
| --- | --- | --- |
| `unseal.kmip.csr.enabled` | `false` | switch the two phase flow on |
| `unseal.kmip.csr.certificate` | `""` | the signed certificate, PEM, public; empty means phase 1 |
| `unseal.kmip.csr.keyType` | `ecdsa-p256` | `ecdsa-p256`, `ecdsa-p384`, `rsa-2048`, `rsa-3072`, `rsa-4096` |
| `unseal.kmip.csr.subject.commonName` | `<fullname>-kmip-client` | subject CN of the request |
| `unseal.kmip.csr.subject.organization` | `""` | subject O, omitted when empty |
| `unseal.kmip.clientSecretRef.name` | (required) | the one name: the key Secret, and `<name>-csr` for the request |
| `opensslImage` | `alpine/openssl`, pinned by tag and digest | used only by phase 1 and the check in phase 2 |

The admission policy is named `<namespace>-<fullname>-<hash>-kmip-csr`; a long namespace and fullname are cut, and the hash keeps the names apart.

The Job's ServiceAccount may create Secrets and ConfigMaps but has no get, list or watch on Secrets, and a `ValidatingAdmissionPolicy`
limits it to exactly that one Secret name and one ConfigMap name (RBAC cannot restrict `create` to a name). The cluster must serve
`admissionregistration.k8s.io/v1` ValidatingAdmissionPolicy (Kubernetes 1.30 or later, as the chart requires). Renewal and details:
[docs/design.md](docs/design.md).

## Test

```sh
helm plugin install https://github.com/helm-unittest/helm-unittest --version v1.2.1
hack/e2e.sh         # kind end-to-end (CI: .github/workflows/e2e.yaml); needs docker/kind, run by CI
hack/e2e-rollout.sh # the same, on its own cluster: updates, rolling restarts without the seal key, self-initialisation
hack/test.sh        # lint + render every unseal mode + no-key-material grep + helm-unittest; no cluster needed
```

`helm test <release>` runs the conformance probe against a live release.

`hack/e2e-rollout.sh` ends with a search for secrets in the logs of every container that ran. Two things it does not cover: the container of the optional
API server plugin (`kmsPlugin.enabled`), which runs in no end-to-end test, and the seal modes that only `hack/e2e.sh` tests. Before the plugin is switched on
anywhere, a run with it and this search comes first.

## Release

Chart version is stamped from a bare-semver tag (`Chart.yaml` carries the `CHART_VERSION` placeholder).
