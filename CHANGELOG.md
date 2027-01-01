# Changelog

## 0.3.1

Without `backup.enabled` nothing but the script ConfigMap and the names under "Changed" change, and the Alerts (one more with `unseal.mode: kmip`) where `alerts.enabled` is on. No update restarts a server. With it the status job
gets one more container and the right to read one CronJob.

### Added

- **The time of the last successful backup.** With `backup.enabled` the status line carries `last_backup` and the status ConfigMap `lastBackup`: a UTC time, `never` (the line then also has `backup_cronjob_created`), or `unknown` when the job could not read it. The status job may read exactly the CronJob `<release>-snapshot` for it, nothing else.
- **An Alert on it.** With `backup.enabled` and `alerts.enabled` a third Alert, `<release>-backup-old`, fires when the last successful backup is older than `alerts.backupMaxAgeSeconds` (default 13 hours, a bit more than twice the default schedule), when there is still none that long after the backup CronJob was created, or when the job could not find out. **If you set `backup.schedule` to more than every 6 hours, raise the value.** A new installation is quiet until its first backup is overdue.
- **`backup.s3.login`** (default off): the login of the backup bucket is copied from a Secret of another namespace. The chart makes a ServiceAccount, a SecretStore and an ExternalSecret in the release namespace and no right; the owner of the other namespace gives it. Needs the External Secrets Operator.
- **`backup.s3.requireLogin`** (default off): no new store is made before the login of its backup is there, and a Job's log says what is missing. A store that is already initialised is never held up.
- **An Alert on the client certificate.** With `unseal.mode: kmip` and `alerts.enabled` the Alert `<release>-certificate` fires below `unseal.kmip.clientCertificate.warnDays` days. The status job prints one more JSON line for it.
- **`backup.s3.region`** (default empty, as before): the region the backup's requests are signed for. Set it for an S3 compatible store that checks the region.
- **`storage.protectFromDeletion`** (default off): an admission policy refuses to delete the volume claims of this release and its namespace. It stays after `helm uninstall` and after switching it off, on purpose; the README says how an administrator removes it. Every store has its own rule, named after its namespace and release. It was in no release before this one, so there is nothing to migrate.
- `hack/test-alerts.sh` evaluates the Alerts in a real ClickHouse, and `hack/e2e-rollout.sh` has the steps `backup`, `stopped`, `retained`, `phaseone`, `login` and `certificate`: a restore from the chart's own backup, a backup that stops, a store that comes back from kept volumes, and the way back to the first phase of the certificate request.

- `hack/e2e-rollout.sh` ends with a search for secrets in the logs of every container that ran, also of Pods that are gone (`hack/log-secrets.py`), with planted ones as the control. The README says what the audit log on standard output holds in plain text and what only as a hash.

### Fixed

- **The values schema takes `global`.** A parent chart or a composition controller adds it to the values of every chart; until now the closed schema refused the installation then. The chart does not use it, and any other unknown key is still refused.

### Changed

- **The cluster-wide objects, and the Role in each consumer's namespace, have a new name: `<namespace>-<release>-<hash>-...`.** Joined without a hash, namespace `a` with release `b-openbao` and namespace `a-b` with release `openbao` shared one name. An update makes the new ClusterRoleBinding, Role and RoleBinding and removes the old ones. A long namespace is cut in the name and no longer refused with `unseal.kmip.csr`.
- **Every Alert has the label `observability.krateo.io/analysis: "human"`:** a person looks into it, no automatic analysis.
- **The Alerts are plain conditions on one status line,** without a query of their own, so an alert provider that accepts only those takes them in every namespace. Two bad runs in a row are now two windows of 5 minutes in a row. With `alerts.enabled` the chart therefore refuses `status.enabled: false` and any `status.schedule` but `*/5 * * * *`.
- `alerts.silentAfterSeconds` takes 900 (the new default, until now 1200), 1800 or 3600. **If you have set another value, change it before you upgrade.** The Alert fires between one and two such lengths after the last line.
- The messages and the README name the restore from a backup first when a self-initialisation did not complete, and deleting the volumes only for a store with which nothing has ever been signed or stored.

## 0.3.0

### Before you upgrade

- **A sealed server is no longer Ready.** Its pod shows `0/1`, `helm upgrade --wait` waits until it is open, and a rolling update stops at the first server that does not open while the others go on serving. Until now a sealed server counted as Ready.
- **With `unseal.mode: shamir`** every upgrade, this one included, waits at each server until it is unsealed by hand: open each one before the next can restart. Have the share holders ready, and give `--wait` enough time or leave it out.
- **With auto-unseal** check that the key service answers before you upgrade. If it does not, the upgrade stops at the first server and goes on by itself when the service is back.
- Before you start, look at `bao status` on every server: up to 0.2.1 a sealed one looks Ready. All three must be open.
- The upgrade restarts the servers one at a time. The restarted server already carries the new check, so this first upgrade stops at a server that does not open too. No value has to be changed.

### Changed

- The readiness probe reports a sealed server as not ready (`sealedcode=503`); one that is not initialised yet stays Ready, so `helm install --wait` still reaches the init Job. The startup and liveness probes are unchanged: a sealed server is not restarted.
- The PodDisruptionBudget has `unhealthyPodEvictionPolicy: AlwaysAllow`: a sealed server never holds up a node drain, and while one is sealed an open one is not evicted. The field is there and on by default in every Kubernetes version this chart supports (1.30 and later; stable since 1.31).
- `examples/audit-checkpoint-signer.yaml` is now what the chart krateo-audit-worm needs: an `ecdsa-p256` key without automatic rotation, the head record in the KV engine, an audience, and one consumer each for its seal and its verify job (it showed an `ed25519` key rotated every 30 days). `hack/test-audit-example.sh` checks it.

### Added

- `hack/e2e-rollout.sh`, a second end-to-end gate: the update from the previous release and the way back, rolling restarts while the key service refuses the key or is away and in mode `shamir`, and `selfInit` together with `unseal.kmip.csr`.
- One JSON line at every run of the status job (sealed and unreachable servers, or `unknown` when the job could not ask), and `alerts.enabled` (default off) for two Alerts on it: a bad state, and no line at all for `alerts.silentAfterSeconds`. The job no longer counts its own inability to ask as an unreachable server.
- `selfInit` (default off): the store initialises itself at the first start, with no recovery keys and no root token (needs auto-unseal). One administration role, an optional second sign-in with a pinned cluster key, a mark that protects an initialised store whose volumes are lost, and an install check that fails when the initialisation did not complete. Pod 0 asks its peers only as long as it could initialise: once the store exists it starts also while another server is down. Existing stores are not changed by switching it on.

### Fixed

- `helm test` with `auth.kubernetes.audience` set: the probe signed in with its default ServiceAccount token, which the consumer role refuses, so the test always failed. Both probe pods now use a token for that audience. Nothing changes without an audience, and roles and policies are the same.
- Docs and values comment for `listener.unauthedGenerateRoot`: `bao operator generate-root` (also with `-decode`) does not work, because it uses `sys/generate-root-token/...`, which the switch does not open. The documented steps now use `bao write` on `sys/generate-root/attempt` and `/update` and decode the token by hand (XOR with the otp).

## 0.2.1

### Fixed

- `auth.kubernetes.audience` was also put on the chart's own roles (`reconciler`, `status`, `snapshot`), whose jobs log in with the default ServiceAccount token, so with an audience set the post-install reconcile could never log in and the release failed after its timeout. The audience now applies to consumer roles only. **Existing installs that set an audience:** the three own roles are written by the init job on first initialisation only, so they keep the audience they were given. Rewrite them once, without `audience`: `bao write auth/kubernetes/role/<reconciler|status|snapshot> bound_service_account_names=<release>-<role> bound_service_account_namespaces=<namespace> token_policies=<role> token_ttl=<ttl> token_max_ttl=30m` (with the root token or a token that may write roles), or reinstall. Installs without an audience are not affected.

### Added

- `listener.unauthedGenerateRoot` (default `false`): break-glass switch. It turns on the unauthenticated `sys/generate-root` endpoints, which OpenBao disables by default; with auto-unseal the init job revokes the only root token, so recovery parts alone cannot make a new one until this is on. Switch it off again after use. The recovery steps are in docs/design.md.
- `consumers[].podLabels` (optional): the network policy then admits, on port 8200, only pods with these labels in the consumer's namespace instead of the whole namespace. Setting it on some consumers of a namespace and not on others is refused at render (the unlabelled one would admit the whole namespace); an empty map is refused by the schema.
- `transit.keys[].type`: `ecdsa-p256` and `ecdsa-p384` next to `ed25519` for keys that sign and verify (consumers with `sign` or `verify`). A consumer may hold both a signing key and an exact KV path.
- `unseal.custom.secretFiles[].prefix` (`""` or `file://`): for seals that take a URL, such as OpenBao's `static` seal (`type: static`, `settings: {current_key_id: ...}`, `secretFiles: [{setting: current_key, secretName: ..., key: ..., prefix: "file://"}]`).

## 0.2.0

### Before you upgrade

An install with `networkPolicy.egress.enabled: true` must choose how the Kubernetes API is reached, or the render fails and names `networkPolicy.egress.apiServer.mode`. Egress used to open ports 443 and 6443 to every destination; it no longer opens anything by default. Set one of:

- `networkPolicy.egress.apiServer: {mode: address, cidrs: [<API server address>/32]}` (ports default to 443; add `ports` for another port).
- `networkPolicy.egress.apiServer: {mode: port, ports: [6443]}` for clusters where the API server address is on every node, so an address rule never selects it (measured on Cilium). 443 is refused here, and `cidrs` must be empty.

A `networkPolicy.egress.extra` entry that lists port 443 and has neither `cidr` nor `namespace` is now refused (it opened the whole Internet); give it a destination. Other ports without a destination still render. Installs with egress off (the default) need nothing.

### Added

- `unseal.kmip.csr` (default off): the KMIP client private key is created inside the cluster and never seen. Phase 1 (`csr.enabled`, no certificate) renders only a one-time Job, its RBAC and a denying `ValidatingAdmissionPolicy`; the Job stores the key as the Secret `clientSecretRef.name` (key only, memory volume, never printed) and publishes the certificate request in the ConfigMap `<name>-csr`. Phase 2 (`csr.certificate`, public) installs the platform after a hook (no ServiceAccount token, no rights) has checked the certificate against the request's key and its expiry; the certificate goes into its own ConfigMap `<name>-cert` and the pods mount key (Secret) and certificate (ConfigMap) as one projected volume, restarting when the certificate changes. No ServiceAccount of the release has any right on the key Secret. Never replaces an existing Secret. New values: `unseal.kmip.csr.{enabled,certificate,keyType,subject}` and `opensslImage` (pinned by digest). Covered by unit tests, `hack/test-csr.sh`, a mutation per rule and the kind e2e (a rerun leaves the key, a certificate for another key is refused, OpenBao unseals with the signed certificate). No change for installs that do not set `csr.enabled`.
- `networkPolicy.egress.apiServer` (`mode: address | port`, `cidrs`, `ports`; no default, required when egress is on): the explicit choice of how the Kubernetes API is reached, replacing the fixed 443 and 6443 rule. The README and design notes say that an empty `kmipTo` allows the KMIP port to any destination.
- `backup.image` and `kmsPlugin.image` are pinned by digest.

### Changed

- `values.schema.json` is smaller: descriptions are one sentence each and the schema is not split into `$defs`.

## 0.1.0


### Before you upgrade

An empty credential reference is no longer accepted silently; the render fails and names the key. Each of these
installs needs one change, and the value shown keeps today's behaviour (the identity the platform gives the pod):

- `unseal.mode: gcpckms` with no `unseal.gcpckms.gcpServiceAccount` and no `unseal.gcpckms.credentialsSecretRef.name`: set `unseal.gcpckms.ambientIdentity: true`.
- `unseal.mode: awskms` with no `unseal.awskms.roleArn` and no `unseal.awskms.credentialsSecretRef.name`: set `unseal.awskms.ambientIdentity: true`.
- `unseal.mode: azurekeyvault` with no `unseal.azurekeyvault.clientId` and no `unseal.azurekeyvault.clientSecretRef.name`: set `unseal.azurekeyvault.ambientIdentity: true`.
- `backup.enabled: true` with no `backup.s3.credentialsSecretName` and no `backup.serviceAccountAnnotations`: set `backup.s3.ambientIdentity: true`.

Setting a workload identity value (`gcpServiceAccount`, `roleArn`, `clientId`, `backup.serviceAccountAnnotations`) or a credential Secret reference already counts as the explicit choice and needs nothing else. Installs that set one of them render exactly as before.

### Added

- `unseal.mode: kmip`: OpenBao's built-in KMIP seal (no plugin) for any KMIP 1.2+ key service with Encrypt/Decrypt. Required: `unseal.kmip.endpoint`, `kmsKeyId`, `clientSecretRef.name`; optional CA by `caSecretRef` or `caConfigMapRef`, `serverName`, `timeout`, `encryptAlg`, `tls12Ciphers`. The client certificate and key are only ever a referenced Secret mounted as files; rotation means restarting the pods (documented in `docs/design.md`). Proven by a real auto-unseal against a PyKMIP server in the kind e2e, including a negative control (server down: stays sealed; back: unseals).
- `unseal.mode: custom`: a generic seal. `unseal.custom.type`, `settings` (plain strings; credential-looking names and key material are refused), `secretFiles` (Secret key mounted as a file, the setting points at it), `secretEnv` (Secret key as an environment variable) and an optional `plugin` declared like the other modes. A type that has its own mode is refused so the typed rules cannot be bypassed.
- Mode `kmip`: the status Job reads only the client certificate file, writes `kmipClientCertNotAfter` and `kmipClientCertDaysLeft` into the status ConfigMap and fails (the Job only, never the servers) when fewer than `unseal.kmip.clientCertificate.warnDays` (default 30) days are left, naming the date. Covered by `hack/test-certcheck.sh` (5 days fails, 90 days passes) and by a certificate rotation in the e2e.
- `unseal.<gcpckms|awskms|azurekeyvault>.ambientIdentity` and `backup.s3.ambientIdentity` (default `false`): the explicit choice of the platform identity.
- `networkPolicy.egress` (`enabled`, `kmipTo`, `extra`; default off, so egress stays unrestricted as before): when on, server pods may reach DNS, peers, the Kubernetes API, the KMIP endpoint's port and the listed extras.
- `hack/mutation-proof.sh`, run by `hack/test.sh`: every new render-time rule is disabled one at a time and its unit tests must then fail.

- `transit.disableUpsert` (default `true`): the reconciler sets `disable_upsert` on the transit mount and reads it back, so `encrypt` never re-creates a deleted key. **Existing clusters:** the reconciler policy is written at init only, so rewrite it once before upgrading, otherwise the reconcile Job fails closed on `transit/config/keys` (and on `sys/mounts/<mount>` if you enable `kv`): `kubectl get cm <release>-ops -o jsonpath='{.data.policy-reconciler\.hcl}' | bao policy write reconciler -` (with an operator token). Or set `transit.disableUpsert: false` and leave `kv` off until then.
- `consumers[].policy.listKeys` (default `false`): adds `list` on `transit/keys` (key names only).
- `kv` (off by default) and `consumers[].policy.kv`: an opt-in KV v2 engine and exact-path grants (`create`/`read`/`update` on `data/<path>`, read of `metadata/<path>`; no globs, never delete or list).

- Third-party components are at their latest stable release, each pinned by version and digest: OpenBao 2.7.4 (was 2.7.3), the jobs' kubectl image alpine/k8s 1.37.4 (was 1.36.8), and, in the end-to-end gate, the kind node (Kubernetes 1.37.0, with the kind CLI pinned to v0.33.0 that publishes it) and cert-manager v1.22.0 (was v1.21.3).
### Added

- First version of the `openbao` platform chart: OpenBao 2.7.3 as the platform's own key service.
- Three-node raft HA on PVCs, PodDisruptionBudget, required anti-affinity, API TLS from a cert-manager
  Certificate (configurable issuer), no dev mode.
- Unseal profile chosen by `unseal.mode` (`gcpckms`, `awskms`, `azurekeyvault`, `pkcs11`, `shamir`, `transit`),
  each with its own closed block in `values.schema.json`. Credentials only by workload identity or by reference to
  an existing Secret; the chart creates no Secret at all.
- One-time init Job: recovery (auto-unseal) or unseal (shamir) shares are PGP encrypted by OpenBao to operator
  supplied public keys and published only as ciphertext in a ConfigMap. The root token never leaves the Job's memory
  and is revoked after the chart's own Kubernetes auth roles are created.
- Declarative transit keys (`ed25519`, `aes256-gcm96`, never exportable, optional auto rotation) and Kubernetes-auth
  consumers (`sign`, `verify`, `encrypt`, `decrypt` on listed keys), reconciled on every install and upgrade.
- `openbao-status` ConfigMap written by a CronJob; `helm test` conformance probe with a planted refused outsider.
- NetworkPolicy admitting only peers, the chart's own jobs and the consumers' namespaces; optional raft snapshots to
  an S3 bucket; optional KMS v2 plugin artifacts for controlled clusters.
- `openbao-ca` ConfigMap (the issuer CA, public) published into the release namespace and every consumer namespace.
- kind end-to-end gate (`hack/e2e.sh`, `.github/workflows/e2e.yaml`).
