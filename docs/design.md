# Design

## Scope

OpenBao is the platform's own key service: other platform components ask it to sign, verify, encrypt and decrypt
with keys that never leave it. The chart is the same on every host. What differs between hosts is how a restarted
node gets its root key back (the *seal*), and that is the single, typed `unseal` profile.

Not in scope: a secrets (KV) engine, human SSO, multi-cluster replication, dev mode.

## Threat model

| Asset | Threat | Control |
| --- | --- | --- |
| Transit key material | Read by a consumer or an operator | Keys are created with `exportable: false` (schema allows nothing else; the reconciler refuses an exportable key it finds). Consumer policies grant `update` on `sign`/`verify`/`encrypt`/`decrypt` and `read` of the key's public metadata only; never `export`, `delete`, `sudo`. |
| Root key (sealed storage) | Disk or PVC theft | Raft data is encrypted by the barrier; the barrier key is wrapped by the seal. A stolen PVC is useless without the seal (KMS/HSM/transit key, or the Shamir shares). |
| Recovery / unseal shares | Leak through Kubernetes or logs | `bao operator init` PGP-encrypts every share to a public key supplied as a value. Only ciphertext is written, to a ConfigMap. No Secret is rendered by the chart; scripts never echo, trace or store plaintext (tested). |
| Root token | Persisted, then stolen | With auto-unseal it exists only in a shell variable of the init Job, is used to create the chart's own auth roles, and is revoked on exit. With Shamir it is PGP-encrypted to the first key and the Job never sees it. |
| Cloud credentials | Created or stored by the chart, or silently inherited from the node | The chart creates none. Workload identity annotations on the ServiceAccount, or `*SecretRef` references to Secrets you manage. A provider mode (and the S3 backup) with neither is refused at render: using the identity the platform happens to give the pod needs its own explicit value (`ambientIdentity: true`). |
| Reconciler / status / backup identities | Privilege creep | One ServiceAccount and one OpenBao role each, 10-15 minute tokens, policies as narrow as the work: the reconciler cannot delete a key, cannot touch policies or roles that are not `consumer-*`, cannot enable auth methods, and has no Kubernetes permissions. |
| Network | Lateral reach to 8200/8201 | NetworkPolicy admits peers (8200, 8201), this chart's own jobs, and the namespaces of declared consumers and `networkPolicy.extraIngress` (8200 only). |
| Transport | Eavesdropping, impersonation | API TLS 1.2+ from a cert-manager certificate (auto-reloaded on rotation); peers join over it with the issuer CA. The raft cluster port 8201 is always mutually authenticated with certificates OpenBao generates itself. |
| Node loss | Availability | 3+ voters, required anti-affinity, `maxUnavailable: 1` PDB. |
| Sealed or lost seal key | Data unrecoverable | Documented: back up the seal key by the provider's means; take raft snapshots (below). Losing the seal key loses the data. |

Out of scope: a compromised cluster-admin (can read pod memory, exec into pods, replace the chart's Jobs) and a
compromised cloud IAM that can use the seal key. Both are the trust anchor of the host.

## Unseal profiles

| `unseal.mode` | Suits | Credentials | Needs |
| --- | --- | --- | --- |
| `gcpckms` | GKE, GCE | workload identity (`gcpServiceAccount`) or a Secret key with the credentials JSON | plugin (see below); the Google service account needs `cloudkms.cryptoKeyEncrypterDecrypter` and `cloudkms.cryptoKeys.get` on the key |
| `awskms` | EKS, EC2 | IRSA (`roleArn`) or a Secret with the access key pair | plugin; `kms:Encrypt`, `kms:Decrypt`, `kms:DescribeKey` |
| `azurekeyvault` | AKS, Azure VMs | workload identity (`clientId`) or a Secret key with the client secret | plugin; get/wrap/unwrap key permissions |
| `pkcs11` | On-prem or bare metal with an HSM | PIN from a Secret reference | plugin (or an HSM-enabled image), the HSM client library in the pod (`extraVolumes`), device access |
| `transit` | Anywhere a second, already-trusted OpenBao exists (a root of trust) | token from a Secret reference | the other OpenBao reachable over HTTPS; its token only needs encrypt/decrypt on one transit key |
| `kmip` | Any key service that speaks KMIP 1.2+ with Encrypt/Decrypt (HSMs, vendor and open source key managers) | client certificate and key from a Secret reference | the KMIP server reachable on its port (`networkPolicy.egress` if you restrict egress); an active AES (or RSA) key created on it beforehand. Built into OpenBao 2.7: no plugin |
| `custom` | Any seal type that has no typed block above | plain settings, Secret references mounted as files or env, optional plugin | what that seal needs; the chart only renders the stanza, mounts and env |
| `shamir` | Air-gapped, evaluation, or until a better root exists | none | a human to unseal every node after every restart; no automatic recovery from node loss |

Auto-unseal modes make a restarted node available on its own. `shamir` does not: treat it as the weakest profile.

**Seal plugins.** From OpenBao 2.7 the vendor seals (`gcpckms`, `awskms`, `azurekeyvault`, `pkcs11`) are no longer in the
standalone binary and are shipped as KMS plugins from `openbao-plugins`. The chart therefore requires, for those four
modes, either `plugin.image` (an OCI reference **pinned by digest**; OpenBao downloads and verifies it at start, which
needs egress to the registry) or `plugin.command` (a binary already in your own image). `transit`, `kmip` and `shamir` are
built in. The chart pins no plugin digest itself: pick a release of the plugin you trust and put its digest in values.

**KMIP.** `unseal.mode: kmip` renders OpenBao's built-in `seal "kmip"`. Evidence for the pinned image (`image.tag`
2.7.4): in the OpenBao source at tag `v2.7.4`, `internal/helper/kmsplugin/wrapper.go` registers three built-in wrappers
(`kmip`, `static`, `transit`) from `github.com/openbao/go-kms-wrapping/wrappers/kmip/v2` v2.2.0 (`go.mod`), and the
2.7.x documentation page for the kmip seal states "This mechanism is built into OpenBao and does not require an
external KMS provider plugin". The stanza keys the chart renders are the ones that wrapper reads from its config map
(`kms_key_id`, `endpoint`, `ca_cert`, `client_cert`, `client_key`, `server_name`, `timeout`, `encrypt_alg`, `tls12_ciphers`).
The mapping to values:

| Value | Stanza key | Notes |
| --- | --- | --- |
| `endpoint` | `endpoint` | `host:port`, required |
| `kmsKeyId` | `kms_key_id` | id of the **active** AES key (or RSA private key), required; OpenBao never creates key material |
| `clientSecretRef.{name,certKey,keyKey}` | `client_cert`, `client_key` | Secret mounted read-only as files under `/openbao/unseal/kmip/client/`; a `kubernetes.io/tls` Secret fits (defaults `tls.crt`, `tls.key`) |
| `caSecretRef.{name,key}` or `caConfigMapRef.{name,key}` | `ca_cert` | optional, not both; mounted under `/openbao/unseal/kmip/ca/` |
| `serverName` | `server_name` | optional |
| `timeout` | `timeout` | seconds, omitted when `0` (OpenBao's default is 10) |
| `encryptAlg` | `encrypt_alg` | `AES_GCM` (OpenBao's default), `RSA_OAEP_SHA256/384/512`; omitted when empty |
| `tls12Ciphers` | `tls12_ciphers` | comma separated; omitted when empty |

The KMIP server must support protocol 1.2, 1.3 or 1.4 and Encrypt/Decrypt. OpenBao documents only PyKMIP and OVHcloud's KMS
as tested; for PyKMIP only `AES_GCM` works and the TLS 1.2 cipher `TLS_RSA_WITH_AES_128_CBC_SHA256` must be allowed with
`tls12Ciphers` (the e2e gate does exactly this). The environment variables OpenBao also reads (`BAO_KMIP_*`) take
precedence over the stanza, so do not set them through `extraEnv` unless you mean to override the values.

*Client certificate rotation.* The chart renders no Secret and does not restart anything: the **operator** does. The
certificate and key files are handed to the KMIP client when the seal is configured, which happens when a pod starts
(and on every unseal after a restart), so treat a rotated certificate as picked up only by a restarted pod. Order:
(1) issue the new certificate and make the KMIP server trust it **before** removing trust in the old one;
(2) update the referenced Secret (cert-manager does this by itself on renewal; the kubelet refreshes the mounted files);
(3) restart the pods one at a time and let each unseal before the next: `kubectl rollout restart statefulset/<fullname>`
rolls them in order under the PodDisruptionBudget, and a controller that restarts workloads on Secret change (which you
run) also works. A pod restarted after the old certificate expired, or before the server trusts the new one, stays sealed;
that is why the old certificate must remain valid until the rollout has finished. The same restart applies to a changed
`kmsKeyId` (key rotation on the KMIP server: keep old key versions enabled, they still decrypt older data).

*Expiry visibility.* In mode `kmip` the status Job mounts only the certificate key of the client Secret (`certKey`, the private
key is not projected into that pod), writes `kmipClientCertNotAfter` and `kmipClientCertDaysLeft` into the status
ConfigMap, and then **fails the Job** when fewer than `unseal.kmip.clientCertificate.warnDays` (default 30) days are left,
with a message that names the expiry date. Before that it prints one JSON line, `"msg":"openbao client certificate"`, which the Alert `<fullname>-certificate` reads: level `WARN` from the same limit on. That failure shows as a failed Job and in the Job's logs; it never touches the
servers, and a healthy unsealed OpenBao keeps serving. An expired certificate matters at the next restart: a pod that
restarts cannot unseal, so renew and roll before the date. Rotation order, as above: replace the Secret (cert-manager does it
on renewal), then restart one pod at a time and check each unseals before the next; the old certificate must stay valid
until all pods have restarted. The e2e gate rotates the certificate and rolls the pods this way.

*Outage.* A restarted pod unseals only while the KMIP server is reachable and the key is active. Already unsealed pods keep
serving. Two cases, both ending by themselves once the key can be used again:

- *The server does not answer*: OpenBao asks it for the key's attributes while it starts and ends when it gets no answer. The
  kubelet starts it again with a growing pause (up to 5 minutes), so the pod can take that long to come back.
- *The server answers but does not decrypt* (for example a deactivated key: its state is not looked at during the start): the
  pod runs, sealed, and tries again every 5 seconds.

In both cases the pod is not Ready, so a rolling update stops there (see "Readiness").

*Requesting the client certificate inside the cluster (`unseal.kmip.csr`).* Some KMIP services issue the client certificate from a
certificate request you supply, so the private key can stay with you. Setting `unseal.kmip.csr.enabled` makes the chart do that in two
phases, so nobody has to create or see the key.

- *Phase 1* (`csr.enabled: true`, no `csr.certificate`): **only** a one-time Job, its ServiceAccount, Role, RoleBinding and an admission
  policy render; no OpenBao server and no other job. The Job has two containers sharing a memory backed volume (never a disk): an openssl
  container (digest pinned, `opensslImage`) creates the key (`csr.keyType`, default `ecdsa-p256`) and the request (`csr.subject`), then the
  kubectl container creates the Secret `unseal.kmip.clientSecretRef.name` holding the key only (under `keyKey`) and publishes the request in
  the ConfigMap `<that Secret's name>-csr` (key `request.csr`, plus `keyType` and `publicKeySha256`). The Secret name is the one source: the
  ConfigMap, the policy and the Job all derive from it. The key is never printed, logged or put in a value.
- The Job's Role may `create` Secrets and ConfigMaps and nothing on Secrets besides: no get, list, watch, update, patch or delete, so it cannot
  read the key back. Kubernetes RBAC cannot limit `create` to a name, so a `ValidatingAdmissionPolicy` (denying) matched to that
  ServiceAccount allows exactly one Secret name and one ConfigMap name in the release namespace.
- The Secret is created first and never replaced. If it already exists, a key may be in use: the Job changes nothing and, when the request
  ConfigMap exists, exits successfully. If the Secret exists but its request is missing, the Job fails and says how to start over, because
  the request cannot be rebuilt from the key without reading the Secret. To start over, be sure nothing uses that key, delete the Secret,
  and run phase 1 again.
- *The step in between* (outside the cluster): sign the request from the ConfigMap with the KMIP service
  (`kubectl get cm <name>-csr -o jsonpath='{.data.request\.csr}'`) and keep the returned certificate, which is public.
- *Phase 2* (`helm upgrade` with the certificate as a value, for example `--set-file unseal.kmip.csr.certificate=cert.pem`, together with the
  rest of the kmip values): the platform renders and a `pre-install,pre-upgrade` hook runs first. It refuses the release, with the reason in
  the hook's log, unless the value is a certificate (never a private key), was issued for the key behind the published request (the public
  keys are compared; the private key is not read) and has not expired. The hook has no ServiceAccount token and no rights at all. The
  certificate is public, so it never enters the Secret: the chart renders it into its own ConfigMap `<name>-cert`, and the server pods mount
  the key (from the Secret) and the certificate (from that ConfigMap) as one projected volume under the usual file names. A write to a Secret
  returns the whole object, so the right to patch the Secret would be the right to read the key; keeping the certificate out of it means no
  ServiceAccount of the release has any right on that Secret. A checksum of the certificate on the pod template restarts the pods when it
  changes, and the status Job reads the certificate from the ConfigMap. The request Job, its RBAC and its policy are removed by the same
  upgrade: nothing permanent remains for a one-time task. That `helm upgrade` is the only manual step inside the cluster.
- *Getting out when the request ConfigMap is lost* (the Secret exists, `<name>-csr` does not): the Job cannot rebuild the request from the key
  without reading the Secret, which it may not do, so it fails with that message. If nothing uses the key yet, delete the Secret `<name>` and
  run phase 1 again; if something does, restore the ConfigMap from a copy of the request you kept.
- *Renewal for the same key*: have the published request signed again, then `helm upgrade` with the new certificate; the checksum restarts the
  pods one at a time. Also possible after the expiry: a server that stayed closed opens with it.
- *Renewal with a new key*: the running release keeps its servers, so do not switch phase 1 on in it. Install a second throwaway release of the chart in
  the same namespace with `csr.enabled`, a **new** `clientSecretRef.name` and nothing else (phase 1 renders no server), sign its request,
  then `helm upgrade` the real release with the new name and certificate; the pods read the files at start, so roll them one at a time as
  in the rotation above. Then `helm uninstall` the throwaway release (the Secret and ConfigMap it created are not part of it).
- The check at phase 2 runs on every later upgrade too, so an expired certificate blocks upgrades until it is renewed; the status Job's
  `warnDays` warning is there to make that visible in time.

**Custom seals.** `unseal.mode: custom` renders `seal "<custom.type>" { ... }` from `custom.settings` (plain strings,
sorted), plus one line per `custom.secretFiles` entry (the setting points at the mounted file of that Secret key), exposes
`custom.secretEnv` entries as `secretKeyRef` environment variables, and declares the seal plugin like the other modes when
`custom.plugin.image` (digest pinned) or `custom.plugin.command` is set. The chart refuses: a missing type; a type that has
its own mode (so the typed rules cannot be bypassed); a setting whose name looks like a credential (secret, password,
credential, private, access key, api key, client key, or ending in `_token`, `_pin`, `_key`) or whose value contains a
private key or token; a setting given both literally and as a Secret file; an environment name the chart sets itself. A
credential-looking setting that is really a file path is expressed with `secretFiles`.

**Explicit identity.** A provider mode with an empty credential reference used to fall back silently to the identity the
platform gives the pod. It is now refused at render unless one of these is set: `gcpckms` `gcpServiceAccount` or
`credentialsSecretRef.name`; `awskms` `roleArn` or `credentialsSecretRef.name`; `azurekeyvault` `clientId` or
`clientSecretRef.name`; or, to choose the platform identity deliberately, `ambientIdentity: true` on that mode. The S3
backup follows the same rule through `backup.s3.credentialsSecretName`, `backup.s3.login`, `backup.serviceAccountAnnotations` or
`backup.s3.ambientIdentity: true`.

## What is hosting specific, and what is not

Hosting specific, all inside `unseal.*` and nothing else:

- the `seal` stanza and the plugin declaration in the rendered configuration;
- the workload-identity annotation on the server ServiceAccount (and the Azure pod label);
- the environment, volumes and mounts of file-shaped credentials, always by Secret reference.

Not hosting specific: raft HA, TLS, init, transit, Kubernetes auth, consumers, status, the probe, the NetworkPolicy,
backup. Moving a platform from one host to another means changing `unseal` and migrating the seal (see Upgrades).

## Why own templates and not the upstream chart as a dependency

The upstream `openbao` chart (0.30.8, OpenBao 2.7.3) is good, but a parent chart cannot remap its own values into a subchart's
values: values flow parent to child only under the child's name, or through `global`. The unseal profile has to drive,
at once, the seal stanza (a raw HCL string in the subchart), the server ServiceAccount annotations, the container
environment from Secret references, the credential volumes and mounts, and pod labels. In the upstream chart only the HCL
string passes through `tpl`; environment, volumes and annotations do not, so a typed `unseal` block in the parent could not
reach them. The alternative, asking the operator to repeat the same facts under `openbao.server.*`, is exactly the untyped,
per-host editing this chart exists to avoid. So the chart renders its own StatefulSet, Services and PDB, closely following
upstream's shape (service_registration labels, headless service with not-ready addresses, raft with `retry_join`).
Upstream's `openbao-snapshot-agent` image is reused for backup rather than rewritten.

## Readiness

Ready means open: the readiness probe asks `/v1/sys/health` with `sealedcode=503`. The rolling update of a StatefulSet waits for a
Ready pod before it takes the next one, and it does not look at the PodDisruptionBudget; so the probe alone decides whether an
update can go on past a server that did not open.

- *Not initialised counts as Ready* (`uninitcode=200`). The init Job is a post-install hook, and `helm install --wait` runs hooks
  only when all pods are Ready. The limit that follows: a server that lost its volume and has not joined yet is Ready too.
- *The startup and liveness probes accept a sealed server*: a restart does not open it.
- *A server that is not Ready must still be reached by its name*, by its peers, the init Job and the status Job. The internal Service
  has `publishNotReadyAddresses: true`.
- *PodDisruptionBudget*: a sealed server counts as down, so an open one is not evicted next to it. `unhealthyPodEvictionPolicy:
  AlwaysAllow` lets a sealed one be evicted at any time; otherwise a fully sealed store would hold up every node drain. (Kubernetes 1.30, the
  oldest version the chart supports, has the field on by default; it is stable since 1.31.)
- *Known limit*: if the key service is unreachable in a way that connections hang, and the leading server is restarted in that
  time, signing can pause for about two minutes; it resumes by itself. The server that takes over asks the key service once before it
  serves, and that connection attempt ends only with the operating system's own limit; `unseal.kmip.timeout` does not cover it.

## Initialisation and where every secret lives

One Job, `<release>-init` (post-install and post-upgrade hook, idempotent: an initialised cluster is left alone).
It has two containers sharing a memory-backed volume:

1. `init` (the OpenBao image) waits for `publisher` to confirm it can write the ConfigMap, then runs `bao operator init`
   against pod 0:
   - auto-unseal: `-recovery-shares N -recovery-threshold T -recovery-pgp-keys <public keys>`
   - shamir: `-key-shares N -key-threshold T -pgp-keys <public keys> -root-token-pgp-key <first key>`
2. `publisher` (a kubectl image with a shell) copies `init-output.json` into the ConfigMap `<release>-init-output`
   (never overwriting an earlier one; a timestamp is added instead).

| Item | Where it exists | Where it never exists |
| --- | --- | --- |
| Recovery or unseal shares, plaintext | Only in the heads of the share holders, after they decrypt | Any Secret, ConfigMap, log, file, env var, or this chart's process memory (encrypted by OpenBao itself inside `operator init`) |
| Recovery or unseal shares, PGP ciphertext | ConfigMap `<release>-init-output` (`init-output.json`), memory-backed `/out` of the Job | n/a: ciphertext |
| PGP public keys | ConfigMap `<release>-pgp` | n/a: public |
| PGP private keys | The holders' own keyrings | The cluster |
| Root token, auto-unseal | A shell variable of the `init` container, for the seconds of bootstrap; revoked on exit | Any file, Secret, ConfigMap, log, the publisher container |
| Root token, shamir | PGP ciphertext in `init-output.json`, encrypted to the first key | The Job's memory |
| Reconciler, status and snapshot tokens | A shell variable of each Job, 10-15 minute TTL, revoked on exit | Any file or Secret |
| Seal credentials | Workload identity, or the Secret **you** manage, read by the kubelet into an env var or file of the server pod | Rendered by this chart |
| Transit key material | OpenBao's barrier (encrypted raft data) | Anywhere outside OpenBao: keys are not exportable |

If the publisher cannot be confirmed able to write before init, init does not run, because losing the encrypted shares
after initialisation would be unrecoverable. If init succeeds but publishing then fails, the Job fails loudly and the
encrypted output is in the pod's memory volume until the pod is removed: fetch it with `kubectl cp` at once.

This is the cleanest documented route: `operator init` supports PGP-encrypted shares and a PGP-encrypted root token natively,
so no tool is added to the image and no plaintext share ever reaches Kubernetes. Holders decrypt with `gpg` and keep
the plaintext offline.

### Auto-unseal: how the reconciler gets a token without a persisted root token

The init Job holds the root token in a variable only long enough to: enable Kubernetes auth (the server uses its own
ServiceAccount, bound to `system:auth-delegator`, to review tokens), enable the transit mount, write three policies
(`reconciler`, `status`, `snapshot`) and create three Kubernetes-auth roles bound to the chart's ServiceAccounts
`<release>-reconciler`, `-status`, `-snapshot`. It then revokes the root token. Every later run logs in with its own
ServiceAccount token and receives a token with a 15-minute TTL under a narrow policy. If you ever need a root token,
the recovery shares can make one, but OpenBao 2.x disables the unauthenticated `sys/generate-root` endpoints by default (and
the authenticated `sys/generate-root-token` needs a token that already exists). So set `listener.unauthedGenerateRoot: true` for
the short time it takes (`helm upgrade`, restart the pods, `bao write -f sys/generate-root/attempt`, then `bao write
sys/generate-root/update key=<recovery part> nonce=<nonce>` with threshold parts), decode the answer yourself, use the
root token, revoke it, and set the value back to `false`. The `bao operator generate-root` command does NOT work here, not even
with `-decode`: it asks `sys/generate-root-token/...`, which the switch does not open and which answers `permission denied` without
a token. Use the raw paths above (`bao write`), and decode the `encoded_token` of the last answer: base64-decode it (padding
added if missing) and XOR it byte by byte with the `otp` of the first answer; the result is the root token. Hold the otp, the parts and the token in variables only; never print or store them. The recovery parts alone never give access without that switch.

The three policies are written at init only. If a later chart version needs a new path for one of them, that version's
changelog says so and gives the `bao policy write` command; the reconciler cannot rewrite its own policy by design.

### Shamir: the one manual step

Shamir shares are PGP ciphertext and nothing in the cluster can decrypt them, so a human completes the bootstrap:

1. `kubectl get cm <release>-init-output -o jsonpath='{.data.init-output\.json}'`; each holder decrypts their own
   entry of `unseal_keys_b64` (`base64 -d | gpg --decrypt`); the plaintext is the hex share and is passed to
   `bao operator unseal` as it is, with no further encoding (verified by the e2e gate).
2. At least `threshold` holders run `bao operator unseal` against **each** pod, the first pod (the one init ran on)
   first. A follower cannot join while the leader is sealed (it logs `Vault is sealed` and retries); once the leader
   is unsealed, the follower's `retry_join` is waiting for unseal keys, and supplying the shares to the follower
   completes its join and unseals it in one step. The e2e gate drives exactly this order.
3. The holder of the first key decrypts the root token (`root_token`), runs `bao login`, then creates the same objects the
   auto-unseal Job creates, using the policies already rendered in the `<release>-ops` ConfigMap:
   ```sh
   bao auth enable kubernetes
   bao write auth/kubernetes/config kubernetes_host=https://kubernetes.default.svc
   bao secrets enable -path=transit transit
   for p in reconciler status snapshot; do
     kubectl get cm <release>-ops -o jsonpath="{.data.policy-$p\.hcl}" | bao policy write $p -
     bao write auth/kubernetes/role/$p bound_service_account_names=<release>-$p \
       bound_service_account_namespaces=<namespace> token_policies=$p token_ttl=15m token_max_ttl=30m
   done
   bao token revoke -self
   ```
4. Nothing else is needed: the periodic reconcile CronJob (`reconcile.schedule`, every 10 minutes by default) now finds the cluster unsealed and bootstrapped and applies the keys and consumers. To apply at once, `kubectl create job --from=cronjob/<release>-reconcile`.

Until step 3 is done the reconcile Jobs report that the cluster is sealed or not bootstrapped and exits successfully,
so a Shamir install is never reported failed because a human has not acted yet. After every node restart the cluster is
sealed again until the shares are re-entered.

## Self-initialisation

`selfInit.enabled` is the alternative to the init Job above. OpenBao's own `initialize` stanza runs once at the first start of an
auto-unsealed store, with a root token that is never returned and is revoked afterwards. No recovery keys exist and nobody holds
a root token. The audit device is configured in the server config file (`audit "file" "stdout"`), not as an `initialize`
request: as a request it makes the first unseal fail.

Pod 0 alone carries the stanza (a separate config file chosen by the server command): with a parallel pod start each pod
otherwise initialised its own store. Pod 0 reads the peers' `bao status` first. It initialises only if every peer answered "not
initialised"; no answer is a reason to wait, never a decision. The wait ends early in two cases, and in both pod 0 starts without
the stanza, so neither can create a second store: one peer says that it holds a store, or the mark exists and pod 0's own volume has
data. Without them a restart of pod 0 while another server is down for long would wait for that server and leave the store without
quorum. A lasting mark (a ConfigMap written after the first success,
mounted optionally) turns "own volume empty and no peer holds a store" into a refusal, because that state is the loss of the
store, not a first install. The design takes the refusal over a silent second store: a second store would have a new signing
key and would make the first one's records unverifiable with the new key.

Kills during the first initialisation were measured. Whether a store that finds its own raft state, without a mark, was ever
initialised cannot decide whether it may be cleared: a store can be initialised and still incomplete (the stanza stopped part
way), and a complete one killed before its mark looks like a half-made one to every outside observer. So nothing is cleared
automatically. The last request of the stanza creates the role `mark`; the post-install Job signs in with it, which proves the stanza
ran to the end, and only then writes the mark and waits for the peers to become voters. An interrupted store is reported at
install time, in words, and its repair is documented in the README. The Job names the restore from a backup first and never advises
to delete volumes without the condition that nothing has ever been signed or stored with the store; with a mark it advises against it. An upgrade never passes unless the sign-in works or the operator has confirmed
a manual initialisation in the mark.

The administration role is the only standing way to act on the store. Its policy cannot sign and has no KV path, yet it can write
policies and bind roles, so in principle it can grant itself rights; the protection is the audit log and the access to its
ServiceAccount, which equals cluster administration. The trade-off against holders of recovery parts: no secret has to be kept
by people, and a broken Kubernetes sign-in is the case that needs a second door. With `selfInit.admin.jwt` the administration role also signs in with a
ServiceAccount token for its own audience, verified against the cluster's signing public key pinned in the store, independent of
`auth/kubernetes/config`. Without it the way out is a snapshot restore. Pinning means the key must be updated when the cluster changes its
signing key; the status ConfigMap says when they differ.

## Declarative keys and consumers

`transit.keys[]`: `{name, type, exportable: false, rotationPeriod}`. `ed25519` signs and verifies, `aes256-gcm96`
encrypts and decrypts; the render fails if a consumer asks for an operation the key type cannot do. `rotationPeriod`
is whole hours (`720h`) or `0`. The reconciler creates missing keys, sets auto-rotation, refuses to change a key's type
or to touch an exportable key, and never deletes a key (a key removed from values is reported by status and left in place;
deletion is a deliberate manual act because it destroys data).

`consumers[]`: `{name, serviceAccount, namespace, policy: {operations, keys}}`. Each consumer becomes policy
`consumer-<name>` and a Kubernetes-auth role `consumer-<name>` bound to exactly that ServiceAccount in that namespace
(15-minute tokens). Default: none. With `reconcile.prune: true` a consumer removed from values has its role and policy
removed on the next upgrade.

Optional consumer grants, both off by default and both exact:

- `policy.listKeys: true` adds `list` on `transit/keys` (key names only, no read of any key). Some clients list keys in
  their startup health check.
- `policy.kv: [{path, capabilities}]` grants `<mount>/data/<path>` with the listed capabilities (a subset of `create`,
  `read`, `update`; never `delete` or `list`) and `read` of `<mount>/metadata/<path>`. `path` is exact and relative to the
  mount: the schema refuses `*`, `+`, `..`, a leading or trailing `/` and anything outside `[A-Za-z0-9_.-]`. It needs
  `kv.enabled: true`, which makes the reconciler enable a KV v2 engine at `kv.mount` (default `secret`); it refuses to
  adopt an existing mount that is not KV v2, and never changes or deletes one. The reconciler's own policy gains
  `sys/mounts/<kv.mount>` only while `kv.enabled` is true.

`transit.disableUpsert` (default `true`): the reconciler writes `disable_upsert` on `transit/config/keys` on every run and
reads it back. OpenBao's `encrypt` creates a missing key when the token may `create` on the path; with upsert off, a key
that was deleted stays deleted even under a mis-scoped token. The chart's own key creation uses `transit/keys/<name>`,
which is not an upsert. Setting it to `false` is written back too, so the flag always matches the values.

Example (see `examples/audit-checkpoint-signer.yaml`): the two consumers of the chart krateo-audit-worm. One signs with the
`ecdsa-p256` key `audit-checkpoint` and writes one record in the KV engine, the other reads both. The key has no automatic rotation,
because each new version's public key must be pinned by hand.

Consumers authenticate with their ServiceAccount token at `auth/kubernetes/login` role `consumer-<name>` over
`https://<release>-active.<namespace>.svc:8200`, and need the issuer's CA.

### CA distribution

No trust-manager is assumed. The hook Job `<release>-ca` (after init, before the reconciler) copies the issuer's `ca.crt` (public)
from the TLS secret into a ConfigMap named `openbao-ca` (`ca.configMapName`) in the release namespace and in **every
consumer namespace listed in `consumers[]`** (the namespaces must already exist). For each target namespace the chart renders a
Role that can only create ConfigMaps there and change the one named ConfigMap; the Job reads the CA from a volume of the TLS secret
limited to the `ca.crt` item and has no Secret permission. Consumers mount it:

```yaml
volumes: [{name: openbao-ca, configMap: {name: openbao-ca}}]
# container: volumeMounts: [{name: openbao-ca, mountPath: /etc/openbao-ca}]   env: BAO_CACERT=/etc/openbao-ca/ca.crt
```

The Job runs on install and upgrade only, so after a CA rotation run `helm upgrade` (or re-create the Job) to republish.

## Status

The CronJob `<release>-status` (every 5 minutes by default) writes the ConfigMap `openbao-status` (`status.configMapName`):

| Key | Meaning |
| --- | --- |
| `unsealMode` | the chosen mode |
| `sealed` | `true` if any pod is sealed or unreachable; `unknown` if the job could not ask |
| `sealedPods`, `unreachablePods` | counts; `unknown` if the job could not ask |
| `raftPeers` | members of the raft configuration (needs the `status` role; `unknown` before bootstrap) |
| `transitKeys` | comma-separated key names |
| `kmipClientCertNotAfter`, `kmipClientCertDaysLeft` | mode `kmip` only: when the client certificate expires and whole days left (`-1` expired, `unknown` unreadable), read from the certificate file only |
| `lastBackup` | only with `backup.enabled`: UTC time of the last successful backup, `never`, or `unknown` if it could not be read |
| `kmsPluginReady` | `disabled`; `unmanaged` for static pods (not observable from here); `true`/`false` for the DaemonSet |
| `updatedAt` | UTC timestamp |

## Conformance probe

`helm test <release>` runs two pods:

- `conformance-consumer`, whose ServiceAccount is the probe consumer: logs in, signs a message with the probe key,
  verifies it (`valid: true`), verifies a tampered message (`valid: false`), is refused when signing with a key outside
  its policy, and is refused access to `sys/` paths;
- `conformance-outsider`, a ServiceAccount that is not a consumer, the planted control: it **must be refused** at login.
  If it obtains a token the test fails.

The probe key (`conformance-probe`, ed25519) and consumer exist only while `conformanceProbe.enabled` is true.

## KMS plugin for apiserver Secret encryption (optional, controlled clusters only)

> **Vault-targeted third-party plugin; OpenBao compatibility unverified. This feature is NOT part of the conformance
> claim of this chart until it has been verified against OpenBao.** The e2e gate does not exercise it and the
> conformance probe does not cover it. What the chart renders for it is documentation-grade artifacts, off by default.

`kmsPlugin.enabled` (default `false`) renders, in ConfigMap `<release>-kms-plugin`, an `EncryptionConfiguration`
(`kms` provider `apiVersion: v2`, unix socket endpoint) and a static pod manifest for the plugin, creates the transit key
`kms-apiserver` (aes256-gcm96) and the policy `consumer-kms-apiserver` (encrypt, decrypt, read key). With
`kmsPlugin.daemonSet.enabled` it also renders a DaemonSet on control-plane nodes (AppRole credentials from a Secret you
manage).

- **Plugin**: [`FalcoSuessgott/vault-kubernetes-kms`](https://github.com/FalcoSuessgott/vault-kubernetes-kms) (MIT, KMS v1 and v2, releases
  up to v1.4.0, recent commits). It is written for HashiCorp Vault. I found no maintained plugin written for
  OpenBao; OpenBao's transit and auth API are Vault-compatible, but compatibility of this plugin with OpenBao is not
  stated by its project and has not been exercised here. Treat it as **documentation plus artifacts to test**, not a
  tested path. Nothing was hand-rolled.
- **Where it applies**: only where you configure the kube-apiserver (kubeadm, k3s, RKE2, Talos, bare metal): you add
  `--encryption-provider-config=<file>` and the plugin's socket directory to the apiserver, and run the plugin as a
  static pod on every control-plane node so it is up before the apiserver. A static pod cannot reference a Secret, so the
  secret-free path is certificate auth with the kubelet's client certificate: enable OpenBao's `cert` auth, register a
  role (`kmsPlugin.certRole`) that trusts the cluster CA and maps to policy `consumer-kms-apiserver`, and place OpenBao's CA at
  `kmsPlugin.caCertPath` on each node. Those two steps need a privileged token and are done by you, once.
- **Never in the same cluster it protects**: if OpenBao runs in the cluster whose Secrets it encrypts, the apiserver
  needs OpenBao to read the Secrets OpenBao needs to start. Run this chart in a separate management cluster and point
  `kmsPlugin.openbaoAddress` at it.
- **Managed control planes (GKE, EKS, AKS)**: unavailable. You cannot add an apiserver flag, a static pod or a
  host socket there. The provider's own KMS integration (envelope encryption of etcd with a key in the provider's KMS)
  is the supported route and is the documented gap: this chart does not cover it.
- Back up the `kms-apiserver` key's availability like the seal key: losing it makes encrypted Secrets unreadable.

## NetworkPolicy

`networkPolicy.enabled` (default `true`) selects the server pods and admits ingress only from: server pods (8200, 8201);
this chart's own job pods in the release namespace (8200); the namespaces of declared consumers (or only the pods matching `consumers[].podLabels`, when every consumer of that namespace sets them; an `extraIngress` entry for the same namespace admits the whole namespace again) and of
`networkPolicy.extraIngress[].namespace` (8200); and `extraIngress[].cidr` blocks (8200). Egress is not restricted unless
`networkPolicy.egress.enabled` is `true`; then the server pods may reach DNS, their peers (8200, 8201), the Kubernetes API
(as you choose in `egress.apiServer`, below), the KMIP endpoint's port in mode `kmip` (taken from `unseal.kmip.endpoint`,
towards `egress.kmipTo` cidrs or namespaces) and whatever `egress.extra` lists (`{cidr|namespace, ports}`: a transit
seal address, a plugin registry, a network HSM). Turning egress on is a restriction you own: list every destination your
seal and plugins need.

The Kubernetes API rule has no default; egress on without `egress.apiServer.mode` fails the render and names the key.
`mode: address` takes `cidrs` (the API server addresses, required) on `ports` (443 when empty). `mode: port` takes `ports`
(required, 443 refused, `cidrs` must be empty) and is for clusters where the API server address is on every node, so an
`ipBlock` never selects it (measured on Cilium); a rule by port alone opens those ports to every destination, which is
why 443 is refused there. Two other rules open ports to every destination and are worth knowing: an empty `kmipTo` allows
the KMIP port to any destination (give it cidrs or namespaces to narrow it), and an `extra` entry with neither `cidr` nor
`namespace` does the same for its ports, so port 443 is refused in such an entry (give it a destination). It needs a CNI that enforces NetworkPolicy; on one that does not, the policy is silently inert.

## Backup

`backup.enabled` (default `false`) runs a CronJob using the upstream `openbao-snapshot-agent` image: it logs in with Kubernetes auth
(role `snapshot`, created at init, read-only on `sys/storage/raft/snapshot`), takes a raft snapshot, uploads it to
the S3-compatible bucket in `backup.s3.*`, and expires old snapshots after `backup.s3.expireDays`. `backup.s3.region` is the region the requests are signed for; without it the client asks the store, and a store that checks the region strictly or does not answer refuses the upload. S3 credentials come
from `backup.s3.login` (copied from a Secret of another namespace, below), from `backup.s3.credentialsSecretName` (an existing Secret with `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`) or from
workload identity through `backup.serviceAccountAnnotations`. A snapshot holds encrypted data: restoring it needs the same
seal key, so back the seal key up by the provider's means too. Test a restore before relying on it.

`backup.s3.login` renders a ServiceAccount, a namespaced SecretStore and an ExternalSecret, and no Role: a right in another namespace is for its
owner to give. `deletionPolicy: Retain` keeps a login that works when its source is unreadable. The objects are part of the first phase of
`unseal.kmip.csr`, because `backup.s3.requireLogin` checks in a hook, before the release's own objects. That Job mounts the Secret and the
mark of an initialised store as optional volumes, so it needs no right at all. The mark decides: a new store waits for the login, an
initialised one never does.

The status job reports when the last backup succeeded, from the CronJob's own `status.lastSuccessfulTime`: a container with kubectl
reads it before the one that prints the line, because the OpenBao image has no kubectl. Its Role names that one CronJob (`get`,
by name). Every answer that is not a time of that CronJob is `unknown`, and the Alert treats `unknown` like a backup that
is too old. With `never` it goes by the age of the CronJob, so a new installation raises nothing before its first backup is overdue. The state of the servers in the same line does not depend on it. The reclaim policy of the volumes is not reported: reading it needs a
cluster-wide right on PersistentVolumes, too much for this job.

The Alerts are plain conditions on one status line and contain no query: an alert provider may accept only that from an Alert outside its own
namespace, and the rows an Alert shows are then the lines it is about. "Two runs in a row" is therefore two windows of 5 minutes in a row, each
with a bad line, and "no line" is one empty window. This holds only while the job runs every 5 minutes, so the chart refuses another
`status.schedule`, and a switched-off status job, as long as `alerts.enabled` is true.

`storage.protectFromDeletion` is an admission policy and not a finalizer or an RBAC rule: it holds for every caller, also for
the one who may do everything in the namespace, and it does not leave objects that hang in deletion. Names are
compared exactly and the policy matches the release namespace by the label Kubernetes sets itself. Its name, like that of every object other releases
can meet, holds namespace, release and a hash of both. A shared name would not stop a second store: helm refuses an object of another release only
without `--take-ownership`, and a controller that installs with it lets the two releases take the rule from each other, each time leaving one store without it.

**An older version of a backup.** In a bucket that keeps versions, a backup that was overwritten can be fetched by whoever may read versions (often
only the bucket's owner): find it with `aws s3api list-object-versions --bucket <bucket> --prefix <path>`, then
`aws s3api get-object --bucket <bucket> --key <key> --version-id <id> s.snap`, and restore that file as below.

**Putting a snapshot file into a pod.** Copy it with `kubectl cp`, compare it on both sides, and only then restore, on the
**active** pod (a standby answers `307 Temporary Redirect` and nothing is restored):

```sh
pod=$(kubectl get pod -n <ns> -l openbao-active=true -o name | sed 's#pod/##')
kubectl cp -n <ns> -c openbao s.snap "${pod}:/tmp/s.snap"
sha256sum s.snap; kubectl exec -n <ns> $pod -c openbao -- sha256sum /tmp/s.snap   # the two must be equal
read -rs BAO_TOKEN   # paste the token: it is not shown and does not end up in the shell history
printf '%s\n' "$BAO_TOKEN" | kubectl exec -i -n <ns> $pod -c openbao -- sh -c \
  'read -r BAO_TOKEN && export BAO_TOKEN && bao operator raft snapshot restore -force /tmp/s.snap'
unset BAO_TOKEN
kubectl exec -n <ns> $pod -c openbao -- rm /tmp/s.snap
```

**The restore is not done until the store is open.** The restore command exits 0 also when the store then stays sealed, so
wait and require every pod to be open. This ends with an error if one is not:

```sh
sleep 60
( for i in 0 1 2; do kubectl exec -n <ns> <release>-$i -c openbao -- bao status >/dev/null ||
    { echo "<release>-$i is not open: the restore did NOT succeed" >&2; exit 1; }; done )
```

Then read a value you know, with a token that may read it.

Do not pipe the file in with `kubectl exec -i ... -- sh -c 'cat > /tmp/s.snap' < s.snap`: with kubectl 1.37 this was seen to
cut the file short and still exit 0 (3 of 30 copies of a 115 KiB file, 30 of 30 of a 3 MB file). The restore of such a file fails with
`failed to read snapshot file ... unexpected EOF`.

**A restored store keeps needing the seal key of the store the snapshot came from**, also when the release it is restored into
uses another key: at the restore, and at every later start of its pods. Keep that key, and the right of the release's client
to use it, for as long as the restored store lives. Measured with a KMIP key service (a test server), three restores each into
a fresh store that uses another key:

| The source's key | Result |
|---|---|
| usable by the client | the restore works; a stored value and signatures of the old key check out, also after restarting the pods |
| usable at the restore, right withdrawn afterwards | sealed at the next restart of the pods |
| right withdrawn before the restore | the store is sealed after the restore; with the right given back and the pods restarted it opens, data complete (tried once) |
| destroyed | the store is sealed after the restore and does not open |

**The restore command does not tell:** it exits 0 and prints nothing, and seconds later every pod is `initialized: true,
sealed: true`. The reason is in the server log, here with the source's key (object `3`, while the release is configured with
`4`) destroyed:

```
failed to unseal core: error="fetching stored unseal keys failed: failed to decrypt keys from storage: error decrypting
data encryption key: Operation failed (status=\"OperationFailed\", reason=\"ItemNotFound\") Could not locate object: 3"
```

So check `bao status` on every pod after a restore. Whether the stored data can be re-wrapped with the new release's key was
not tested: do not plan on it.

Restoring into a release in another namespace: the restored data carries the Kubernetes-auth roles of the source release, which
are bound to the source namespace. The `reconcile` and `status` Jobs of the new release then fail to log in and the Job log says
`cannot log in as the reconciler (is the cluster initialised, unsealed and bootstrapped?)`; logging in by hand answers
`403 ... namespace not authorized`. Restore into a namespace of the same name as the source.

## Upgrades

- `helm upgrade` rolls the StatefulSet one pod at a time (`RollingUpdate`) and goes on only when the restarted server is open (see
  "Readiness"). Take a raft snapshot first, and check that the seal's key service answers and that `bao status` says `Sealed  false`
  on every server.
- **Changed in 0.3.0:** a sealed server is not Ready any more. With `unseal.mode: shamir` open each server by hand before the next one
  can restart; `helm upgrade --wait` waits for it. The upgrade from an earlier release already behaves like this, because the restarted
  server carries the new check.
- **Way back** (`helm rollback`): the store and its keys are not touched. A rollback that is started while an update stands still
  restarts only the servers that were already updated, also the one that does not open: no pod has to be deleted by hand, because the
  StatefulSet has `podManagementPolicy: Parallel`. Releases up to 0.2.1 call a sealed server Ready: before you go back to one of
  them, check that the key service answers, because their update goes on past a sealed server.
- The init Job re-runs and exits at once on an initialised cluster; the reconcile Job re-applies the declared state.
- Changing the OpenBao image minor version: read OpenBao's upgrade notes; standbys restart before the active node.
- Changing `unseal.mode` (seal migration) is not a values-only change: OpenBao needs the old seal marked `disabled = true`
  next to the new one for one start, then the recovery shares. This chart does not automate it.
- Cert-manager rotates the API certificate; the listener reloads it without a restart (`tls_auto_reload`).
- `replicas` can grow in odd steps (3, 5, 7); shrinking needs `bao operator raft remove-peer` first.

## The e2e gate

`hack/e2e.sh` (run by `.github/workflows/e2e.yaml` on a 3-worker kind cluster) is the real gate. It generates throwaway
PGP keys, then: (A) installs the `shamir` mode, decrypts the shares in-test, unseals, runs the documented bootstrap, reconciles and
runs `helm test`; (B) installs a second release in `transit` mode sealed by A's transit engine, deletes all three pods and requires
them to return unsealed with no human, runs `helm test` and checks `openbao-status`; (C) scans every Secret of the three namespaces for
shares and tokens, proving the detector on a planted Secret first; (D) checks the init-output ConfigMaps hold only PGP ciphertext
that opens only with the test private keys; (K) installs a third release in `kmip` mode against a PyKMIP server run in the cluster with certificates issued by the test CA
(test-only; PyKMIP and its interpreter image are pinned in the script, never in the chart), creates the wrapping key on it,
requires init and auto-unseal, runs the `helm test` sign and verify round trip, deletes all pods and requires them to unseal,
then takes the KMIP server down and requires that no pod unseals for 90 seconds, and requires that they unseal once it is back;
(L) requests the client certificate in the cluster (`unseal.kmip.csr`) and unseals through the same KMIP server with it: phase 1 installs
only the request Job (no server), the Secret holds the key only, a rerun leaves it untouched, impersonation proves the RBAC and the
admission policy, the test CA signs the request, a certificate for another key is refused before anything is installed, phase 2 installs
the platform and all pods unseal, the request objects are gone, no ServiceAccount of the release may read or change the Secret
(SubjectAccessReviews), and a second valid certificate for the same key restarts the pods, which unseal again;
(E) checks the CA ConfigMap in the consumer namespace. A second script, `hack/e2e-rollout.sh`, runs on a cluster of its own: the update
from the previous release and the way back, `selfInit` together with `unseal.kmip.csr`, and rolling restarts while the key service
refuses the key, while it is away, and in mode `shamir`, and pod 0 while another server is gone: a restart, a restart with an empty volume, and the first installation. The first script is what settles the PGP file
format accepted by `-pgp-keys` and that the kubectl image has a shell.

Until that gate has run green once, treat the chart as unproven on a cluster. Still outside it: the cloud seals
(`gcpckms`, `awskms`, `azurekeyvault`, `pkcs11`, which need real KMS/HSM access and the `openbao-plugins` images) and the KMS plugin.
The steps `backup`, `stopped`, `retained` and `phaseone` of the second script (backup to a test S3 server, a backup that stops, kept volumes, back to the
first phase of the certificate request) run only on request: `STEPS="selfinit phaseone backup stopped retained" hack/e2e-rollout.sh`. They need docker for the Alert check.
