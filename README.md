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

## Values at a glance

| Block | Purpose |
| --- | --- |
| `replicas` | 3, 5 or 7 raft voters |
| `tls.certManager` | issuer, duration, extra DNS names |
| `unseal.mode` + `unseal.<mode>` | the hosting profile (closed schema per mode) |
| `init` | shares, threshold, PGP public keys |
| `transit.keys[]` | `{name, type: ed25519 \| aes256-gcm96, exportable: false, rotationPeriod}` |
| `transit.disableUpsert` | default `true`: `encrypt` never creates a missing key (a deleted key stays deleted even under a token that holds `create`) |
| `kv` | opt-in KV v2 engine (`enabled`, `mount`, default `secret`) for consumers' exact-path secrets |
| `consumers[]` | `{name, serviceAccount, namespace, policy: {operations: [sign\|verify\|encrypt\|decrypt], keys: [...], listKeys: false, kv: [{path, capabilities: [create\|read\|update]}]}}`; `listKeys` adds `list` on `transit/keys` (names only); `kv` paths are exact (no `*`, `+`, `..`), grant `data/<path>` plus read-only `metadata/<path>`, never delete or list |
| `status` | the `openbao-status` ConfigMap CronJob |
| `conformanceProbe` | the `helm test` probe |
| `networkPolicy` | ingress to 8200/8201; opt-in egress (`egress.enabled`, `egress.apiServer` (required with egress: `mode` address or port), `kmipTo`, `extra`) |
| `backup` | raft snapshots to an S3 bucket (off by default) |
| `kmsPlugin` | apiserver Secret encryption artifacts (off by default, controlled clusters only) |

`values.schema.json` is closed (`additionalProperties: false`): an unknown or misspelt key is refused.

## For a platform installer: the fields to declare for `unseal.mode: kmip`

| Path | Type | Required | Note |
| --- | --- | --- | --- |
| `tls.certManager.issuerRef.name` | string | yes | cert-manager issuer for the API certificate |
| `init.pgpPublicKeys` | list of base64 strings | yes | exactly `init.shares` (default 5) keys |
| `unseal.mode` | `kmip` | yes | |
| `unseal.kmip.endpoint` | string `host:port` | yes | the KMIP server |
| `unseal.kmip.kmsKeyId` | string | yes | id of the active wrapping key on the KMIP server |
| `unseal.kmip.clientSecretRef.name` | string | yes | Secret with `tls.crt` and `tls.key` (see below for how it is created) |
| `unseal.kmip.caSecretRef` or `caConfigMapRef` | `{name, key}` | no | CA of the server certificate; not both |
| `unseal.kmip.csr.enabled` | bool | no | create the client key in the cluster (two phases) |
| `unseal.kmip.csr.certificate` | PEM string | phase 2 | the signed, public certificate |
| `unseal.kmip.clientCertificate.warnDays` | int | no | default 30 |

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
   with that upgrade. A new certificate for the same key: `helm upgrade` with it again; the pods restart.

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

The admission policy is named `<fullname>-<namespace>-kmip-csr`; a name over 63 characters is refused at render time.

The Job's ServiceAccount may create Secrets and ConfigMaps but has no get, list or watch on Secrets, and a `ValidatingAdmissionPolicy`
limits it to exactly that one Secret name and one ConfigMap name (RBAC cannot restrict `create` to a name). The cluster must serve
`admissionregistration.k8s.io/v1` ValidatingAdmissionPolicy (Kubernetes 1.30 or later, as the chart requires). Renewal and details:
[docs/design.md](docs/design.md).

## Test

```sh
helm plugin install https://github.com/helm-unittest/helm-unittest --version v1.2.1
hack/e2e.sh         # kind end-to-end (CI: .github/workflows/e2e.yaml); needs docker/kind, run by CI
hack/test.sh        # lint + render every unseal mode + no-key-material grep + helm-unittest; no cluster needed
```

`helm test <release>` runs the conformance probe against a live release.

## Release

Chart version is stamped from a bare-semver tag (`Chart.yaml` carries the `CHART_VERSION` placeholder).
