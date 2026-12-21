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
| `networkPolicy` | ingress to 8200/8201; opt-in egress (`egress.enabled`, `kmipTo`, `extra`) |
| `backup` | raft snapshots to an S3 bucket (off by default) |
| `kmsPlugin` | apiserver Secret encryption artifacts (off by default, controlled clusters only) |

`values.schema.json` is closed (`additionalProperties: false`): an unknown or misspelt key is refused.

## Test

```sh
helm plugin install https://github.com/helm-unittest/helm-unittest --version v1.2.1
hack/e2e.sh         # kind end-to-end (CI: .github/workflows/e2e.yaml); needs docker/kind, run by CI
hack/test.sh        # lint + render every unseal mode + no-key-material grep + helm-unittest; no cluster needed
```

`helm test <release>` runs the conformance probe against a live release.

## Release

Chart version is stamped from a bare-semver tag (`Chart.yaml` carries the `CHART_VERSION` placeholder).
