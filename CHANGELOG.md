# Changelog

## Unreleased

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
