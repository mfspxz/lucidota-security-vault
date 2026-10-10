# vault (sec-002) — organelle mapping decisions

Decomposition reviewed 2026-10-10 under the corrected doctrine
(decompose ACTUAL capabilities; map-or-design per unit, justified).

## Capability units found (from src/lib.rs, 331 lines)

| Unit | Source | Organelle op(s) | Decision |
|---|---|---|---|
| In-memory secret store: insert/replace (zeroize old on replace), remove (zeroize on drop), contains, secret_names | `Vault` (lib.rs) | `insert`, `remove`, `contains`, `names` | **Bespoke** (`va`). Justification: the security contract — zeroize-on-drop, values never escaping except inside a caller closure, audit-without-values — is the inverse of a generic KV store's contract. `ref-kv-store` offers put/get/delete/list of opaque values with no zeroization, no audit, no redaction; adopting it would silently drop the crate's entire security invariant. The op set deliberately does NOT include a `get` — there is no value-returning read path, by design. |
| Closure-scoped secret access + audit trail (`with_secret`, `audit_log`) | `Vault::with_secret`, `Vault::audit_log` | `audit` only | **Deliberate partial exposure.** `with_secret(name, f)` cannot cross the organelle boundary: the closure is code, not data, and any op offering "run arbitrary computation against the secret" would recreate the escape hatch the crate was built to eliminate. The organelle therefore exposes a FIXED op menu; secret use is confined to the caller's vault, not this organelle. The audit trail (`audit` op) is exposed because it records names/caller/timestamp — never values. |
| Text redaction of registered secret values | `Redactor` (lib.rs) | `redact` | **Bespoke** (`va`). Justification: `ref-text-transform` does generic text operations; redaction here needs caller-supplied secret VALUES handled with call-scoped zeroization and `[REDACTED:name]` labeling — a security operation, not a generic transform. Values arrive per-call in the input, are used once in-memory, then dropped; they are never persisted. |
| Strict env-file loader (refuses group/other-readable files) | `load_env_file` (lib.rs) | `load_env` | **Bespoke** (`va`). Justification: the capability is the 0600 ENFORCEMENT, not file reading. No ref organelle models permission-gated secret ingestion. Exposed as a Write op (it inserts secrets into vault state) under the `vault.write` capability, fs read-only per-call path. |

## Why one organelle, not three

`insert`/`remove`/`contains`/`names`/`audit`/`load_env` all operate on one
indivisible piece of state: the in-memory `Vault`. Splitting the redactor
into its own organelle would add a second state cell for no boundary gain —
`redact` is stateless per call (values are caller-supplied, used once).
One organelle (`va`), seven ops; Write ops gated by `vault.write`, ReadOnly
ops open. The decomposition follows the code's actual state seam.

## Reference-organelle check (all 12 considered, none adopted)

- `ref-kv-store`: put/get/delete/list of opaque values. The vault is
  KV-shaped but its contract (zeroize-on-drop, no value-returning read,
  audit-without-values) is incompatible — adopting it would lose the
  security invariant. Bespoke.
- `ref-text-transform`: generic text ops. `redact` is a security op over
  caller-supplied secret values with call-scoped zeroization. Bespoke.
- `ref-file-cas`, `ref-hash-seal`: no overlap (no content addressing, no sealing).
- `ref-json-validate`, `ref-ledger-append`, `ref-notify`, `ref-time-oracle`,
  `ref-geo-point`, `ref-http-fetch`, `ref-scrape-extract`, `ref-model-call`:
  no overlap.
- Verdict: genuinely bespoke. Nothing reinvented that already existed.

## Security notes (capability names only — no key material, no KDF details)

- No secret VALUE ever appears in an output, a receipt, or the manifest.
  Receipts carry input/output hashes only.
- `redact` input carries caller-supplied values; they are call-scoped and
  zeroized after the call. The organelle never persists them.
- `load_env` enforces the 0600 rule at the same layer as the library —
  the organelle does not weaken the crate's permission check.

## Execution facts

- Write ops (`insert`, `remove`, `load_env`) require capability `vault.write`
  (fail-closed: denied at the host boundary without it). ReadOnly ops need none.
- Valence Candidate: stateful in-memory store (standard maps stateful → Candidate).
- fs: read-only, per-call path for `load_env` only. No network. No env reads.
- Envelope: 1 cpu / 128 MB / 30 s wall-time.
- Kill semantics: suspend = LOCK — zeroize all secret values, keep names +
  audit metadata (the anti-checkpoint IS the checkpoint: secrets are never
  written to disk); kill = zeroize everything, host emits final receipt.
- Receipts: content-addressed sha256, chained; `verify_chain` green in tests.
