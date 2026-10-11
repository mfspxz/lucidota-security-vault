# AUDIT-APPLICATION — vault (sec-002)

**Date:** 2026-10-10. **Pass:** brutal-audit rollout, slice 5/8 (security cluster).
**Auditor:** subagent 5c868238 (report to parent orchestrator).
Applies RIGOR-AUDIT.md findings R-1..R-12 to this repo.

## R-1 (instance-only fix claims; one book)
N/A — no fix-verification claims exist in this repo. No `fix-verification`
entries, no PROVEN/FIXED claims filed. If a future fix lands, it must carry
`class_scope: instance-only` until a dedicated re-attack signs off, per
TEST-POLICY.md.

## R-2 (honest bounds)
**Applied.** Wrote `BOUNDS.md`: catches (zeroization, no value-read path,
redacted Debug, 0600 env enforcement) vs documented residuals (F-RT1 split
secrets, no mlock, same-UID ptrace, cold boot, caller-closure misuse).
Hardening past the bound is frozen.

## R-3 (out-of-band head)
N/A — this repo maintains no hash-chained log. Marker written to
`~/workspace/dogfood/audit/oob-heads/vault.json` documenting N/A with reason.

## R-4 (backlog triage)
**Applied.** Standing findings: F-RT1 (Medium) — dispositioned **WONT-FIX
with fixed complexity budget** (recorded in REDTEAM-REPORT.md and below).
No other standing findings. Backlog is empty after this triage.

## R-5 (signature games best-effort)
**Applied.** `Redactor` declared a best-effort signature game with a FIXED
complexity budget (whole-value matching is the bound; no streaming/entropy
detection waves). Documented in BOUNDS.md. F-RT1 is the known residual.

## R-6 (detector + consumer + gate)
N/A — the `Redactor` is a sanitizer (transform), not a detector; the crate
emits no detections. The audit log is a record, not a tripwire. No
unenforced detectors exist to wire or delete.

## R-7 (property vs change-detection tests)
**Partially applied.** Policy documented in `~/workspace/security/TEST-POLICY.md`.
Classification of this repo's 10 tests: property tests — `debug_is_redacted`,
`redactor_scrubs_values`, `redactor_ignores_empty`, zeroization tests,
0600-enforcement tests (invariants over the public API); change-detection —
none currently (no gap-pinning tests in this crate). Full labeling backlog:
pre-existing tests not yet individually annotated — LOW backlog item, no
property expectation rewritten in this pass.

## R-8 (honest signing / unsigned provenance)
N/A — this repo emits no provenance/signature claims. `SecretString` makes
no authenticity claims.

## R-9 (frozen schemas)
N/A — no claim/falsification log, no status vocabulary in this repo.
`VaultError` is already a closed enum.

## R-10 (record in the same motion)
**Applied.** The audit log (`audit_log`) is appended inside `insert`/`remove`
— the record is written in the same motion as the event, not after. Verified
by existing tests.

## R-11 (explicit UNKNOWN list)
In BOUNDS.md: side-channel leakage unmeasured; zeroization-vs-optimizer
not independently verified here.

## R-12 (no unsourced footnotes)
**Applied.** Reviewed module docs and MAPPING.md: the "audited primitives"
claim refers to the `zeroize`/`blake3` crates (real audited libs — stated
plainly, not as this crate's own audit). No oral footnotes found.

## Commits
N/A — `~/workspace/security` is not a git repository. Changes are on disk;
no commit hashes exist.

## Test counts (measured 2026-10-10)
`cargo test -p vault`: 13 passed, 0 failed (10 lib + 3 organelle)
see full-suite log).

## Wont-fix list (R-4)
- F-RT1 (Medium): split-secret redaction gap — WONT-FIX, fixed complexity
  budget. Structural defense (never log secrets) stands; the redactor stays
  best-effort whole-value matching.

## Re-attack wave, lane 2 (2026-10-10)
Mutated re-attack (redteam/tests/reattack_wave2.rs): A5 Debug-exfil HELD (no leaks across string/binary/empty/decoy values, 2 services); A6 F-RT1 pin FINDING-CONFIRMED on 3 new split offsets — WONT-FIX disposition stands.

## BRUTAL-AUDIT ROLLOUT ROUND 2 — LANE 1 (2026-10-10)

**Scope:** resolve organelle-host/hmac build collision + CallOk API fallout.
**Pin strategy:** hmac 0.12.1 estate-wide — see `~/workspace/dogfood/audit/rollout/HMAC-PIN-STRATEGY.md`.

**This repo:**
- Commit(s): f892b11
- Tests: 13/13
- Change: CallOk API: X[".."] => X.output[".."]; X.to_string() => X.output.to_string() (secrecy assertions now serialize output, not the struct).
- Method: mechanical, test-only, zero behavior change. Selective staging; lane WIP (if any) left untouched.
