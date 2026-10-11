# BOUNDS — vault (sec-002)

**Date:** 2026-10-10 (brutal-audit R-2). This file is the honest bound.
Hardening past it is frozen; changes here require a red-team review.

## What this crate catches

- Secret values never escape except inside a caller-supplied closure
  (`with_secret`); there is no value-returning read path by design.
- Zeroization on drop, on replace, on remove (`SecretString` + `zeroize`).
- `Debug`/`Display` on secret-bearing types emit `[REDACTED len=N]`, never values
  (attack A5 holds).
- Audit log records names/caller/timestamp only — values never appear.
- `load_env_file` refuses group/other-readable files (0600 enforcement).
- `Redactor` scrubs registered whole secret values from text (best-effort, R-5).

## What it does NOT catch (documented residuals)

- **Split secrets (F-RT1, WONT-FIX):** a secret split across a log-line
  boundary evades the `Redactor`. The redactor is a best-effort signature
  game with a fixed complexity budget — whole-value matching is the bound.
  The structural defense is that secrets are never logged by design.
- **Memory paging:** secrets are zeroized in-process but NOT mlock()ed; a
  swap partition or hibernation image can retain them. Out of scope for this
  crate; the OS/hardening layer owns it.
- **Same-user memory inspection:** a debugger/ptracer running as the same UID
  (or root) can read process memory. No userspace vault defeats that.
- **Cold boot / DMA:** physical-access attacks are out of scope.
- **Caller misuse:** `with_secret` hands the raw bytes to the caller's closure;
  a malicious or buggy closure can exfiltrate. The crate cannot police the
  closure's behavior.

## UNKNOWN (R-11)

- Side-channel leakage (timing, cache) of secret-dependent operations: not
  measured, not claimed.
- Whether zeroization survives compiler optimization in all build profiles:
  relies on the `zeroize` crate's barriers; not independently verified here.
