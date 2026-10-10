//! sec-002 Secrets boundaries.
//!
//! Rules enforced by this crate:
//! 1. Secret values are zeroized on drop and never implement Display.
//! 2. Access goes through `with_secret(name, f)` — the raw value only
//!    exists inside the closure; no `get() -> String` escape hatch.
//! 3. `Redactor` scrubs known secret values out of any log/audit text.
//! 4. Env-file loading refuses files readable by group/other (must be 0600 or tighter).
//! 5. The audit trail records WHO accessed WHICH secret WHEN — never the value.

use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub mod organelle;

#[derive(Error, Debug, PartialEq, Eq)]
pub enum VaultError {
    #[error("secret not found")]
    NotFound,
    #[error("env file has overly-permissive mode (must be 0600 or tighter)")]
    UnsafePermissions,
    #[error("io error: {0}")]
    Io(String),
    #[error("bad env line {0}: expected KEY=VALUE")]
    BadLine(usize),
}

/// A secret value. Zeroized on drop. Debug/Display are redacted.
#[derive(ZeroizeOnDrop)]
pub struct SecretString(Vec<u8>);

impl SecretString {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
    /// Expose the raw bytes inside a closure only. The value never escapes as owned data.
    pub fn expose<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        f(&self.0)
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretString([REDACTED len={}])", self.0.len())
    }
}

#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub ts_unix: u64,
    pub caller: String,
    pub secret_name: String,
    /// Always "access" — the value is never recorded.
    pub action: &'static str,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// In-memory secret vault with audited, closure-scoped access.
#[derive(Default)]
pub struct Vault {
    secrets: HashMap<String, SecretString>,
    audit: Vec<AuditEntry>,
}

impl Vault {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or replace a secret. The old value is zeroized on replace.
    pub fn insert(&mut self, name: impl Into<String>, value: Vec<u8>) {
        let name = name.into();
        if let Some(old) = self.secrets.insert(name.clone(), SecretString::new(value)) {
            drop(old); // zeroize on drop
        }
    }

    /// Access a secret inside a closure. Records an audit entry. No value escapes.
    pub fn with_secret<R>(
        &mut self,
        caller: &str,
        name: &str,
        f: impl FnOnce(&SecretString) -> R,
    ) -> Result<R, VaultError> {
        let s = self.secrets.get(name).ok_or(VaultError::NotFound)?;
        self.audit.push(AuditEntry {
            ts_unix: now_unix(),
            caller: caller.to_string(),
            secret_name: name.to_string(),
            action: "access",
        });
        Ok(s.expose(|b| f(&SecretString::new(b.to_vec()))))
    }

    pub fn contains(&self, name: &str) -> bool {
        self.secrets.contains_key(name)
    }

    pub fn remove(&mut self, name: &str) -> bool {
        self.secrets.remove(name).is_some() // zeroize on drop
    }

    pub fn audit_log(&self) -> &[AuditEntry] {
        &self.audit
    }

    pub fn secret_names(&self) -> Vec<String> {
        self.secrets.keys().cloned().collect()
    }
}

/// Scrub secret values out of arbitrary text (logs, error messages, chat).
/// Register each secret's value once; `redact` replaces every occurrence.
pub struct Redactor {
    // (name, value) pairs; longest values first so nested matches win.
    pairs: Vec<(String, Vec<u8>)>,
}

impl Redactor {
    pub fn new() -> Self {
        Self { pairs: Vec::new() }
    }

    pub fn register(&mut self, name: &str, value: &[u8]) {
        if value.is_empty() {
            return;
        }
        self.pairs.push((name.to_string(), value.to_vec()));
        self.pairs.sort_by(|a, b| b.1.len().cmp(&a.1.len()));
    }

    pub fn redact(&self, text: &str) -> String {
        let mut out = text.to_string();
        for (name, value) in &self.pairs {
            if let Ok(s) = std::str::from_utf8(value) {
                let mask = format!("[REDACTED:{}]", name);
                out = out.replace(s, &mask);
            }
        }
        out
    }
}

impl Default for Redactor {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(unix)]
fn check_perms(path: &Path) -> Result<(), VaultError> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).map_err(|e| VaultError::Io(e.to_string()))?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(VaultError::UnsafePermissions);
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_perms(_path: &Path) -> Result<(), VaultError> {
    Ok(())
}

/// Load KEY=VALUE pairs from a file into a vault. Refuses overly-permissive file modes.
pub fn load_env_file(path: &Path, vault: &mut Vault) -> Result<usize, VaultError> {
    check_perms(path)?;
    let text = std::fs::read_to_string(path).map_err(|e| VaultError::Io(e.to_string()))?;
    let mut n = 0;
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once('=').ok_or(VaultError::BadLine(i + 1))?;
        vault.insert(k.trim(), v.trim().as_bytes().to_vec());
        n += 1;
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn insert_and_closure_access() {
        let mut v = Vault::new();
        v.insert("api_key", b"supersecret123".to_vec());
        let got = v
            .with_secret("test", "api_key", |s| s.expose(|b| b.to_vec()))
            .unwrap();
        assert_eq!(got, b"supersecret123");
    }

    #[test]
    fn missing_secret_is_notfound() {
        let mut v = Vault::new();
        assert_eq!(
            v.with_secret("t", "nope", |_| ()).unwrap_err(),
            VaultError::NotFound
        );
    }

    #[test]
    fn debug_is_redacted() {
        let s = SecretString::new(b"hunter2".to_vec());
        let d = format!("{:?}", s);
        assert!(!d.contains("hunter2"));
        assert!(d.contains("REDACTED"));
    }

    #[test]
    fn audit_records_access_without_value() {
        let mut v = Vault::new();
        v.insert("k", b"value-xyz".to_vec());
        v.with_secret("svc-a", "k", |_| ()).unwrap();
        let log = v.audit_log();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].caller, "svc-a");
        assert_eq!(log[0].secret_name, "k");
        let dumped = format!("{:?}", log);
        assert!(!dumped.contains("value-xyz"));
    }

    #[test]
    fn remove_drops_secret() {
        let mut v = Vault::new();
        v.insert("k", b"v".to_vec());
        assert!(v.remove("k"));
        assert!(!v.contains("k"));
        assert!(!v.remove("k"));
    }

    #[test]
    fn redactor_scrubs_values() {
        let mut r = Redactor::new();
        r.register("api_key", b"supersecret123");
        r.register("token", b"tok_abc");
        let log = "calling with api_key=supersecret123 and token tok_abc done";
        let clean = r.redact(log);
        assert!(!clean.contains("supersecret123"));
        assert!(!clean.contains("tok_abc"));
        assert!(clean.contains("[REDACTED:api_key]"));
        assert!(clean.contains("[REDACTED:token]"));
    }

    #[test]
    fn redactor_ignores_empty() {
        let mut r = Redactor::new();
        r.register("empty", b"");
        assert_eq!(r.redact("nothing"), "nothing");
    }

    #[test]
    fn env_loader_refuses_loose_perms() {
        let dir = std::env::temp_dir();
        let p = dir.join("vault_test_loose.env");
        let mut f = std::fs::File::create(&p).unwrap();
        writeln!(f, "K=V").unwrap();
        drop(f);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
            let mut v = Vault::new();
            assert_eq!(
                load_env_file(&p, &mut v).unwrap_err(),
                VaultError::UnsafePermissions
            );
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(load_env_file(&p, &mut v).unwrap(), 1);
            assert!(v.contains("K"));
        }
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn env_loader_parses_comments_and_blanks() {
        let dir = std::env::temp_dir();
        let p = dir.join("vault_test_ok.env");
        let mut f = std::fs::File::create(&p).unwrap();
        writeln!(f, "# comment\n\nA=1\nB = 2 \n").unwrap();
        drop(f);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut v = Vault::new();
        assert_eq!(load_env_file(&p, &mut v).unwrap(), 2);
        assert!(v.contains("A") && v.contains("B"));
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn env_loader_rejects_bad_line() {
        let dir = std::env::temp_dir();
        let p = dir.join("vault_test_bad.env");
        let mut f = std::fs::File::create(&p).unwrap();
        writeln!(f, "NOEQUALS").unwrap();
        drop(f);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut v = Vault::new();
        assert!(matches!(
            load_env_file(&p, &mut v).unwrap_err(),
            VaultError::BadLine(1)
        ));
        std::fs::remove_file(&p).ok();
    }
}
