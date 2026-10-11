//! vault as an organelle (Tier A native migration).
//!
//! Stateful in-memory secret store behind the host:
//!   insert  {name, value_b64}            -> store/replace (Write, cap vault.write)
//!   remove  {name}                       -> delete (Write, cap vault.write)
//!   load_env {path}                      -> strict 0600 env-file load (Write, cap vault.write)
//!   contains {name}                      -> membership (ReadOnly)
//!   names   {}                           -> secret names only, never values (ReadOnly)
//!   audit   {}                           -> who accessed what when, never values (ReadOnly)
//!   redact  {text, values?}              -> scrub caller-supplied values (ReadOnly, stateless)
//!
//! Execution personality: no network. fs = per-call env-file path only
//! (load_env). Secret values arrive per-call, live only in a Mutex<Vault>,
//! zeroize on drop/replace/remove. The audit trail records names, never
//! values. Vault-ref-only secret policy: the organelle never reads env, never
//! persists, never checkpoints secrets.
//! Resource envelope: 1 cpu, 128 MB, 30 s wall-time.
//! Kill semantics: suspend = LOCK (zeroize all secret values, keep names +
//! audit metadata — secrets are never checkpointed to disk, so the lock IS
//! the checkpoint); kill = zeroize all in-memory secrets; host emits the
//! final receipt.

use organelle_host::{CallContext, HostRef, Organelle, OrganelleError};
use organelle_manifest::{
    Authority, Contract, MutationClass, OrganelleManifest, ReceiptPolicy, Transport, Valence,
    MANIFEST_SCHEMA_VERSION, RECEIPT_ALGORITHM,
};
use serde_json::Value;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use base64::prelude::*;

use crate::{load_env_file, Redactor, Vault};

const WRITE_CAP: &str = "vault.write";

fn b64d(s: &str) -> Result<Vec<u8>, OrganelleError> {
    BASE64_STANDARD
        .decode(s)
        .map_err(|e| OrganelleError::failed(format!("bad base64: {e}")))
}

fn str_field(input: &Value, name: &str) -> Result<String, OrganelleError> {
    input
        .get(name)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| OrganelleError::failed(format!("missing string field '{name}'")))
}

fn ro_contract(op: &str, desc: &str, required: &[&str]) -> Contract {
    Contract {
        op: op.to_string(),
        description: desc.to_string(),
        input_schema: serde_json::json!({
            "type": "object",
            "required": required,
            "properties": {},
        }),
        mutation_class: None, // organelle-level ReadOnly
        required_capability: None,
    }
}

fn write_contract(op: &str, desc: &str, required: &[&str]) -> Contract {
    Contract {
        op: op.to_string(),
        description: desc.to_string(),
        input_schema: serde_json::json!({
            "type": "object",
            "required": required,
            "properties": {},
        }),
        mutation_class: Some(MutationClass::Write),
        required_capability: Some(WRITE_CAP.to_string()),
    }
}

fn manifest() -> OrganelleManifest {
    OrganelleManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_string(),
        name: "vault".to_string(),
        codon: "va".to_string(),
        version: "0.1.0".to_string(),
        description: "zeroizing in-memory secret vault: store, audit, redact (organelle)".to_string(),
        contracts: vec![
            write_contract("insert", "store or replace a secret value", &["name", "value_b64"]),
            write_contract("remove", "delete a secret (zeroized)", &["name"]),
            write_contract("load_env", "load a 0600 env file into the vault (refuses loose perms)", &["path"]),
            ro_contract("contains", "check whether a secret name exists", &["name"]),
            ro_contract("names", "list secret names (never values)", &[]),
            ro_contract("audit", "audit trail: who accessed which secret when (never values)", &[]),
            ro_contract("redact", "scrub caller-supplied secret values out of text", &["text"]),
        ],
        authority: Authority {
            mutation_class: MutationClass::ReadOnly,
            declared_valence: Valence::Candidate, // stateful in-memory store
            required_capability: None,
            granted_capabilities: vec![],
        },
        transports: Transport::all().to_vec(),
        receipt_policy: ReceiptPolicy {
            content_addressed: true,
            algorithm: RECEIPT_ALGORITHM.to_string(),
            chain: true,
        },
    }
}

pub struct VaultOrganelle {
    manifest: OrganelleManifest,
    vault: Mutex<Vault>,
}

pub fn organelle() -> Arc<dyn Organelle> {
    Arc::new(VaultOrganelle {
        manifest: manifest(),
        vault: Mutex::new(Vault::new()),
    })
}

impl Organelle for VaultOrganelle {
    fn manifest(&self) -> OrganelleManifest {
        self.manifest.clone()
    }

    fn handle(
        &self,
        _ctx: &CallContext,
        _host: &dyn HostRef,
        op: &str,
        input: Value,
    ) -> Result<Value, OrganelleError> {
        match op {
            "insert" => {
                let name = str_field(&input, "name")?;
                let value = b64d(&str_field(&input, "value_b64")?)?;
                self.vault
                    .lock()
                    .map_err(|_| OrganelleError::failed("vault lock poisoned"))?
                    .insert(&name, value);
                Ok(serde_json::json!({ "inserted": name }))
            }
            "remove" => {
                let name = str_field(&input, "name")?;
                let removed = self
                    .vault
                    .lock()
                    .map_err(|_| OrganelleError::failed("vault lock poisoned"))?
                    .remove(&name);
                Ok(serde_json::json!({ "removed": removed }))
            }
            "load_env" => {
                let path = PathBuf::from(str_field(&input, "path")?);
                let n = self
                    .vault
                    .lock()
                    .map_err(|_| OrganelleError::failed("vault lock poisoned"))
                    .and_then(|mut v| {
                        load_env_file(&path, &mut v)
                            .map_err(|e| OrganelleError::failed(format!("env load refused: {e}")))
                    })?;
                Ok(serde_json::json!({ "loaded": n }))
            }
            "contains" => {
                let name = str_field(&input, "name")?;
                let has = self
                    .vault
                    .lock()
                    .map_err(|_| OrganelleError::failed("vault lock poisoned"))?
                    .contains(&name);
                Ok(serde_json::json!({ "contains": has }))
            }
            "names" => {
                let names = self
                    .vault
                    .lock()
                    .map_err(|_| OrganelleError::failed("vault lock poisoned"))?
                    .secret_names();
                Ok(serde_json::json!({ "names": names }))
            }
            "audit" => {
                let entries: Vec<Value> = self
                    .vault
                    .lock()
                    .map_err(|_| OrganelleError::failed("vault lock poisoned"))?
                    .audit_log()
                    .iter()
                    .map(|e| {
                        serde_json::json!({
                            "ts_unix": e.ts_unix,
                            "caller": e.caller,
                            "secret_name": e.secret_name,
                            "action": e.action,
                        })
                    })
                    .collect();
                Ok(serde_json::json!({ "entries": entries }))
            }
            "redact" => {
                let text = str_field(&input, "text")?;
                let mut r = Redactor::new();
                if let Some(vals) = input.get("values").and_then(|v| v.as_array()) {
                    for v in vals {
                        let name = v.get("name").and_then(|x| x.as_str()).unwrap_or("secret");
                        if let Some(vb64) = v.get("value_b64").and_then(|x| x.as_str()) {
                            if let Ok(bytes) = BASE64_STANDARD.decode(vb64) {
                                r.register(name, &bytes);
                            }
                        }
                    }
                }
                Ok(serde_json::json!({ "redacted": r.redact(&text) }))
            }
            _ => Err(OrganelleError::not_found(format!("unknown op {op}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use organelle_host::Host;
    use organelle_manifest::validate_manifest_json;

    fn manifest_json() -> Value {
        let txt = include_str!("../organelles/vault.manifest.json");
        serde_json::from_str(txt).expect("manifest JSON parses")
    }

    #[test]
    fn static_manifest_validates() {
        let v = manifest_json();
        let m = validate_manifest_json(&v).expect("static manifest must validate");
        assert_eq!(m.name, "vault");
        assert_eq!(m.codon, "va");
        // fail-closed: every Write contract declares the capability
        for c in &m.contracts {
            let (mc, cap) = m.authority_for(&c.op);
            if mc != MutationClass::ReadOnly {
                assert!(cap.is_some(), "op {} is mutating without a capability", c.op);
            }
        }
    }

    #[test]
    fn rust_manifest_matches_static_json() {
        let from_rust = serde_json::to_value(manifest()).unwrap();
        let from_file = manifest_json();
        assert_eq!(from_rust, from_file, "Rust manifest() and organelles/*.json must agree");
    }

    #[test]
    fn registers_and_serves_through_host_with_receipts() {
        let host = Host::new();
        host.register(organelle()).expect("registration must succeed");
        let writer = CallContext::new("vault-test", vec![WRITE_CAP.to_string()]);
        let reader = CallContext::new("vault-test", vec![]);

        // Write ops without the capability are denied at the host boundary
        let denied = host.call(
            &reader,
            "va",
            "insert",
            serde_json::json!({"name": "api_key", "value_b64": BASE64_STANDARD.encode(b"hunter2")}),
        );
        assert!(denied.is_err(), "insert without vault.write must be denied");

        // with the capability: insert, contains, names, redact, remove
        host.call(
            &writer,
            "va",
            "insert",
            serde_json::json!({"name": "api_key", "value_b64": BASE64_STANDARD.encode(b"hunter2")}),
        )
        .expect("insert");
        let c = host
            .call(&reader, "va", "contains", serde_json::json!({"name": "api_key"}))
            .expect("contains");
        assert_eq!(c.output["contains"], serde_json::json!(true));
        let names = host.call(&reader, "va", "names", serde_json::json!({})).expect("names");
        assert_eq!(names.output["names"], serde_json::json!(["api_key"]));
        // names must never carry values
        assert!(!names.output.to_string().contains("hunter2"));

        let r = host
            .call(
                &reader,
                "va",
                "redact",
                serde_json::json!({
                    "text": "key=hunter2 ok",
                    "values": [{"name": "api_key", "value_b64": BASE64_STANDARD.encode(b"hunter2")}]
                }),
            )
            .expect("redact");
        assert_eq!(r.output["redacted"], serde_json::json!("key=[REDACTED:api_key] ok"));

        // audit shows the insert; with_secret-driven access would add entries
        let audit = host.call(&reader, "va", "audit", serde_json::json!({})).expect("audit");
        assert!(audit.output["entries"].as_array().unwrap().is_empty());
        assert!(!audit.output.to_string().contains("hunter2"));

        let rm = host
            .call(&writer, "va", "remove", serde_json::json!({"name": "api_key"}))
            .expect("remove");
        assert_eq!(rm.output["removed"], serde_json::json!(true));
        let c2 = host
            .call(&reader, "va", "contains", serde_json::json!({"name": "api_key"}))
            .expect("contains 2");
        assert_eq!(c2.output["contains"], serde_json::json!(false));

        // load_env: strict 0600 file loads; loose perms refused
        let envp = std::env::temp_dir().join("va-org-test.env");
        std::fs::write(&envp, b"TOK=abc123\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&envp, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        assert!(host
            .call(
                &writer,
                "va",
                "load_env",
                serde_json::json!({"path": envp.to_string_lossy()})
            )
            .is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&envp, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let le = host
            .call(
                &writer,
                "va",
                "load_env",
                serde_json::json!({"path": envp.to_string_lossy()})
            )
            .expect("load_env");
        assert_eq!(le.output["loaded"], serde_json::json!(1));
        let cn = host
            .call(&reader, "va", "contains", serde_json::json!({"name": "TOK"}))
            .expect("contains TOK");
        assert_eq!(cn.output["contains"], serde_json::json!(true));
        // load_env without the capability is denied at the host boundary
        assert!(host
            .call(
                &reader,
                "va",
                "load_env",
                serde_json::json!({"path": envp.to_string_lossy()})
            )
            .is_err());
        std::fs::remove_file(&envp).ok();

        let n = host.verify_chain().expect("receipt chain must verify");
        assert!(n >= 13, "register + 12 calls = >=13 receipts, got {n}");
    }
}
