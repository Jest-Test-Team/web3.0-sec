//! `signing.*` and `jcs.*` operations (N6). Key generation takes a seed from the host CSPRNG
//! because wasm32-unknown-unknown has no entropy source of its own.

use ceg_signing::{Algorithm, KeyFile, Signature, SigningKey, TrustStore, VerifyPolicy, b64};
use ceg_types::AbiError;
use ceg_wasm_abi::{Registry, err};
use serde::Deserialize;
use serde_json::Value;

/// Payload as base64url bytes or as a JSON value (signed in RFC 8785 canonical form).
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Payload {
    B64(String),
    Json(Value),
}

impl Payload {
    fn bytes(&self) -> Result<Vec<u8>, AbiError> {
        match self {
            Payload::B64(s) => b64::decode(s).map_err(|e| err("invalid_input", e)),
            Payload::Json(v) => ceg_jcs::to_vec(v).map_err(|e| err("invalid_input", e)),
        }
    }
}

#[derive(Deserialize)]
struct Keygen {
    alg: Algorithm,
    /// 32 bytes, base64url, from the host CSPRNG.
    seed: String,
}

#[derive(Deserialize)]
struct Sign {
    key: KeyFile,
    context: String,
    payload: Payload,
}

#[derive(Deserialize)]
struct VerifySet {
    trust: TrustStore,
    #[serde(default)]
    policy: Option<VerifyPolicy>,
    context: String,
    payload: Payload,
    signatures: Vec<Signature>,
}

pub fn ops(r: Registry) -> Registry {
    r.op("signing.algorithms", |_: Value| {
        Ok::<_, AbiError>(Algorithm::ALL.iter().map(|a| a.info()).collect::<Vec<_>>())
    })
    .op("signing.keygen", |i: Keygen| {
        let seed: [u8; 32] = b64::decode(&i.seed)
            .map_err(|e| err("invalid_input", e))?
            .try_into()
            .map_err(|_| err("invalid_input", "seed must be 32 bytes"))?;
        Ok::<_, AbiError>(SigningKey::from_seed(i.alg, &seed).map_err(|e| err("key", e))?.to_key_file())
    })
    .op("signing.public_key", |k: KeyFile| {
        k.verifying_key().map_err(|e| err("key", e))?;
        Ok::<_, AbiError>(k.public_only())
    })
    .op("signing.sign", |i: Sign| {
        let sk = i.key.signing_key().map_err(|e| err("key", e))?;
        ceg_signing::sign(&sk, &i.context, &i.payload.bytes()?).map_err(|e| err("sign", e))
    })
    .op("signing.verify_set", |i: VerifySet| {
        Ok::<_, AbiError>(i.trust.verify_set(
            &i.context,
            &i.payload.bytes()?,
            &i.signatures,
            &i.policy.unwrap_or_default(),
        ))
    })
    .op("jcs.canonicalize", |v: Value| ceg_jcs::to_string(&v).map_err(|e| err("invalid_input", e)))
    .op("hash.sha256", |p: Payload| Ok::<_, AbiError>(ceg_signing::sha256_hex(&p.bytes()?)))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    fn call(op: &str, input: Value) -> Value {
        let out = crate::registry().dispatch(op, input.to_string().as_bytes());
        serde_json::from_slice(&out).unwrap()
    }

    #[test]
    fn keygen_sign_verify_roundtrip() {
        let seed = ceg_signing::b64::encode(&[7u8; 32]);
        let key = call("signing.keygen", json!({"alg": "ed25519", "seed": seed}))["ok"].clone();
        let pubk = call("signing.public_key", key.clone())["ok"].clone();
        assert!(pubk.get("secret").is_none());
        let payload = json!({"json": {"b": 2, "a": 1}});
        let sig =
            call("signing.sign", json!({"key": key, "context": "evidence-bundle", "payload": payload}))["ok"].clone();
        let trust = json!({"keys": {pubk["kid"].as_str().unwrap(): {"key": pubk, "name": "t"}}});
        let ok = call(
            "signing.verify_set",
            json!({"trust": trust, "context": "evidence-bundle", "payload": {"json": {"a": 1, "b": 2}}, "signatures": [sig]}),
        );
        assert_eq!(ok["ok"]["ok"], true);
        let bad = call(
            "signing.verify_set",
            json!({"trust": trust, "context": "file-manifest", "payload": payload, "signatures": [sig]}),
        );
        assert_eq!(bad["ok"]["ok"], false);
    }

    #[test]
    fn jcs_and_hash() {
        assert_eq!(call("jcs.canonicalize", json!({"b": 1, "a": 2}))["ok"], "{\"a\":2,\"b\":1}");
        assert_eq!(
            call("hash.sha256", json!({"b64": ""}))["ok"],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
