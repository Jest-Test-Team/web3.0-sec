//! EIP-712 typed structured data: validation, encodeType, hashStruct and the signing digest.

use crate::util::{hex0x, keccak, norm_addr, parse_int, uint_from_json, unhex};
use num_bigint::{BigInt, BigUint, Sign};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// A field of an EIP-712 struct type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Field {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
}

/// `eth_signTypedData_v4` payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TypedData {
    pub types: BTreeMap<String, Vec<Field>>,
    pub primary_type: String,
    pub domain: Map<String, Value>,
    pub message: Value,
}

/// Hashes of a typed-data payload.
#[derive(Debug, Clone, Serialize)]
pub struct TypedDataHash {
    pub domain_separator: String,
    pub message_hash: String,
    /// keccak256(0x1901 ‖ domainSeparator ‖ hashStruct(message)): what the wallet signs.
    pub digest: String,
    pub encode_type: String,
}

const DOMAIN_FIELDS: &[(&str, &str)] = &[
    ("name", "string"),
    ("version", "string"),
    ("chainId", "uint256"),
    ("verifyingContract", "address"),
    ("salt", "bytes32"),
];

fn base_type(t: &str) -> &str {
    t.split('[').next().unwrap_or(t)
}

fn is_atomic(t: &str) -> bool {
    matches!(t, "address" | "bool" | "string" | "bytes")
        || t.strip_prefix("uint")
            .is_some_and(|n| n.is_empty() || n.parse::<u32>().is_ok_and(|b| b > 0 && b <= 256 && b % 8 == 0))
        || t.strip_prefix("int")
            .is_some_and(|n| n.is_empty() || n.parse::<u32>().is_ok_and(|b| b > 0 && b <= 256 && b % 8 == 0))
        || t.strip_prefix("bytes").is_some_and(|n| n.parse::<u32>().is_ok_and(|b| b > 0 && b <= 32))
}

impl TypedData {
    /// Parses and validates a payload.
    pub fn from_json(v: &Value) -> Result<TypedData, String> {
        let td: TypedData = serde_json::from_value(v.clone()).map_err(|e| format!("typed data: {e}"))?;
        td.validate()?;
        Ok(td)
    }

    /// Structural validation: every referenced type exists, no cycles through the primary type
    /// are unbounded, EIP712Domain matches the domain object, values match their types.
    pub fn validate(&self) -> Result<(), String> {
        let domain_type = self.types.get("EIP712Domain").ok_or("types must include EIP712Domain")?;
        for f in domain_type {
            match DOMAIN_FIELDS.iter().find(|(n, _)| *n == f.name) {
                Some((_, t)) if *t == f.ty => {}
                Some((_, t)) => return Err(format!("EIP712Domain.{} must be {t}, not {}", f.name, f.ty)),
                None => return Err(format!("EIP712Domain has non-standard field {:?}", f.name)),
            }
            if !self.domain.contains_key(&f.name) {
                return Err(format!("domain is missing {:?} declared in EIP712Domain", f.name));
            }
        }
        for k in self.domain.keys() {
            if !domain_type.iter().any(|f| &f.name == k) {
                return Err(format!("domain field {k:?} is not declared in EIP712Domain"));
            }
        }
        for (name, fields) in &self.types {
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return Err(format!("invalid type name {name:?}"));
            }
            let mut seen = BTreeSet::new();
            for f in fields {
                if !seen.insert(&f.name) {
                    return Err(format!("{name} has duplicate field {:?}", f.name));
                }
                let b = base_type(&f.ty);
                if !is_atomic(b) && !self.types.contains_key(b) {
                    return Err(format!("{name}.{} has unknown type {:?}", f.name, f.ty));
                }
            }
        }
        if !self.types.contains_key(&self.primary_type) {
            return Err(format!("primaryType {:?} is not defined", self.primary_type));
        }
        self.encode_data("EIP712Domain", &Value::Object(self.domain.clone()), 0)?;
        self.encode_data(&self.primary_type, &self.message, 0)?;
        Ok(())
    }

    fn deps(&self, ty: &str, out: &mut BTreeSet<String>) {
        let b = base_type(ty);
        if out.contains(b) || !self.types.contains_key(b) {
            return;
        }
        out.insert(b.to_string());
        for f in &self.types[b] {
            self.deps(&f.ty, out);
        }
    }

    /// encodeType: the primary type followed by its dependencies sorted by name.
    pub fn encode_type(&self, ty: &str) -> String {
        let mut deps = BTreeSet::new();
        self.deps(ty, &mut deps);
        deps.remove(ty);
        let fmt = |t: &str| {
            format!(
                "{t}({})",
                self.types[t].iter().map(|f| format!("{} {}", f.ty, f.name)).collect::<Vec<_>>().join(",")
            )
        };
        std::iter::once(fmt(ty)).chain(deps.iter().map(|d| fmt(d))).collect()
    }

    pub fn type_hash(&self, ty: &str) -> [u8; 32] {
        keccak(self.encode_type(ty).as_bytes())
    }

    fn encode_value(&self, ty: &str, v: &Value, depth: usize) -> Result<[u8; 32], String> {
        if depth > 32 {
            return Err("typed data nested too deep".into());
        }
        if let Some(inner) = ty.strip_suffix(']') {
            let open = inner.rfind('[').ok_or_else(|| format!("bad array type {ty}"))?;
            let elem = &inner[..open];
            let arr = v.as_array().ok_or_else(|| format!("expected array for {ty}"))?;
            if !inner[open + 1..].is_empty() {
                let n: usize = inner[open + 1..].parse().map_err(|_| format!("bad array length in {ty}"))?;
                if arr.len() != n {
                    return Err(format!("{ty} needs {n} elements, got {}", arr.len()));
                }
            }
            let mut buf = Vec::with_capacity(arr.len() * 32);
            for e in arr {
                buf.extend(self.encode_value(elem, e, depth + 1)?);
            }
            return Ok(keccak(&buf));
        }
        if self.types.contains_key(ty) {
            return Ok(keccak(&self.encode_data(ty, v, depth + 1)?));
        }
        let mut w = [0u8; 32];
        match ty {
            "address" => {
                let a = norm_addr(v.as_str().ok_or("address must be a string")?)?;
                w[12..].copy_from_slice(&unhex(&a)?);
            }
            "bool" => {
                w[31] = match v {
                    Value::Bool(b) => *b as u8,
                    _ => return Err(format!("expected bool, got {v}")),
                }
            }
            "string" => return Ok(keccak(v.as_str().ok_or("string expected")?.as_bytes())),
            "bytes" => return Ok(keccak(&unhex(v.as_str().ok_or("bytes must be a hex string")?)?)),
            t if t.starts_with("uint") => {
                let bits: u32 = t[4..].parse().unwrap_or(256);
                let n = uint_from_json(v)?;
                if n.bits() > bits as u64 {
                    return Err(format!("{v} out of range for {t}"));
                }
                let b = n.to_bytes_be();
                w[32 - b.len()..].copy_from_slice(&b);
            }
            t if t.starts_with("int") => {
                let bits: u32 = t[3..].parse().unwrap_or(256);
                let n: BigInt = match v {
                    Value::Number(x) => x.as_i64().map(BigInt::from).ok_or_else(|| format!("{x} is not an integer"))?,
                    Value::String(s) => parse_int(s)?,
                    _ => return Err(format!("expected integer for {t}")),
                };
                let lim = BigInt::from(1u8) << ((bits - 1) as usize);
                if n >= lim || n < -lim.clone() {
                    return Err(format!("{v} out of range for {t}"));
                }
                // Two's complement in 256 bits.
                let m: BigUint = if n.sign() == Sign::Minus {
                    ((BigInt::from(1u8) << 256usize) + &n).magnitude().clone()
                } else {
                    n.magnitude().clone()
                };
                let b = m.to_bytes_be();
                w[32 - b.len()..].copy_from_slice(&b);
            }
            t if t.starts_with("bytes") => {
                let n: usize = t[5..].parse().map_err(|_| format!("bad type {t}"))?;
                let b = unhex(v.as_str().ok_or("bytesN must be a hex string")?)?;
                if b.len() != n {
                    return Err(format!("{t} needs {n} bytes, got {}", b.len()));
                }
                w[..n].copy_from_slice(&b);
            }
            other => return Err(format!("unknown type {other}")),
        }
        Ok(w)
    }

    fn encode_data(&self, ty: &str, v: &Value, depth: usize) -> Result<Vec<u8>, String> {
        let fields = self.types.get(ty).ok_or_else(|| format!("unknown type {ty}"))?;
        let obj = v.as_object().ok_or_else(|| format!("{ty} value must be an object"))?;
        for k in obj.keys() {
            if !fields.iter().any(|f| &f.name == k) {
                return Err(format!("{ty} has no field {k:?}"));
            }
        }
        let mut buf = self.type_hash(ty).to_vec();
        for f in fields {
            let fv = obj.get(&f.name).ok_or_else(|| format!("{ty}.{} is missing", f.name))?;
            buf.extend(self.encode_value(&f.ty, fv, depth).map_err(|e| format!("{ty}.{}: {e}", f.name))?);
        }
        Ok(buf)
    }

    pub fn hash_struct(&self, ty: &str, v: &Value) -> Result<[u8; 32], String> {
        Ok(keccak(&self.encode_data(ty, v, 0)?))
    }

    pub fn domain_separator(&self) -> Result<[u8; 32], String> {
        self.hash_struct("EIP712Domain", &Value::Object(self.domain.clone()))
    }

    /// The EIP-712 signing digest and its parts.
    pub fn hash(&self) -> Result<TypedDataHash, String> {
        let ds = self.domain_separator()?;
        let mh = self.hash_struct(&self.primary_type, &self.message)?;
        let mut pre = vec![0x19, 0x01];
        pre.extend(ds);
        pre.extend(mh);
        Ok(TypedDataHash {
            domain_separator: hex0x(&ds),
            message_hash: hex0x(&mh),
            digest: hex0x(&keccak(&pre)),
            encode_type: self.encode_type(&self.primary_type),
        })
    }

    /// Domain chainId, if present.
    pub fn chain_id(&self) -> Option<u64> {
        self.domain
            .get("chainId")
            .and_then(|v| uint_from_json(v).ok())
            .and_then(|u| u.to_u64_digits().first().copied().or(Some(0)))
    }

    pub fn verifying_contract(&self) -> Option<String> {
        self.domain.get("verifyingContract").and_then(Value::as_str).and_then(|s| norm_addr(s).ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The example from the EIP-712 specification.
    pub fn mail() -> Value {
        json!({
            "types": {
                "EIP712Domain": [{"name":"name","type":"string"},{"name":"version","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],
                "Person": [{"name":"name","type":"string"},{"name":"wallet","type":"address"}],
                "Mail": [{"name":"from","type":"Person"},{"name":"to","type":"Person"},{"name":"contents","type":"string"}]
            },
            "primaryType": "Mail",
            "domain": {"name":"Ether Mail","version":"1","chainId":1,"verifyingContract":"0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"},
            "message": {"from":{"name":"Cow","wallet":"0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"},"to":{"name":"Bob","wallet":"0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"},"contents":"Hello, Bob!"}
        })
    }

    #[test]
    fn eip712_spec_vector() {
        let td = TypedData::from_json(&mail()).unwrap();
        assert_eq!(
            td.encode_type("Mail"),
            "Mail(Person from,Person to,string contents)Person(string name,address wallet)"
        );
        let h = td.hash().unwrap();
        assert_eq!(h.domain_separator, "0xf2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f");
        assert_eq!(h.message_hash, "0xc52c0ee5d84264471806290a3f2c4cecfc5490626bf912d01f240d7a274b371e");
        assert_eq!(h.digest, "0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2");
        assert_eq!(td.chain_id(), Some(1));
    }

    #[test]
    fn rejects_bad_payloads() {
        let mut m = mail();
        m["message"]["extra"] = json!(1);
        assert!(TypedData::from_json(&m).is_err(), "unknown field");
        let mut m = mail();
        m["message"]["from"]["wallet"] = json!("0x1234");
        assert!(TypedData::from_json(&m).is_err(), "short address");
        let mut m = mail();
        m["domain"]["salt"] = json!("0x00");
        assert!(TypedData::from_json(&m).is_err(), "undeclared domain field");
        let mut m = mail();
        m["types"]["Mail"][0]["type"] = json!("Persn");
        assert!(TypedData::from_json(&m).is_err(), "unknown type");
        let mut m = mail();
        m["primaryType"] = json!("Nope");
        assert!(TypedData::from_json(&m).is_err());
    }
}
