//! Transaction payload model and its canonical hash.

use crate::util::{hex0x, norm_addr, parse_uint, sha256, unhex};
use num_bigint::BigUint;
use num_traits::Zero;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// An EIP-7702 authorization tuple (only the fields that matter for review).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Authorization {
    #[serde(default)]
    pub chain_id: Value,
    pub address: String,
    #[serde(default)]
    pub nonce: Value,
}

/// A transaction to be signed. Amounts may be decimal or 0x hex strings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Tx {
    #[serde(default, alias = "chain_id")]
    pub chain_id: Option<Value>,
    #[serde(default)]
    pub from: Option<String>,
    /// None for contract creation.
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default, alias = "input")]
    pub data: Option<String>,
    #[serde(default)]
    pub nonce: Option<Value>,
    #[serde(default, alias = "gasLimit")]
    pub gas: Option<Value>,
    #[serde(default)]
    pub gas_price: Option<Value>,
    #[serde(default)]
    pub max_fee_per_gas: Option<Value>,
    #[serde(default)]
    pub max_priority_fee_per_gas: Option<Value>,
    #[serde(default, rename = "type")]
    pub tx_type: Option<Value>,
    #[serde(default)]
    pub authorization_list: Vec<Authorization>,
    #[serde(default)]
    pub access_list: Option<Value>,
}

fn num(v: &Option<Value>) -> Result<Option<BigUint>, String> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(x) => crate::util::uint_from_json(x).map(Some),
    }
}

impl Tx {
    pub fn chain_id(&self) -> Option<u64> {
        num(&self.chain_id).ok().flatten().and_then(|u| u.to_u64_digits().first().copied().or(Some(0)))
    }

    pub fn value(&self) -> Result<BigUint, String> {
        self.value.as_deref().map(parse_uint).transpose().map(|v| v.unwrap_or_else(BigUint::zero))
    }

    pub fn data_bytes(&self) -> Result<Vec<u8>, String> {
        self.data.as_deref().map(unhex).transpose().map(|d| d.unwrap_or_default())
    }

    pub fn to_addr(&self) -> Result<Option<String>, String> {
        self.to.as_deref().map(norm_addr).transpose()
    }

    /// Normalized form used for hashing: lowercase addresses, decimal integers, lowercase hex data.
    pub fn canonical(&self) -> Result<Value, String> {
        let n = |v: &Option<Value>| -> Result<Value, String> {
            Ok(num(v)?.map(|u| json!(u.to_str_radix(10))).unwrap_or(Value::Null))
        };
        let mut auth = Vec::new();
        for a in &self.authorization_list {
            auth.push(json!({"chainId": num(&Some(a.chain_id.clone()))?.map(|u| u.to_str_radix(10)), "address": norm_addr(&a.address)?, "nonce": num(&Some(a.nonce.clone()))?.map(|u| u.to_str_radix(10))}));
        }
        let mut v = json!({
            "chainId": n(&self.chain_id)?,
            "from": self.from.as_deref().map(norm_addr).transpose()?,
            "to": self.to_addr()?,
            "value": self.value()?.to_str_radix(10),
            "data": hex0x(&self.data_bytes()?),
            "nonce": n(&self.nonce)?,
            "gas": n(&self.gas)?,
            "gasPrice": n(&self.gas_price)?,
            "maxFeePerGas": n(&self.max_fee_per_gas)?,
            "maxPriorityFeePerGas": n(&self.max_priority_fee_per_gas)?,
            "type": n(&self.tx_type)?,
        });
        if !auth.is_empty() {
            v["authorizationList"] = json!(auth);
        }
        if let Some(al) = &self.access_list {
            v["accessList"] = al.clone();
        }
        // Drop nulls so that omitted and null fields hash the same.
        if let Some(o) = v.as_object_mut() {
            o.retain(|_, x| !x.is_null());
        }
        Ok(v)
    }

    /// `sha256:` of the RFC 8785 canonical JSON of [`Tx::canonical`].
    pub fn payload_hash(&self) -> Result<String, String> {
        let c = ceg_jcs::to_vec(&self.canonical()?).map_err(|e| e.to_string())?;
        Ok(format!("sha256:{}", hex::encode(sha256(&c))))
    }

    /// JSON-RPC call object (hex quantities) for simulation.
    pub fn call_object(&self) -> Value {
        let hexq = |v: &Option<Value>| num(v).ok().flatten().map(|u| format!("0x{}", u.to_str_radix(16)));
        let mut o = json!({"to": self.to, "data": self.data.clone().unwrap_or("0x".into()), "value": format!("0x{}", self.value().unwrap_or_default().to_str_radix(16))});
        if let Some(f) = &self.from {
            o["from"] = json!(f);
        }
        if let Some(g) = hexq(&self.gas) {
            o["gas"] = json!(g);
        }
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_representation_independent() {
        let a: Tx = serde_json::from_value(json!({"chainId": 1, "to": "0xAbCdEf0000000000000000000000000000000001", "value": "0x10", "data": "0xA9059CBB"})).unwrap();
        let b: Tx = serde_json::from_value(json!({"chain_id": "0x1", "to": "0xabcdef0000000000000000000000000000000001", "value": "16", "input": "0xa9059cbb", "nonce": null})).unwrap();
        assert_eq!(a.payload_hash().unwrap(), b.payload_hash().unwrap());
        let c: Tx = serde_json::from_value(json!({"chainId": 1, "to": "0xabcdef0000000000000000000000000000000001", "value": "17", "data": "0xa9059cbb"})).unwrap();
        assert_ne!(a.payload_hash().unwrap(), c.payload_hash().unwrap());
        assert!(serde_json::from_value::<Tx>(json!({"to": "0x", "bogus": 1})).is_err());
    }
}
