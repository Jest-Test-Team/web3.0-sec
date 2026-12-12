//! Client for the Agent Payment Firewall (`services/payment-gateway`).
//!
//! The gateway holds the wallet key and decides every x402 payment (budgets, payee and host
//! allowlists, KYT, prompt-injection screening, intent verification, AP2 mandates, passkey
//! step-up). An agent using this crate only holds a bearer token, so it can at most spend within
//! policy.
//!
//! ```no_run
//! use ceg_payment_client::{GatewayClient, FetchRequest};
//! let gw = GatewayClient::new("http://127.0.0.1:8402", Some("token".into()))?;
//! let r = gw.fetch(&FetchRequest { url: "http://127.0.0.1:4021/weather".into(), purpose: Some("forecast".into()), ..Default::default() })?;
//! println!("{} paid={} {}", r.status, r.paid, r.text());
//! # Ok::<(), ceg_payment_client::Error>(())
//! ```

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

/// Errors from the gateway or the transport.
#[derive(Debug)]
pub enum Error {
    /// The gateway answered with an error body.
    Gateway { status: u16, code: String, message: String },
    /// Network or decoding failure.
    Transport(String),
    /// Bad client configuration.
    Config(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Gateway { status, code, message } => write!(f, "payment gateway: {status} {code}: {message}"),
            Error::Transport(m) => write!(f, "payment gateway transport: {m}"),
            Error::Config(m) => write!(f, "payment gateway config: {m}"),
        }
    }
}

impl std::error::Error for Error {}

/// Payment decision outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Approved,
    Denied,
    StepUpRequired,
    Duplicate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reason {
    pub code: String,
    pub severity: String,
    pub source: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepUp {
    pub id: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub summary: String,
    pub expires_at: String,
}

/// A payment decision. `header`/`value` (the signed payment) are only present from
/// [`GatewayClient::evaluate`]; treat `value` as a bearer credential.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Decision {
    pub outcome: Outcome,
    pub agent: String,
    #[serde(default)]
    pub payment_id: Option<String>,
    #[serde(default)]
    pub requirement: Option<Value>,
    #[serde(default)]
    pub payer: Option<String>,
    #[serde(default)]
    pub header: Option<String>,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub reasons: Vec<Reason>,
    #[serde(default)]
    pub step_up: Option<StepUp>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Decision {
    /// Whether any reason has this code.
    pub fn has_reason(&self, code: &str) -> bool {
        self.reasons.iter().any(|r| r.code == code)
    }
}

/// Intent the agent declares; payments that do not match it are refused.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeclaredIntent {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_amount: Option<String>,
}

/// `POST /v1/fetch`: the gateway makes the request and pays a 402 if allowed.
#[derive(Debug, Clone, Default, Serialize)]
pub struct FetchRequest {
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<BTreeMap<String, Vec<String>>>,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "ser_b64")]
    pub body: Option<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intent: Option<DeclaredIntent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mandate: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step_up_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
}

fn ser_b64<S: serde::Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
    match v {
        Some(b) => s.serialize_str(&STANDARD.encode(b)),
        None => s.serialize_none(),
    }
}

/// `POST /v1/evaluate` (sidecar mode): decide on a challenge the agent received itself.
#[derive(Debug, Clone, Default, Serialize)]
pub struct EvaluateRequest {
    pub url: String,
    /// `PAYMENT-REQUIRED` header value (x402 v2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payment_required: Option<String>,
    /// x402 v1 402 response body.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_402: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intent: Option<DeclaredIntent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mandate: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step_up_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Settlement {
    pub success: bool,
    #[serde(default)]
    pub transaction: Option<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default, rename = "errorReason")]
    pub error_reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FetchResult {
    pub status: u16,
    #[serde(default)]
    pub header: BTreeMap<String, Vec<String>>,
    #[serde(default, deserialize_with = "de_b64")]
    pub body: Vec<u8>,
    pub paid: bool,
    #[serde(default)]
    pub decision: Option<Decision>,
    #[serde(default)]
    pub settlement: Option<Settlement>,
}

impl FetchResult {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

fn de_b64<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    let s: Option<String> = Option::deserialize(d)?;
    match s {
        Some(s) => STANDARD.decode(s).map_err(serde::de::Error::custom),
        None => Ok(Vec::new()),
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct AssetBudget {
    pub network: String,
    pub asset: String,
    #[serde(default)]
    pub symbol: Option<String>,
    pub decimals: u8,
    pub used: String,
    pub payments: u64,
    pub window_max: String,
    pub per_payment_max: String,
    pub window_start: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Budget {
    pub agent: String,
    pub window_seconds: u64,
    pub assets: Vec<AssetBudget>,
}

/// Blocking client for the gateway's HTTP API.
pub struct GatewayClient {
    base: String,
    token: Option<String>,
    agent: ureq::Agent,
}

impl GatewayClient {
    /// `base` must be https, or http on loopback.
    pub fn new(base: &str, token: Option<String>) -> Result<GatewayClient, Error> {
        let base = base.trim_end_matches('/').to_string();
        let rest = base
            .strip_prefix("https://")
            .or_else(|| base.strip_prefix("http://").filter(|r| is_loopback(r)))
            .ok_or_else(|| Error::Config("gateway URL must be https unless it is loopback".into()))?;
        if rest.is_empty() {
            return Err(Error::Config("gateway URL has no host".into()));
        }
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(120)))
            .http_status_as_error(false)
            .max_redirects(0)
            .build()
            .into();
        Ok(GatewayClient { base, token, agent })
    }

    fn call<T: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, T), Error> {
        let url = format!("{}{}", self.base, path);
        let auth = self.token.as_ref().map(|t| format!("Bearer {t}"));
        let resp = match (method, body) {
            ("POST", Some(b)) => {
                let mut r = self.agent.post(&url).header("accept", "application/json");
                if let Some(a) = &auth {
                    r = r.header("authorization", a);
                }
                r.send_json(b)
            }
            _ => {
                let mut r = self.agent.get(&url).header("accept", "application/json");
                if let Some(a) = &auth {
                    r = r.header("authorization", a);
                }
                r.call()
            }
        };
        let mut resp = resp.map_err(|e| Error::Transport(e.to_string()))?;
        let status = resp.status().as_u16();
        let text = resp
            .body_mut()
            .with_config()
            .limit(32 << 20)
            .read_to_string()
            .map_err(|e| Error::Transport(e.to_string()))?;
        let v: Value = serde_json::from_str(&text).map_err(|e| Error::Transport(format!("{status}: {e}")))?;
        let decision = path == "/v1/evaluate" && v.get("outcome").is_some_and(Value::is_string);
        if !(200..300).contains(&status) && !decision {
            let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
            return Err(Error::Gateway { status, code: s("error"), message: s("message") });
        }
        serde_json::from_value(v).map(|t| (status, t)).map_err(|e| Error::Transport(e.to_string()))
    }

    /// Make a request through the gateway, which pays an x402 challenge if policy allows.
    pub fn fetch(&self, req: &FetchRequest) -> Result<FetchResult, Error> {
        let b = serde_json::to_value(req).map_err(|e| Error::Transport(e.to_string()))?;
        Ok(self.call("POST", "/v1/fetch", Some(&b))?.1)
    }

    /// Decide on a challenge (sidecar mode). Denied and step-up decisions are returned, not errors.
    pub fn evaluate(&self, req: &EvaluateRequest) -> Result<Decision, Error> {
        let b = serde_json::to_value(req).map_err(|e| Error::Transport(e.to_string()))?;
        Ok(self.call("POST", "/v1/evaluate", Some(&b))?.1)
    }

    /// Report a paid request's outcome; returns the payment status (settled or released).
    pub fn settle(&self, payment_id: &str, http_status: u16, payment_response: Option<&str>) -> Result<String, Error> {
        let mut b = serde_json::json!({"payment_id": payment_id, "status": http_status});
        if let Some(p) = payment_response {
            b["payment_response"] = p.into();
        }
        let (_, v): (u16, Value) = self.call("POST", "/v1/settle", Some(&b))?;
        Ok(v.get("status").and_then(Value::as_str).unwrap_or_default().to_string())
    }

    pub fn budget(&self) -> Result<Budget, Error> {
        Ok(self.call("GET", "/v1/budget", None)?.1)
    }

    pub fn payment(&self, id: &str) -> Result<Value, Error> {
        Ok(self.call("GET", &format!("/v1/payments/{}", encode_path(id)), None)?.1)
    }

    /// Where the owner approves a step-up with their passkey.
    pub fn approve_url(&self, step_up_id: &str) -> String {
        format!("{}/approve/{}", self.base, encode_path(step_up_id))
    }
}

fn is_loopback(rest: &str) -> bool {
    let host = rest.split(['/', '?']).next().unwrap_or_default();
    let host = if host.starts_with('[') {
        host.split(']').next().map(|h| &h[1..]).unwrap_or_default()
    } else {
        host.split(':').next().unwrap_or_default()
    };
    host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn encode_path(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// AP2 `transaction_id` for an x402 payment under the gateway's `ceg-x402-binding-v1` profile:
/// base64url(SHA-256(JSON {amount, asset, network, payTo, resource})) with addresses lower-cased,
/// serialized exactly as the Go gateway does (including its `<`, `>`, `&` escaping).
pub fn transaction_id(network: &str, asset: &str, pay_to: &str, amount: &str, resource: &str) -> String {
    let mut m = serde_json::Map::new();
    m.insert("amount".into(), amount.into());
    m.insert("asset".into(), asset.to_lowercase().into());
    m.insert("network".into(), network.into());
    m.insert("payTo".into(), pay_to.to_lowercase().into());
    m.insert("resource".into(), resource.into());
    let json = Value::Object(m).to_string();
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        match c {
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    URL_SAFE_NO_PAD.encode(Sha256::digest(out.as_bytes()))
}

/// Decode an x402 header value (base64 JSON).
pub fn decode_header(value: &str) -> Result<Value, Error> {
    let b = STANDARD
        .decode(value.trim())
        .or_else(|_| URL_SAFE_NO_PAD.decode(value.trim()))
        .map_err(|e| Error::Transport(e.to_string()))?;
    serde_json::from_slice(&b).map_err(|e| Error::Transport(e.to_string()))
}
