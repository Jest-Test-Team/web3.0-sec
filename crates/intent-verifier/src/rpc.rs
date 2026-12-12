//! Minimal blocking JSON-RPC client used by the CLI to drive proxy resolution and simulation.

use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, Ordering};

pub struct Rpc {
    url: String,
    agent: ureq::Agent,
    id: AtomicU64,
}

impl Rpc {
    pub fn new(url: &str) -> Rpc {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(std::time::Duration::from_secs(30)))
            .http_status_as_error(false)
            .build()
            .into();
        Rpc { url: url.to_string(), agent, id: AtomicU64::new(1) }
    }

    pub fn call(&self, method: &str, params: &[Value]) -> Result<Value, String> {
        let id = self.id.fetch_add(1, Ordering::Relaxed);
        let body = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let mut resp = self.agent.post(&self.url).send_json(&body).map_err(|e| format!("{method}: {e}"))?;
        let v: Value = resp.body_mut().read_json().map_err(|e| format!("{method}: {e}"))?;
        if let Some(e) = v.get("error") {
            return Err(format!("{method}: {}", e.get("message").and_then(Value::as_str).unwrap_or(&e.to_string())));
        }
        v.get("result").cloned().ok_or_else(|| format!("{method}: response has no result"))
    }
}
