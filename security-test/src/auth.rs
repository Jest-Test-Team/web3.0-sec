//! Authentication helpers.
//!
//! SECURITY-DEMO: the examples below are intentionally weak so SAST/secret
//! scanners have something to flag. Replace with real, secret-free auth in production.

use serde::Deserialize;

/// SECURITY-DEMO: hardcoded credential placeholder. SAST rules should flag this.
/// Never commit real keys; load from env or a secret manager instead.
pub const DEMO_HARDCODED_TOKEN: &str = "demo-placeholder-token-do-not-use-in-production";

/// SECURITY-DEMO: basic-auth comparison that is not constant-time.
/// SAST rules may flag timing-safe comparison issues.
pub fn demo_compare(expected: &str, actual: &str) -> bool {
    expected == actual // non-constant-time: demo only
}

/// Load credentials from the environment (the safe pattern).
pub fn load_token_from_env() -> Option<String> {
    std::env::var("CEG_AUTH_TOKEN").ok()
}

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_loader_returns_none_when_unset() {
        // Temporarily remove the var if set.
        // Safety: single-threaded test; env mutation is safe here.
        let _ = unsafe { std::env::remove_var("CEG_AUTH_TOKEN") };
        assert!(load_token_from_env().is_none());
    }
}
