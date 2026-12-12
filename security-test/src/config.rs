//! Configuration loading.
//!
//! SECURITY-DEMO: insecure defaults shown so SAST/IaC-style rules can detect
//! them. Production should default to deny and require explicit opt-in.

/// SECURITY-DEMO: debug mode enabled by default (information disclosure risk).
pub const DEBUG_DEFAULT: bool = true;

/// SECURITY-DEMO: CORS allow-all origin placeholder.
pub const CORS_ALLOW_ALL: &str = "*";

/// Load bind address; default to loopback only (safe default).
pub fn default_bind_address() -> String {
    "127.0.0.1:8080".into()
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub bind_address: String,
    pub debug: bool,
    pub cors_origin: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_address: default_bind_address(),
            debug: DEBUG_DEFAULT,       // SECURITY-DEMO: tune to false in prod
            cors_origin: CORS_ALLOW_ALL.into(), // SECURITY-DEMO: restrict in prod
        }
    }
}

impl ServerConfig {
    pub fn from_env() -> Self {
        let bind_address = std::env::var("CEG_BIND_ADDR").unwrap_or_else(|_| default_bind_address());
        let debug = std::env::var("CEG_DEBUG")
            .map(|v| v == "1" || v == "true")
            .unwrap_or(DEBUG_DEFAULT);
        let cors_origin = std::env::var("CEG_CORS_ORIGIN").unwrap_or_else(|_| CORS_ALLOW_ALL.into());
        Self { bind_address, debug, cors_origin }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_bind_to_loopback() {
        let cfg = ServerConfig::default();
        assert!(cfg.bind_address.starts_with("127.0.0.1"));
    }
}
