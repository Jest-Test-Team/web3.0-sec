//! JSON-in/JSON-out WebAssembly ABI shared by every ChainEvidence Guard module.
//!
//! A product registers its operations in a [`Registry`]; [`export_abi!`] emits the
//! `ceg_alloc` / `ceg_free` / `ceg_call` exports. [`Registry::dispatch`] is plain Rust, so
//! operations are unit-tested natively without a WASM runtime.

use ceg_types::AbiError;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

/// ABI revision. Hosts refuse modules with a different major revision.
pub const ABI_VERSION: &str = "1.0";

type Handler = Box<dyn Fn(&[u8]) -> Result<Value, AbiError> + Send + Sync>;

/// Named JSON operations.
#[derive(Default)]
pub struct Registry {
    ops: Vec<(&'static str, Handler)>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a typed operation: input is deserialized from JSON, output serialized back.
    pub fn op<I, O, F>(mut self, name: &'static str, f: F) -> Self
    where
        I: DeserializeOwned,
        O: Serialize,
        F: Fn(I) -> Result<O, AbiError> + Send + Sync + 'static,
    {
        self.ops.push((
            name,
            Box::new(move |input: &[u8]| {
                let parsed: I = serde_json::from_slice(input).map_err(|e| err("invalid_input", e))?;
                let out = f(parsed)?;
                serde_json::to_value(out).map_err(|e| err("serialize", e))
            }),
        ));
        self
    }

    pub fn names(&self) -> Vec<&'static str> {
        let mut n: Vec<_> = self.ops.iter().map(|(n, _)| *n).collect();
        n.extend(["abi.version", "abi.ops"]);
        n.sort_unstable();
        n
    }

    /// Run `op` on `input` and return the response envelope as JSON bytes.
    pub fn dispatch(&self, op: &str, input: &[u8]) -> Vec<u8> {
        let result = match op {
            "abi.version" => Ok(json!({ "abi": ABI_VERSION, "module": env!("CARGO_PKG_VERSION") })),
            "abi.ops" => Ok(json!(self.names())),
            _ => match self.ops.iter().find(|(n, _)| *n == op) {
                Some((_, h)) => h(input),
                None => Err(AbiError { code: "unknown_op".into(), message: format!("unknown operation `{op}`") }),
            },
        };
        let envelope = match result {
            Ok(v) => json!({ "ok": v }),
            Err(e) => json!({ "err": e }),
        };
        serde_json::to_vec(&envelope).expect("envelope serializes")
    }
}

/// Build an [`AbiError`] from any displayable error.
pub fn err(code: &str, e: impl std::fmt::Display) -> AbiError {
    AbiError { code: code.into(), message: e.to_string() }
}

/// Emit the WASM exports for a registry constructor `fn() -> Registry`.
#[macro_export]
macro_rules! export_abi {
    ($build:path) => {
        static REGISTRY: ::std::sync::OnceLock<$crate::Registry> = ::std::sync::OnceLock::new();

        #[unsafe(no_mangle)]
        pub extern "C" fn ceg_alloc(len: u32) -> u32 {
            let mut buf = ::std::vec::Vec::<u8>::with_capacity(len as usize);
            let ptr = buf.as_mut_ptr();
            ::std::mem::forget(buf);
            ptr as u32
        }

        /// # Safety
        /// `ptr`/`len` must come from `ceg_alloc` or a `ceg_call` result and be freed once.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn ceg_free(ptr: u32, len: u32) {
            if ptr != 0 {
                drop(unsafe { ::std::vec::Vec::from_raw_parts(ptr as *mut u8, 0, len as usize) });
            }
        }

        /// # Safety
        /// Both buffers must be valid guest memory written by the host.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn ceg_call(op_ptr: u32, op_len: u32, in_ptr: u32, in_len: u32) -> u64 {
            let op = unsafe { ::std::slice::from_raw_parts(op_ptr as *const u8, op_len as usize) };
            let input = unsafe { ::std::slice::from_raw_parts(in_ptr as *const u8, in_len as usize) };
            let op = ::std::str::from_utf8(op).unwrap_or("");
            let mut out = REGISTRY.get_or_init($build).dispatch(op, input);
            out.shrink_to_fit();
            let (ptr, len) = (out.as_mut_ptr() as u64, out.len() as u64);
            ::std::mem::forget(out);
            (ptr << 32) | len
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg() -> Registry {
        Registry::new().op("math.double", |x: f64| Ok::<_, AbiError>(x * 2.0))
    }

    fn call(op: &str, input: &str) -> Value {
        serde_json::from_slice(&reg().dispatch(op, input.as_bytes())).unwrap()
    }

    #[test]
    fn ok_envelope() {
        assert_eq!(call("math.double", "21"), json!({ "ok": 42.0 }));
    }

    #[test]
    fn error_envelopes() {
        assert_eq!(call("nope", "{}")["err"]["code"], "unknown_op");
        assert_eq!(call("math.double", "\"x\"")["err"]["code"], "invalid_input");
    }

    #[test]
    fn builtins() {
        assert_eq!(call("abi.version", "null")["ok"]["abi"], ABI_VERSION);
        assert_eq!(call("abi.ops", "null")["ok"], json!(["abi.ops", "abi.version", "math.double"]));
    }
}
