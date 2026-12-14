//! `supplychain.*` operations (H7 Smart Contract Supply Chain Scanner). The host reads the
//! project files; the scan itself is the pure Rust function shared with the native binary.

use ceg_supply_chain::{Input, sarif, scan};
use ceg_wasm_abi::Registry;

pub fn ops(r: Registry) -> Registry {
    r.op("supplychain.scan", |i: Input| Ok(scan(&i)))
        .op("supplychain.scan_sarif", |i: Input| Ok(sarif::to_sarif(&scan(&i), env!("CARGO_PKG_VERSION"))))
        .op("supplychain.wanted", |paths: Vec<String>| {
            Ok(paths.into_iter().filter(|p| ceg_supply_chain::wanted(p)).collect::<Vec<_>>())
        })
        .op("supplychain.skip_dirs", |_: serde_json::Value| Ok(ceg_supply_chain::SKIP_DIRS))
}
