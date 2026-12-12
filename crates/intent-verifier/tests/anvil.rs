//! Integration tests against a local anvil node (`make it`, CEG_IT=1).
//! Uses anvil_setCode / anvil_setStorageAt, so no compiler is needed.
#![cfg(feature = "rpc")]

use ceg_intent::proxy::{self, SLOT_1967_IMPL};
use ceg_intent::rpc::Rpc;
use ceg_intent::simulate::{self, NATIVE};
use ceg_intent::tx::Tx;
use num_bigint::BigInt;
use serde_json::json;

fn rpc() -> Option<Rpc> {
    if std::env::var("CEG_IT").as_deref() != Ok("1") {
        eprintln!("skipping: set CEG_IT=1 with anvil running");
        return None;
    }
    Some(Rpc::new(&std::env::var("CEG_ANVIL_URL").unwrap_or_else(|_| "http://127.0.0.1:8545".into())))
}

#[test]
fn resolves_eip1967_proxy_on_anvil() {
    let Some(c) = rpc() else { return };
    let proxy_addr = "0x00000000000000000000000000000000c0ffee01";
    let impl_addr = "0x00000000000000000000000000000000c0ffee02";
    c.call("anvil_setCode", &[json!(proxy_addr), json!("0x363d3d373d3d3d363d7f")]).unwrap();
    c.call("anvil_setCode", &[json!(impl_addr), json!("0x600160005260206000f3")]).unwrap();
    c.call(
        "anvil_setStorageAt",
        &[json!(proxy_addr), json!(SLOT_1967_IMPL), json!(format!("0x{:0>64}", &impl_addr[2..]))],
    )
    .unwrap();
    let r = proxy::resolve_with(proxy_addr, "latest", |m, p| c.call(m, p)).unwrap();
    assert!(r.is_proxy);
    assert_eq!(r.implementation, impl_addr);
    assert_eq!(r.chain[0].kind, "eip1967");
}

#[test]
fn simulates_native_transfer_on_anvil() {
    let Some(c) = rpc() else { return };
    let from = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"; // anvil account 0
    let to = "0x00000000000000000000000000000000c0ffee03";
    let tx: Tx = serde_json::from_value(json!({"from": from, "to": to, "value": "1000000000000000000"})).unwrap();
    let e = simulate::simulate_with(&tx, "latest", |m, p| c.call(m, p)).unwrap();
    assert!(e.success, "{e:?}");
    assert_eq!(e.delta_of(to, NATIVE), BigInt::from(1_000_000_000_000_000_000u64), "{e:?}");
    assert_eq!(e.delta_of(from, NATIVE), BigInt::from(-1_000_000_000_000_000_000i64));

    // A call into code that reverts is reported as such.
    let rev = "0x00000000000000000000000000000000c0ffee04";
    c.call("anvil_setCode", &[json!(rev), json!("0x60006000fd")]).unwrap();
    let tx: Tx = serde_json::from_value(json!({"from": from, "to": rev, "data": "0x12345678"})).unwrap();
    let e = simulate::simulate_with(&tx, "latest", |m, p| c.call(m, p)).unwrap();
    assert!(!e.success);
}
