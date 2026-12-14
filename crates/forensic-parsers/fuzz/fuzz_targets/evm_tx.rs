#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = ceg_forensic::evm_tx::parse(data, &ceg_forensic::Limits::default());
});
