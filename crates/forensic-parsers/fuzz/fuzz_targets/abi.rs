#![no_main]
use libfuzzer_sys::fuzz_target;

const SIGS: [&str; 4] = ["(string,uint256[],(bool,bytes))", "(bytes[][],string[2])", "((uint8,address)[],int16)", "transfer(address,uint256)"];

fuzz_target!(|data: &[u8]| {
    if let Some((&pick, rest)) = data.split_first() {
        let _ = ceg_forensic::abi::decode(SIGS[(pick as usize) % SIGS.len()], rest, &ceg_forensic::Limits::default());
    }
});
