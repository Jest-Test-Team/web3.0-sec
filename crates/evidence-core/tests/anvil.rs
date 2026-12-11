//! Live check against a local anvil node (skipped unless CEG_IT=1): our RLP/trie code must
//! reproduce the node's block hash, transactionsRoot, receiptsRoot and verify eth_getProof.
use ceg_evidence::{eth, keccak256, trie};
use serde_json::{Value, json};

fn rpc(method: &str, params: Value) -> Value {
    let url = std::env::var("CEG_ANVIL_URL").unwrap_or_else(|_| "http://127.0.0.1:8545".into());
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let mut resp = ureq::post(&url).send_json(&body).expect("anvil reachable");
    let v: Value = resp.body_mut().read_json().unwrap();
    if let Some(err) = v.get("error") {
        panic!("{method}: {err}");
    }
    v["result"].clone()
}

#[test]
fn anvil_block_roots_and_proofs() {
    if std::env::var("CEG_IT").as_deref() != Ok("1") {
        eprintln!("skipped: set CEG_IT=1 with anvil running");
        return;
    }
    let accounts = rpc("eth_accounts", json!([]));
    let (a0, a1) = (accounts[0].as_str().unwrap(), accounts[1].as_str().unwrap());
    // mine several txs (plain transfer, log-emitting deploy, failing call) into one block
    rpc("evm_setAutomine", json!([false]));
    rpc("evm_setIntervalMining", json!([0]));
    let mut hashes = vec![];
    hashes.push(rpc("eth_sendTransaction", json!([{"from": a0, "to": a1, "value": "0xde0b6b3a7640000"}])));
    let topic = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
    let code = format!("0x7f{:064x}6000527f{:0>64}7f{:0>64}7f{topic}60206000a300", 1_500_000u64, &a1[2..], &a0[2..]);
    hashes.push(rpc("eth_sendTransaction", json!([{"from": a1, "data": code}])));
    hashes.push(rpc("eth_sendTransaction", json!([{"from": a0, "data": "0xfe", "gas": "0x10000"}]))); // INVALID opcode -> status 0
    for i in 0..12 {
        hashes.push(rpc("eth_sendTransaction", json!([{"from": a0, "to": a1, "value": format!("0x{:x}", i + 1)}])));
    }
    rpc("evm_mine", json!([]));
    rpc("evm_setAutomine", json!([true]));
    rpc("evm_setIntervalMining", json!([1]));

    let receipt0 = rpc("eth_getTransactionReceipt", json!([hashes[0]]));
    let block = rpc("eth_getBlockByHash", json!([receipt0["blockHash"], false]));
    let header = eth::header_rlp(&block).unwrap();
    assert_eq!(eth::to_hex(&keccak256(&header)), block["hash"].as_str().unwrap(), "header hash");
    let h = eth::decode_header(&header).unwrap();

    let txs: Vec<Vec<u8>> = block["transactions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| eth::hex_bytes(rpc("eth_getRawTransactionByHash", json!([t])).as_str().unwrap()).unwrap())
        .collect();
    assert!(txs.len() >= 15, "expected a multi-tx block, got {}", txs.len());
    assert_eq!(eth::list_root(&txs), h.transactions_root, "transactionsRoot");

    let receipts: Vec<Vec<u8>> = rpc("eth_getBlockReceipts", json!([block["hash"]]))
        .as_array()
        .unwrap()
        .iter()
        .map(|r| eth::receipt_bytes(r).unwrap())
        .collect();
    assert_eq!(eth::list_root(&receipts), h.receipts_root, "receiptsRoot");
    let statuses: Vec<_> = receipts.iter().map(|r| eth::decode_receipt(r).unwrap().success).collect();
    assert!(statuses.contains(&Some(false)) && statuses.contains(&Some(true)));

    for i in [0u64, 1, 2, (txs.len() - 1) as u64] {
        let (root, proof) = eth::list_proof(&txs, i);
        assert_eq!(root, h.transactions_root);
        assert_eq!(trie::verify_proof(&root, &trie::index_key(i), &proof).unwrap().unwrap(), txs[i as usize]);
        let (rroot, rproof) = eth::list_proof(&receipts, i);
        assert_eq!(trie::verify_proof(&rroot, &trie::index_key(i), &rproof).unwrap().unwrap(), receipts[i as usize]);
    }

    // account proof from the node itself
    let p = rpc("eth_getProof", json!([a1, [], block["number"]]));
    let proof: Vec<Vec<u8>> =
        p["accountProof"].as_array().unwrap().iter().map(|n| eth::hex_bytes(n.as_str().unwrap()).unwrap()).collect();
    let leaf = trie::verify_proof(&h.state_root, &keccak256(&eth::hex_bytes(a1).unwrap()), &proof)
        .unwrap()
        .expect("account exists");
    let acct = eth::decode_account(&leaf).unwrap();
    assert_eq!(
        eth::to_hex(&acct.balance).trim_start_matches("0x").trim_start_matches('0'),
        p["balance"].as_str().unwrap().trim_start_matches("0x")
    );
    assert_eq!(acct.nonce, eth::qty_u64(p["nonce"].as_str().unwrap()).unwrap());
    // absence: a never-used address
    let none = "0x000000000000000000000000000000000000c0de";
    let p2 = rpc("eth_getProof", json!([none, [], block["number"]]));
    let proof2: Vec<Vec<u8>> =
        p2["accountProof"].as_array().unwrap().iter().map(|n| eth::hex_bytes(n.as_str().unwrap()).unwrap()).collect();
    assert_eq!(trie::verify_proof(&h.state_root, &keccak256(&eth::hex_bytes(none).unwrap()), &proof2).unwrap(), None);

    if std::env::var("CEG_CAPTURE").as_deref() == Ok("1") {
        let raw: Vec<String> = txs.iter().map(|t| eth::to_hex(t)).collect();
        let fixture = json!({
            "source": "anvil (local devnet, chain id 31337); captured by tests/anvil.rs with CEG_CAPTURE=1",
            "chain_id": 31337,
            "block": block,
            "raw_txs": raw,
            "receipts": rpc("eth_getBlockReceipts", json!([block["hash"]])),
            "tx_hashes": block["transactions"],
            "account_proof": p,
            "absent_account_proof": p2,
        });
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/anvil-block.json");
        std::fs::create_dir_all(std::path::Path::new(path).parent().unwrap()).unwrap();
        std::fs::write(path, serde_json::to_string_pretty(&fixture).unwrap()).unwrap();
    }
}
