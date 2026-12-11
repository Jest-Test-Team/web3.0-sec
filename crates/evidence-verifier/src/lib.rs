//! Offline verifier for `ceg-evidence/1` bundles.
//!
//! Each check is reported separately as `pass`, `warn` or `fail`. A bundle is **valid** when no
//! check fails. It is **anchored** when every on-chain item traces, through header hashes and
//! parent links, to a block hash the verifier trusts independently, such as one checked against
//! several RPC providers, a block explorer, or a light client.
//!
//! Without an anchor, the proofs only show that the bundle agrees with itself. They do not show
//! that the chain recorded the data.
//!
//! What the checks cannot show:
//! - A state proof shows an account's balance at a block, not that a given transaction happened.
//! - Observed intel claims (labels, risk) have provenance only; nothing on-chain can prove them.
//! - Finality is what the collecting node reported when the evidence was collected.

pub mod der;
#[cfg(feature = "rfc3161")]
pub mod rfc3161;

use ceg_evidence::bundle::*;
use ceg_evidence::rlp::{self, Item};
use ceg_evidence::{eth, keccak256, trie};
use ceg_signing::{TrustStore, VerifyPolicy};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// A block hash trusted out of band.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    pub chain_id: u64,
    pub block_hash: String,
    /// Where the anchor came from (e.g. "light client", "3 RPC providers agreed").
    #[serde(default)]
    pub source: String,
}

impl std::str::FromStr for Anchor {
    type Err = String;
    /// `chain_id:0xhash[:source]`
    fn from_str(s: &str) -> Result<Self, String> {
        let mut it = s.splitn(3, ':');
        let chain_id = it.next().and_then(|c| c.parse().ok()).ok_or("anchor must be chain_id:0xhash")?;
        let block_hash = it.next().ok_or("anchor must be chain_id:0xhash")?.to_ascii_lowercase();
        if block_hash.len() != 66 || !block_hash.starts_with("0x") {
            return Err("anchor hash must be 0x + 64 hex".into());
        }
        Ok(Anchor { chain_id, block_hash, source: it.next().unwrap_or("cli").into() })
    }
}

#[derive(Default)]
pub struct VerifyOptions {
    pub anchors: Vec<Anchor>,
    /// Trusted signer keys; None skips signature trust evaluation (reported as warn).
    pub trust: Option<TrustStore>,
    pub policy: VerifyPolicy,
    /// Pinned TSA certificates (DER) for RFC 3161 tokens.
    pub tsa_certs: Vec<Vec<u8>>,
    /// Bytes of attached files by item name, for hash checks.
    pub files: BTreeMap<String, Vec<u8>>,
    pub require_anchor: bool,
    pub require_signature: bool,
    pub require_timestamp: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Check {
    pub subject: String,
    pub check: String,
    pub status: Status,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub bundle_id: String,
    pub digest: Option<String>,
    pub valid: bool,
    pub anchored: bool,
    pub signed: bool,
    pub timestamped: bool,
    pub facts: usize,
    pub inferences: usize,
    pub observed_claims: usize,
    pub checks: Vec<Check>,
}

impl Report {
    pub fn failures(&self) -> impl Iterator<Item = &Check> {
        self.checks.iter().filter(|c| c.status == Status::Fail)
    }
}

struct Ctx {
    checks: Vec<Check>,
}

impl Ctx {
    fn push(&mut self, subject: &str, check: &str, status: Status, detail: impl Into<String>) {
        self.checks.push(Check { subject: subject.into(), check: check.into(), status, detail: detail.into() });
    }
    fn result(&mut self, subject: &str, check: &str, r: Result<String, String>) -> bool {
        match r {
            Ok(d) => {
                self.push(subject, check, Status::Pass, d);
                true
            }
            Err(d) => {
                self.push(subject, check, Status::Fail, d);
                false
            }
        }
    }
}

/// Lowercase Debug name of a unit enum.
fn lc(v: impl std::fmt::Debug) -> String {
    format!("{v:?}").to_lowercase()
}

fn hexs(s: &[String]) -> Result<Vec<Vec<u8>>, String> {
    s.iter().map(|x| eth::hex_bytes(x).map_err(|e| e.to_string())).collect()
}

struct HeaderEntry {
    header: eth::Header,
    chain_id: u64,
}

/// Verify a bundle. Never panics on malformed input.
pub fn verify(bundle: &EvidenceBundle, opts: &VerifyOptions) -> Report {
    let mut cx = Ctx { checks: vec![] };
    let b = "bundle";
    if bundle.spec != SPEC {
        cx.push(b, "spec", Status::Fail, format!("unsupported spec {:?}, expected {SPEC}", bundle.spec));
    }
    // --- digest
    let digest = match bundle.compute_digest() {
        Ok(d) => d,
        Err(e) => {
            cx.push(b, "digest", Status::Fail, format!("cannot canonicalize: {e}"));
            String::new()
        }
    };
    match &bundle.digest {
        Some(d) if *d == digest => cx.push(b, "digest", Status::Pass, format!("sha256 {d}")),
        Some(d) => cx.push(b, "digest", Status::Fail, format!("content hashes to {digest}, bundle claims {d}")),
        None => cx.push(b, "digest", Status::Fail, "bundle is not sealed"),
    }
    let mut ids = HashMap::new();
    for it in &bundle.items {
        if ids.insert(it.id.as_str(), ()).is_some() {
            cx.push(&it.id, "unique-id", Status::Fail, "duplicate item id");
        }
    }

    // --- headers
    let mut headers: HashMap<String, HeaderEntry> = HashMap::new();
    for it in &bundle.items {
        if let ItemKind::BlockHeader { chain_id, number, hash, header_rlp, finality, .. } = &it.kind {
            let r = (|| {
                let rlp = eth::hex_bytes(header_rlp).map_err(|e| e.to_string())?;
                let h = eth::decode_header(&rlp).map_err(|e| e.to_string())?;
                if eth::to_hex(&h.hash) != hash.to_ascii_lowercase() {
                    return Err(format!("header RLP hashes to {}, item claims {hash}", eth::to_hex(&h.hash)));
                }
                if h.number != *number {
                    return Err(format!("header number {} != claimed {number}", h.number));
                }
                if it.id != format!("block:{}", eth::to_hex(&h.hash)) {
                    return Err("item id does not match header hash".into());
                }
                headers.insert(eth::to_hex(&h.hash), HeaderEntry { header: h, chain_id: *chain_id });
                Ok(format!("block {number} {hash}"))
            })();
            cx.result(&it.id, "header-hash", r);
            let st = if finality.status == FinalityStatus::Finalized { Status::Pass } else { Status::Warn };
            cx.push(
                &it.id,
                "finality",
                st,
                format!("{} at {} (as reported by the collecting node)", lc(finality.status), finality.checked_at),
            );
        }
    }
    // --- anchoring: anchored hashes, then propagate to ancestors via parent links
    let mut anchored: HashMap<String, String> = HashMap::new();
    for a in &opts.anchors {
        if let Some(h) = headers.get(&a.block_hash.to_ascii_lowercase())
            && h.chain_id == a.chain_id
        {
            anchored.insert(a.block_hash.to_ascii_lowercase(), a.source.clone());
        }
    }
    loop {
        let mut grew = false;
        for (hash, e) in &headers {
            let parent = eth::to_hex(&e.header.parent_hash);
            if let Some(src) = anchored.get(hash).cloned()
                && headers.get(&parent).is_some_and(|p| p.chain_id == e.chain_id)
                && !anchored.contains_key(&parent)
            {
                anchored.insert(parent, format!("ancestor of anchored block via parentHash ({src})"));
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    for hash in headers.keys() {
        let subject = format!("block:{hash}");
        match anchored.get(hash) {
            Some(src) => cx.push(&subject, "anchor", Status::Pass, format!("trusted: {src}")),
            None => cx.push(
                &subject,
                "anchor",
                if opts.require_anchor { Status::Fail } else { Status::Warn },
                "no trusted anchor: proofs are internally consistent but not tied to the canonical chain",
            ),
        }
    }

    // --- transactions and accounts
    for it in &bundle.items {
        match &it.kind {
            ItemKind::Transaction {
                chain_id,
                tx_hash,
                block_hash,
                index,
                raw_tx,
                receipt,
                tx_proof,
                receipt_proof,
                ..
            } => {
                let Some(h) = headers.get(&block_hash.to_ascii_lowercase()) else {
                    cx.push(&it.id, "inclusion", Status::Fail, format!("block {block_hash} is not in the bundle"));
                    continue;
                };
                if h.chain_id != *chain_id {
                    cx.push(&it.id, "chain-id", Status::Fail, "transaction and block chain ids differ");
                }
                let r = (|| {
                    let raw = eth::hex_bytes(raw_tx).map_err(|e| e.to_string())?;
                    if eth::to_hex(&keccak256(&raw)) != tx_hash.to_ascii_lowercase()
                        || it.id != format!("tx:{}", tx_hash.to_ascii_lowercase())
                    {
                        return Err("raw transaction does not hash to tx_hash".into());
                    }
                    let got =
                        trie::verify_proof(&h.header.transactions_root, &trie::index_key(*index), &hexs(tx_proof)?)
                            .map_err(|e| e.to_string())?;
                    if got.as_deref() != Some(raw.as_slice()) {
                        return Err(format!(
                            "transactionsRoot proof does not contain this transaction at index {index}"
                        ));
                    }
                    Ok(format!("index {index} in transactionsRoot of block {}", h.header.number))
                })();
                cx.result(&it.id, "tx-inclusion", r);
                let r = (|| {
                    let rc = eth::hex_bytes(receipt).map_err(|e| e.to_string())?;
                    let got =
                        trie::verify_proof(&h.header.receipts_root, &trie::index_key(*index), &hexs(receipt_proof)?)
                            .map_err(|e| e.to_string())?;
                    if got.as_deref() != Some(rc.as_slice()) {
                        return Err("receiptsRoot proof does not contain this receipt".into());
                    }
                    let info = eth::decode_receipt(&rc).map_err(|e| e.to_string())?;
                    Ok(format!(
                        "status {} with {} logs",
                        match info.success {
                            Some(true) => "success",
                            Some(false) => "reverted",
                            None => "pre-byzantium",
                        },
                        info.log_count
                    ))
                })();
                cx.result(&it.id, "receipt-inclusion", r);
            }
            ItemKind::Account { chain_id, address, block_hash, account_proof, balance, nonce, storage, .. } => {
                let Some(h) = headers.get(&block_hash.to_ascii_lowercase()) else {
                    cx.push(&it.id, "account-proof", Status::Fail, format!("block {block_hash} is not in the bundle"));
                    continue;
                };
                if h.chain_id != *chain_id {
                    cx.push(&it.id, "chain-id", Status::Fail, "account and block chain ids differ");
                }
                let r = (|| {
                    let addr = eth::hex_bytes(address).map_err(|e| e.to_string())?;
                    if addr.len() != 20
                        || it.id
                            != format!("account:{}@{}", address.to_ascii_lowercase(), block_hash.to_ascii_lowercase())
                    {
                        return Err("bad address or item id".into());
                    }
                    let leaf = trie::verify_proof(&h.header.state_root, &keccak256(&addr), &hexs(account_proof)?)
                        .map_err(|e| e.to_string())?;
                    let claimed_balance: Vec<u8> = eth::hex_bytes(balance)
                        .map_err(|e| e.to_string())?
                        .into_iter()
                        .skip_while(|x| *x == 0)
                        .collect();
                    let acct = match &leaf {
                        Some(l) => eth::decode_account(l).map_err(|e| e.to_string())?,
                        None => eth::Account {
                            nonce: 0,
                            balance: vec![],
                            storage_root: trie::EMPTY_ROOT,
                            code_hash: keccak256(&[]),
                        },
                    };
                    if acct.balance != claimed_balance || acct.nonce != *nonce {
                        return Err(format!(
                            "proven balance/nonce (0x{}, {}) differ from claimed ({balance}, {nonce})",
                            hex::encode(&acct.balance),
                            acct.nonce
                        ));
                    }
                    for s in storage {
                        let slot = eth::hex_bytes(&s.key).map_err(|e| e.to_string())?;
                        let mut k = [0u8; 32];
                        if slot.len() > 32 {
                            return Err("storage key longer than 32 bytes".into());
                        }
                        k[32 - slot.len()..].copy_from_slice(&slot);
                        let got = trie::verify_proof(&acct.storage_root, &keccak256(&k), &hexs(&s.proof)?)
                            .map_err(|e| e.to_string())?;
                        let claimed = Item::quantity(&eth::hex_bytes(&s.value).map_err(|e| e.to_string())?);
                        let proven = match got {
                            Some(v) => rlp::decode(&v).map_err(|e| e.to_string())?,
                            None => Item::bytes(vec![]),
                        };
                        if proven != claimed {
                            return Err(format!("storage slot {} value differs from proof", s.key));
                        }
                    }
                    Ok(format!(
                        "{} at block {} (balance 0x{}, nonce {}, {} storage slots); state proof is not proof of any transaction",
                        if leaf.is_some() { "account exists" } else { "account absent" },
                        h.header.number,
                        hex::encode(&acct.balance),
                        acct.nonce,
                        storage.len()
                    ))
                })();
                cx.result(&it.id, "account-proof", r);
            }
            ItemKind::File { name, sha256, size, .. } => match opts.files.get(name) {
                Some(bytes) => {
                    let ok = ceg_signing::sha256_hex(bytes) == *sha256 && bytes.len() as u64 == *size;
                    cx.result(
                        &it.id,
                        "file-hash",
                        if ok {
                            Ok(format!("sha256 {sha256}"))
                        } else {
                            Err("file content does not match recorded hash".into())
                        },
                    );
                }
                None => cx.push(&it.id, "file-hash", Status::Warn, "file not supplied; hash recorded only"),
            },
            ItemKind::Intel { op, .. } => {
                let st = if it.provenance.is_empty() { Status::Fail } else { Status::Pass };
                cx.push(
                    &it.id,
                    "provenance",
                    st,
                    format!(
                        "observed claim '{op}' from {}; not provable on-chain",
                        it.provenance.iter().map(|p| p.provider.as_str()).collect::<Vec<_>>().join(", ")
                    ),
                );
            }
            ItemKind::BlockHeader { .. } => {}
        }
    }

    // --- assertions
    let (mut facts, mut inferences) = (0, 0);
    for a in &bundle.assertions {
        let r = (|| {
            if !(0.0..=1.0).contains(&a.confidence) {
                return Err("confidence outside 0..=1".to_string());
            }
            for s in &a.supports {
                let item = bundle.item(s).ok_or_else(|| format!("cites missing item {s}"))?;
                if a.basis == Basis::Fact && !item.kind.is_verifiable() {
                    return Err(format!("fact rests on observed claim {s}"));
                }
            }
            if a.basis == Basis::Fact && a.confidence != 1.0 {
                return Err("fact with confidence below 1.0".into());
            }
            if a.supports.is_empty() {
                return Err("assertion cites no evidence".into());
            }
            Ok(format!("{} ({:.2}) supported by {} item(s)", lc(a.basis), a.confidence, a.supports.len()))
        })();
        if cx.result(&a.id, "assertion", r) {
            match a.basis {
                Basis::Fact => facts += 1,
                Basis::Inference => inferences += 1,
            }
        }
    }

    // --- custody
    let mut prev: Option<String> = None;
    let mut sealed_seen = false;
    for (i, ev) in bundle.custody.iter().enumerate() {
        let subject = format!("custody:{}", ev.seq);
        let r = (|| {
            if ev.seq != i as u64 {
                return Err(format!("sequence gap: expected {i}"));
            }
            if ev.prev != prev {
                return Err("prev does not link to the previous event".into());
            }
            let h = ev.compute_hash().map_err(|e| e.to_string())?;
            if h != ev.hash {
                return Err("event hash mismatch (event altered)".into());
            }
            if ev.action == CustodyAction::Sealed {
                sealed_seen = true;
            }
            match &ev.bundle_digest {
                Some(d) if *d != digest => return Err("event refers to a different bundle digest".into()),
                None if sealed_seen => return Err("event after sealing lacks the bundle digest".into()),
                _ => {}
            }
            Ok(format!("{} by {} at {}", lc(ev.action), ev.actor, ev.at))
        })();
        cx.result(&subject, "custody-link", r);
        if let (Some(sig), Some(trust)) = (&ev.signature, &opts.trust) {
            let rep = trust.verify_set(
                CUSTODY_CONTEXT,
                ev.hash.as_bytes(),
                std::slice::from_ref(sig),
                &VerifyPolicy { min_signatures: 1, ..opts.policy.clone() },
            );
            cx.result(
                &subject,
                "custody-signature",
                if rep.ok {
                    Ok(format!("signed by {}", sig.kid))
                } else {
                    Err(rep
                        .checks
                        .iter()
                        .filter_map(|c| c.error.clone())
                        .chain(rep.policy_failures)
                        .collect::<Vec<_>>()
                        .join("; "))
                },
            );
        }
        prev = Some(ev.hash.clone());
    }
    if bundle.custody.is_empty() {
        cx.push(b, "custody", Status::Warn, "no chain-of-custody events");
    }

    // --- signatures
    let mut signed = false;
    match (&opts.trust, bundle.signatures.is_empty()) {
        (_, true) => cx.push(
            b,
            "signatures",
            if opts.require_signature { Status::Fail } else { Status::Warn },
            "bundle is unsigned",
        ),
        (None, false) => cx.push(
            b,
            "signatures",
            if opts.require_signature { Status::Fail } else { Status::Warn },
            format!("{} signature(s) present but no trust store supplied", bundle.signatures.len()),
        ),
        (Some(trust), false) => {
            let rep = trust.verify_set(SIGN_CONTEXT, digest.as_bytes(), &bundle.signatures, &opts.policy);
            signed = rep.ok;
            let detail = if rep.ok {
                format!(
                    "{} valid signature(s): {}",
                    rep.valid_signatures,
                    rep.checks
                        .iter()
                        .filter(|c| c.valid)
                        .map(|c| c.signer.clone().unwrap_or_else(|| c.kid.clone()))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            } else {
                rep.checks
                    .iter()
                    .filter_map(|c| c.error.as_ref().map(|e| format!("{}: {e}", c.kid)))
                    .chain(rep.policy_failures.clone())
                    .collect::<Vec<_>>()
                    .join("; ")
            };
            cx.push(b, "signatures", if rep.ok { Status::Pass } else { Status::Fail }, detail);
        }
    }

    // --- timestamps
    let mut timestamped = false;
    for (i, t) in bundle.timestamps.iter().enumerate() {
        let subject = format!("timestamp:{i}");
        #[cfg(feature = "rfc3161")]
        {
            use base64::Engine as _;
            if t.kind != "rfc3161" {
                cx.push(&subject, "timestamp", Status::Fail, format!("unsupported timestamp kind {}", t.kind));
                continue;
            }
            let r = (|| {
                let tok = base64::engine::general_purpose::STANDARD.decode(&t.token).map_err(|e| e.to_string())?;
                let mut d = [0u8; 32];
                hex::decode_to_slice(&digest, &mut d).map_err(|e| e.to_string())?;
                if opts.tsa_certs.is_empty() {
                    return Err("no pinned TSA certificate supplied".into());
                }
                let info = rfc3161::verify(&tok, &d, &opts.tsa_certs).map_err(|e| e.to_string())?;
                Ok(format!("{} at {} (policy {})", t.tsa, info.gen_time, info.policy))
            })();
            timestamped |= cx.result(&subject, "rfc3161", r);
        }
        #[cfg(not(feature = "rfc3161"))]
        cx.push(&subject, "rfc3161", Status::Warn, format!("{}: built without rfc3161 support", t.tsa));
    }
    if !timestamped {
        cx.push(
            b,
            "timestamp",
            if opts.require_timestamp { Status::Fail } else { Status::Warn },
            "no verified trusted timestamp",
        );
    }

    let on_chain = !headers.is_empty();
    let anchored_all = on_chain && headers.keys().all(|h| anchored.contains_key(h));
    let observed_claims = bundle.items.iter().filter(|i| !i.kind.is_verifiable()).count();
    let valid = !cx.checks.iter().any(|c| c.status == Status::Fail);
    Report {
        bundle_id: bundle.id.clone(),
        digest: bundle.digest.clone(),
        valid,
        anchored: anchored_all,
        signed,
        timestamped,
        facts,
        inferences,
        observed_claims,
        checks: cx.checks,
    }
}

/// Parse and verify bundle JSON (malformed JSON yields a failed report rather than an error).
pub fn verify_json(json: &str, opts: &VerifyOptions) -> Report {
    match serde_json::from_str::<EvidenceBundle>(json) {
        Ok(b) => verify(&b, opts),
        Err(e) => Report {
            bundle_id: String::new(),
            digest: None,
            valid: false,
            anchored: false,
            signed: false,
            timestamped: false,
            facts: 0,
            inferences: 0,
            observed_claims: 0,
            checks: vec![Check {
                subject: "bundle".into(),
                check: "parse".into(),
                status: Status::Fail,
                detail: e.to_string(),
            }],
        },
    }
}
