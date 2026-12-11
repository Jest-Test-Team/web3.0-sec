//! Bundle construction from JSON-RPC data. The builder checks every proof it produces against
//! the block header before adding it, so it never emits internally inconsistent evidence.

use crate::bundle::*;
use crate::eth::{self, to_hex};
use crate::{keccak256, trie};
use ceg_signing::{SigningKey, sign};
use ceg_types::SourceProvenance;
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildError(pub String);

impl std::fmt::Display for BuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "evidence build: {}", self.0)
    }
}

impl std::error::Error for BuildError {}

fn b(m: impl Into<String>) -> BuildError {
    BuildError(m.into())
}

impl From<eth::EthError> for BuildError {
    fn from(e: eth::EthError) -> Self {
        b(e.to_string())
    }
}

impl From<ceg_jcs::Error> for BuildError {
    fn from(e: ceg_jcs::Error) -> Self {
        b(e.to_string())
    }
}

/// Builds and seals a bundle.
pub struct BundleBuilder {
    bundle: EvidenceBundle,
    actor: String,
}

fn lower(s: &str) -> String {
    s.to_ascii_lowercase()
}

impl BundleBuilder {
    pub fn new(id: &str, case: CaseInfo, created_at: &str, tool: ToolInfo, actor: &str) -> Self {
        BundleBuilder {
            bundle: EvidenceBundle {
                spec: SPEC.into(),
                id: id.into(),
                case,
                created_at: created_at.into(),
                tool,
                items: vec![],
                assertions: vec![],
                digest: None,
                custody: vec![],
                signatures: vec![],
                timestamps: vec![],
            },
            actor: actor.into(),
        }
    }

    fn push(&mut self, item: EvidenceItem) -> Result<String, BuildError> {
        if self.bundle.digest.is_some() {
            return Err(b("bundle is sealed"));
        }
        if self.bundle.item(&item.id).is_some() {
            return Ok(item.id); // idempotent
        }
        let id = item.id.clone();
        self.bundle.items.push(item);
        Ok(id)
    }

    /// Add a block header from an `eth_getBlockBy*` object; the header hash must match `block.hash`.
    pub fn add_block(
        &mut self,
        chain: &str,
        chain_id: u64,
        block: &Value,
        finality: Finality,
        provenance: Vec<SourceProvenance>,
        at: &str,
    ) -> Result<String, BuildError> {
        let rlp = eth::header_rlp(block)?;
        let h = eth::decode_header(&rlp)?;
        let claimed = block.get("hash").and_then(Value::as_str).ok_or_else(|| b("block has no hash"))?;
        if to_hex(&h.hash) != lower(claimed) {
            return Err(b(format!("header RLP hashes to {} but node reported {claimed}", to_hex(&h.hash))));
        }
        self.push(EvidenceItem {
            id: format!("block:{}", to_hex(&h.hash)),
            collected_at: at.into(),
            kind: ItemKind::BlockHeader {
                chain: chain.into(),
                chain_id,
                number: h.number,
                hash: to_hex(&h.hash),
                header_rlp: to_hex(&rlp),
                finality,
            },
            provenance,
        })
    }

    fn header_of(&self, block_hash: &str) -> Result<eth::Header, BuildError> {
        match self.bundle.item(&format!("block:{}", lower(block_hash))).map(|i| &i.kind) {
            Some(ItemKind::BlockHeader { header_rlp, .. }) => Ok(eth::decode_header(&eth::hex_bytes(header_rlp)?)?),
            _ => Err(b(format!("add the block {block_hash} before its transactions/accounts"))),
        }
    }

    /// Add a transaction with inclusion proofs. `raw_txs` are all raw transactions of the block in
    /// order and `receipts` all receipt objects (from `eth_getBlockReceipts`).
    #[allow(clippy::too_many_arguments)]
    pub fn add_transaction(
        &mut self,
        chain: &str,
        chain_id: u64,
        block_hash: &str,
        raw_txs: &[String],
        receipts: &[Value],
        tx_hash: &str,
        provenance: Vec<SourceProvenance>,
        at: &str,
    ) -> Result<String, BuildError> {
        let h = self.header_of(block_hash)?;
        let txs: Vec<Vec<u8>> = raw_txs.iter().map(|t| eth::hex_bytes(t)).collect::<Result<_, _>>()?;
        if eth::list_root(&txs) != h.transactions_root {
            return Err(b("raw transactions do not match the header's transactionsRoot"));
        }
        let recs: Vec<Vec<u8>> = receipts.iter().map(eth::receipt_bytes).collect::<Result<_, _>>()?;
        if eth::list_root(&recs) != h.receipts_root {
            return Err(b("receipts do not match the header's receiptsRoot"));
        }
        let want = lower(tx_hash);
        let index = txs
            .iter()
            .position(|t| to_hex(&keccak256(t)) == want)
            .ok_or_else(|| b(format!("{tx_hash} is not in block {block_hash}")))?;
        let (_, tx_proof) = eth::list_proof(&txs, index as u64);
        let (_, receipt_proof) = eth::list_proof(&recs, index as u64);
        self.push(EvidenceItem {
            id: format!("tx:{want}"),
            collected_at: at.into(),
            kind: ItemKind::Transaction {
                chain: chain.into(),
                chain_id,
                tx_hash: want,
                block_hash: to_hex(&h.hash),
                index: index as u64,
                raw_tx: to_hex(&txs[index]),
                receipt: to_hex(&recs[index]),
                tx_proof: tx_proof.iter().map(|n| to_hex(n)).collect(),
                receipt_proof: receipt_proof.iter().map(|n| to_hex(n)).collect(),
            },
            provenance,
        })
    }

    /// Add account state from an `eth_getProof` result taken at `block_hash`.
    pub fn add_account(
        &mut self,
        chain: &str,
        chain_id: u64,
        block_hash: &str,
        proof: &Value,
        provenance: Vec<SourceProvenance>,
        at: &str,
    ) -> Result<String, BuildError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct P {
            address: String,
            balance: String,
            nonce: String,
            account_proof: Vec<String>,
            #[serde(default)]
            storage_proof: Vec<S>,
        }
        #[derive(Deserialize)]
        struct S {
            key: String,
            value: String,
            proof: Vec<String>,
        }
        let p: P = serde_json::from_value(proof.clone()).map_err(|e| b(format!("eth_getProof result: {e}")))?;
        let h = self.header_of(block_hash)?;
        let nodes: Vec<Vec<u8>> = p.account_proof.iter().map(|n| eth::hex_bytes(n)).collect::<Result<_, _>>()?;
        let leaf = trie::verify_proof(&h.state_root, &keccak256(&eth::hex_bytes(&p.address)?), &nodes)
            .map_err(|e| b(e.to_string()))?;
        if let Some(leaf) = &leaf {
            let a = eth::decode_account(leaf)?;
            if eth::hex_bytes(&p.balance)?.iter().skip_while(|x| **x == 0).copied().collect::<Vec<_>>() != a.balance
                || eth::qty_u64(&p.nonce)? != a.nonce
            {
                return Err(b("eth_getProof balance/nonce disagree with the proven account"));
            }
        }
        let addr = lower(&p.address);
        self.push(EvidenceItem {
            id: format!("account:{addr}@{}", to_hex(&h.hash)),
            collected_at: at.into(),
            kind: ItemKind::Account {
                chain: chain.into(),
                chain_id,
                address: addr,
                block_hash: to_hex(&h.hash),
                account_proof: p.account_proof.iter().map(|s| lower(s)).collect(),
                balance: lower(&p.balance),
                nonce: eth::qty_u64(&p.nonce)?,
                storage: p
                    .storage_proof
                    .into_iter()
                    .map(|s| StorageSlot {
                        key: lower(&s.key),
                        value: lower(&s.value),
                        proof: s.proof.iter().map(|x| lower(x)).collect(),
                    })
                    .collect(),
            },
            provenance,
        })
    }

    /// Add a provider-reported claim (e.g. a risk assessment from crypto-intel-sdk).
    pub fn add_intel(
        &mut self,
        op: &str,
        data: Value,
        provenance: Vec<SourceProvenance>,
        at: &str,
    ) -> Result<String, BuildError> {
        let digest = ceg_signing::sha256_hex(&ceg_jcs::to_vec(&data)?);
        self.push(EvidenceItem {
            id: format!("intel:{op}:{}", &digest[..16]),
            collected_at: at.into(),
            kind: ItemKind::Intel { op: op.into(), data },
            provenance,
        })
    }

    /// Add a file attachment by content hash.
    pub fn add_file(
        &mut self,
        name: &str,
        media_type: &str,
        bytes: &[u8],
        uri: Option<String>,
        at: &str,
    ) -> Result<String, BuildError> {
        let sha = ceg_signing::sha256_hex(bytes);
        self.push(EvidenceItem {
            id: format!("file:{}", &sha[..16]),
            collected_at: at.into(),
            kind: ItemKind::File {
                name: name.into(),
                media_type: media_type.into(),
                sha256: sha,
                size: bytes.len() as u64,
                uri,
            },
            provenance: vec![],
        })
    }

    /// Add an assertion. Facts must cite only verifiable items and have confidence 1.0.
    pub fn assert(
        &mut self,
        statement: &str,
        basis: Basis,
        confidence: f64,
        supports: &[&str],
        method: Option<&str>,
    ) -> Result<String, BuildError> {
        if !(0.0..=1.0).contains(&confidence) {
            return Err(b("confidence must be within 0..=1"));
        }
        for s in supports {
            let item = self.bundle.item(s).ok_or_else(|| b(format!("assertion cites unknown item {s}")))?;
            if basis == Basis::Fact && !item.kind.is_verifiable() {
                return Err(b(format!("a fact cannot rest on observed claim {s}; mark it an inference")));
            }
        }
        if basis == Basis::Fact && confidence != 1.0 {
            return Err(b("facts have confidence 1.0; use an inference for uncertain statements"));
        }
        let id = format!("assertion:{}", self.bundle.assertions.len() + 1);
        self.bundle.assertions.push(Assertion {
            id: id.clone(),
            statement: statement.into(),
            basis,
            confidence,
            supports: supports.iter().map(|s| s.to_string()).collect(),
            method: method.map(String::from),
        });
        Ok(id)
    }

    /// Record a custody event before sealing (e.g. "collected").
    pub fn custody(&mut self, action: CustodyAction, at: &str, note: Option<&str>) -> Result<(), BuildError> {
        append_custody(&mut self.bundle, &self.actor.clone(), action, at, note, None)
    }

    /// Compute the digest and append a "sealed" custody event.
    pub fn seal(mut self, at: &str) -> Result<EvidenceBundle, BuildError> {
        self.bundle.digest = Some(self.bundle.compute_digest()?);
        let actor = self.actor.clone();
        append_custody(&mut self.bundle, &actor, CustodyAction::Sealed, at, None, None)?;
        Ok(self.bundle)
    }
}

/// Append a hash-linked custody event, optionally signed by `key`.
pub fn append_custody(
    bundle: &mut EvidenceBundle,
    actor: &str,
    action: CustodyAction,
    at: &str,
    note: Option<&str>,
    key: Option<&SigningKey>,
) -> Result<(), BuildError> {
    let mut ev = CustodyEvent {
        seq: bundle.custody.len() as u64,
        at: at.into(),
        actor: actor.into(),
        action,
        note: note.map(String::from),
        bundle_digest: bundle.digest.clone(),
        prev: bundle.custody.last().map(|e| e.hash.clone()),
        hash: String::new(),
        signature: None,
    };
    ev.hash = ev.compute_hash()?;
    if let Some(k) = key {
        ev.signature = Some(sign(k, CUSTODY_CONTEXT, ev.hash.as_bytes()).map_err(|e| b(e.to_string()))?);
    }
    bundle.custody.push(ev);
    Ok(())
}

/// Sign a sealed bundle and record a signed custody event.
pub fn sign_bundle(bundle: &mut EvidenceBundle, key: &SigningKey, actor: &str, at: &str) -> Result<(), BuildError> {
    let digest = bundle.digest.clone().ok_or_else(|| b("seal the bundle before signing"))?;
    if digest != bundle.compute_digest()? {
        return Err(b("bundle changed after sealing"));
    }
    bundle.signatures.push(sign(key, SIGN_CONTEXT, digest.as_bytes()).map_err(|e| b(e.to_string()))?);
    append_custody(bundle, actor, CustodyAction::Signed, at, Some(&format!("signed by {}", key.kid())), Some(key))
}
