//! Evidence bundle model (`ceg-evidence/1`).
//!
//! A bundle separates three kinds of content:
//! - **verifiable facts:** block headers, transactions and receipts with Merkle-Patricia inclusion
//!   proofs, and account state with `eth_getProof` proofs. All of these are checkable offline
//!   against a trusted block hash.
//! - **observed claims:** intelligence results such as labels, risk scores and sanctions hits.
//!   These carry provenance (provider, request ID, response hash, label version) but cannot be
//!   proven on-chain.
//! - **assertions:** statements by the examiner, each marked `fact` or `inference` with a
//!   confidence, and linked to the items that support it.

use ceg_signing::Signature;
use ceg_types::SourceProvenance;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const SPEC: &str = "ceg-evidence/1";
/// Signing context for bundle signatures (payload = ASCII digest hex).
pub const SIGN_CONTEXT: &str = "evidence-bundle";
/// Signing context for custody events (payload = ASCII event hash hex).
pub const CUSTODY_CONTEXT: &str = "evidence-custody";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaseInfo {
    pub case_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub examiner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolInfo {
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
}

impl ToolInfo {
    pub fn this_crate() -> Self {
        ToolInfo { name: "ceg-evidence".into(), version: env!("CARGO_PKG_VERSION").into(), build: None }
    }
}

/// Finality of a block at collection time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FinalityStatus {
    /// Block was at or below the node's `finalized` tag.
    Finalized,
    /// At or below `safe` but above `finalized`.
    Safe,
    /// Above `safe`: may still be reorganized.
    Latest,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finality {
    pub status: FinalityStatus,
    pub checked_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safe_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finalized_number: Option<u64>,
    /// Independent sources whose block hash for this height matched (multi-RPC corroboration).
    #[serde(default)]
    pub corroborated_by: Vec<String>,
}

impl Finality {
    /// Classify `number` against node tags.
    pub fn classify(
        number: u64,
        head: Option<u64>,
        safe: Option<u64>,
        finalized: Option<u64>,
        checked_at: &str,
    ) -> Self {
        let status = match (finalized, safe) {
            (Some(f), _) if number <= f => FinalityStatus::Finalized,
            (_, Some(s)) if number <= s => FinalityStatus::Safe,
            (None, None) => FinalityStatus::Unknown,
            _ => FinalityStatus::Latest,
        };
        Finality {
            status,
            checked_at: checked_at.into(),
            head_number: head,
            safe_number: safe,
            finalized_number: finalized,
            corroborated_by: vec![],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StorageSlot {
    /// 32-byte slot key (hex).
    pub key: String,
    /// Claimed value (hex quantity).
    pub value: String,
    pub proof: Vec<String>,
}

/// Item payloads. Hex strings are 0x-prefixed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ItemKind {
    BlockHeader {
        chain: String,
        chain_id: u64,
        number: u64,
        hash: String,
        header_rlp: String,
        finality: Finality,
    },
    Transaction {
        chain: String,
        chain_id: u64,
        tx_hash: String,
        /// Block this transaction is proven against (must be a BlockHeader item in the bundle).
        block_hash: String,
        index: u64,
        raw_tx: String,
        receipt: String,
        tx_proof: Vec<String>,
        receipt_proof: Vec<String>,
    },
    Account {
        chain: String,
        chain_id: u64,
        address: String,
        block_hash: String,
        account_proof: Vec<String>,
        /// Claimed account fields (as reported by the node) checked against the proof.
        balance: String,
        nonce: u64,
        #[serde(default)]
        storage: Vec<StorageSlot>,
    },
    /// Provider-reported claim (labels, risk, sanctions, flows): provenance only, not provable on-chain.
    Intel {
        op: String,
        data: Value,
    },
    File {
        name: String,
        media_type: String,
        sha256: String,
        size: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uri: Option<String>,
    },
}

impl ItemKind {
    /// Whether the item can be verified cryptographically (vs an observed claim).
    pub fn is_verifiable(&self) -> bool {
        matches!(
            self,
            ItemKind::BlockHeader { .. }
                | ItemKind::Transaction { .. }
                | ItemKind::Account { .. }
                | ItemKind::File { .. }
        )
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceItem {
    pub id: String,
    pub collected_at: String,
    #[serde(flatten)]
    pub kind: ItemKind,
    #[serde(default)]
    pub provenance: Vec<SourceProvenance>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Basis {
    /// Directly established by verifiable items.
    Fact,
    /// Analytical conclusion (attribution, intent, clustering) with a confidence.
    Inference,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Assertion {
    pub id: String,
    pub statement: String,
    pub basis: Basis,
    /// 0.0-1.0; facts are 1.0.
    pub confidence: f64,
    pub supports: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CustodyAction {
    Collected,
    Sealed,
    Signed,
    Transferred,
    Accessed,
    Exported,
    Verified,
}

/// One hash-linked chain-of-custody event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CustodyEvent {
    pub seq: u64,
    pub at: String,
    pub actor: String,
    pub action: CustodyAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Bundle digest at the time of the event (None before sealing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_digest: Option<String>,
    /// Hash of the previous event (None for the first).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev: Option<String>,
    /// SHA-256 of the canonical event without `hash` and `signature`.
    pub hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Signature>,
}

/// RFC 3161 time-stamp token over the bundle digest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimestampToken {
    pub kind: String,
    /// TSA name or URL.
    pub tsa: String,
    /// base64 (standard) DER TimeStampToken (CMS SignedData).
    pub token: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceBundle {
    pub spec: String,
    pub id: String,
    pub case: CaseInfo,
    pub created_at: String,
    pub tool: ToolInfo,
    pub items: Vec<EvidenceItem>,
    #[serde(default)]
    pub assertions: Vec<Assertion>,
    /// SHA-256 (hex) of the canonical sealed core (see [`EvidenceBundle::compute_digest`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    #[serde(default)]
    pub custody: Vec<CustodyEvent>,
    #[serde(default)]
    pub signatures: Vec<Signature>,
    #[serde(default)]
    pub timestamps: Vec<TimestampToken>,
}

#[derive(Serialize)]
struct Core<'a> {
    spec: &'a str,
    id: &'a str,
    case: &'a CaseInfo,
    created_at: &'a str,
    tool: &'a ToolInfo,
    items: &'a [EvidenceItem],
    assertions: &'a [Assertion],
}

impl EvidenceBundle {
    /// Canonical bytes of the sealed core: everything except digest, custody, signatures and
    /// timestamps (those attach to the digest).
    pub fn core_bytes(&self) -> Result<Vec<u8>, ceg_jcs::Error> {
        ceg_jcs::to_vec(&Core {
            spec: &self.spec,
            id: &self.id,
            case: &self.case,
            created_at: &self.created_at,
            tool: &self.tool,
            items: &self.items,
            assertions: &self.assertions,
        })
    }

    pub fn compute_digest(&self) -> Result<String, ceg_jcs::Error> {
        Ok(ceg_signing::sha256_hex(&self.core_bytes()?))
    }

    pub fn item(&self, id: &str) -> Option<&EvidenceItem> {
        self.items.iter().find(|i| i.id == id)
    }
}

impl CustodyEvent {
    /// Compute the event hash (excludes `hash` and `signature`).
    pub fn compute_hash(&self) -> Result<String, ceg_jcs::Error> {
        let mut v = serde_json::to_value(self).expect("serializable");
        let o = v.as_object_mut().expect("object");
        o.remove("hash");
        o.remove("signature");
        Ok(ceg_signing::sha256_hex(&ceg_jcs::to_vec(&v)?))
    }
}
