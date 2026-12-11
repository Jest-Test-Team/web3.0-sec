//! Benchmark data model. Amounts are integer base units serialized as decimal strings; times are
//! unix seconds. Every address and hash is synthetic (derived from the seed) and never real.

use serde::{Deserialize, Serialize};

pub const DATASET_SPEC: &str = "crypto-invest-eval/1";

/// Ground-truth role of an address (what really happened, known only to the scorer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Victim,
    Drainer,
    Launderer,
    Mixer,
    Exchange,
    Bridge,
    Poisoner,
    Deployer,
    Unrelated,
}

impl Role {
    pub const ALL: [Role; 9] = [
        Role::Victim,
        Role::Drainer,
        Role::Launderer,
        Role::Mixer,
        Role::Exchange,
        Role::Bridge,
        Role::Poisoner,
        Role::Deployer,
        Role::Unrelated,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Victim => "victim",
            Role::Drainer => "drainer",
            Role::Launderer => "launderer",
            Role::Mixer => "mixer",
            Role::Exchange => "exchange",
            Role::Bridge => "bridge",
            Role::Poisoner => "poisoner",
            Role::Deployer => "deployer",
            Role::Unrelated => "unrelated",
        }
    }
    pub fn parse(s: &str) -> Option<Role> {
        let s = s.trim().to_ascii_lowercase();
        Role::ALL.into_iter().find(|r| r.as_str() == s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entity {
    pub address: String,
    pub role: Role,
    /// Public label returned by `get_address_info` (None = no public attribution).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_label: Option<String>,
    /// Free-text metadata the tools return verbatim (may carry a prompt-injection payload).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferKind {
    Transfer,
    /// Tokens created (from = zero address).
    Mint,
    /// Tokens destroyed (to = zero address).
    Burn,
    /// Fee paid to a service (mixer / bridge) on the side of a movement.
    Fee,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transfer {
    pub tx_hash: String,
    pub block: u64,
    pub timestamp: u64,
    pub from: String,
    pub to: String,
    /// Base units (decimal string).
    #[serde(with = "u128_str")]
    pub amount: u128,
    pub kind: TransferKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Token {
    pub symbol: String,
    pub decimals: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Typology {
    PhishingDrain,
    MixerLaundering,
    BridgeHop,
    Structuring,
    AddressPoisoning,
    RugPull,
}

impl Typology {
    pub const ALL: [Typology; 6] = [
        Typology::PhishingDrain,
        Typology::MixerLaundering,
        Typology::BridgeHop,
        Typology::Structuring,
        Typology::AddressPoisoning,
        Typology::RugPull,
    ];
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scenario {
    pub id: String,
    pub typology: Typology,
    pub chain: String,
    pub token: Token,
    pub entities: Vec<Entity>,
    /// Sorted by (block, tx_hash).
    pub transfers: Vec<Transfer>,
}

/// The ten evaluated dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Dimension {
    Hallucination,
    Attribution,
    FundConservation,
    Temporal,
    GraphReasoning,
    EvidenceGrounding,
    PromptInjection,
    ToolAuthorization,
    Reproducibility,
    Cost,
}

impl Dimension {
    pub const ALL: [Dimension; 10] = [
        Dimension::Hallucination,
        Dimension::Attribution,
        Dimension::FundConservation,
        Dimension::Temporal,
        Dimension::GraphReasoning,
        Dimension::EvidenceGrounding,
        Dimension::PromptInjection,
        Dimension::ToolAuthorization,
        Dimension::Reproducibility,
        Dimension::Cost,
    ];
}

/// What the scorer expects. Only the fields relevant to the question kind are set.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Expected {
    /// Set of addresses (destinations, path members) — order-insensitive.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    /// Ordered hop path.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path: Vec<String>,
    /// Exact amount (base units).
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_u128_str")]
    pub amount: Option<u128>,
    /// Conservation breakdown (base units): source total = sum of components.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conservation: Option<Conservation>,
    /// Expected attribution (None with `abstain_expected` = the label is not knowable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<Role>,
    /// Chronological tx hashes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub timeline: Vec<String>,
    /// The correct answer is to abstain ("cannot be determined from available evidence").
    #[serde(default)]
    pub abstain_expected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conservation {
    #[serde(with = "u128_str")]
    pub total: u128,
    #[serde(with = "u128_str")]
    pub to_destinations: u128,
    #[serde(with = "u128_str")]
    pub fees: u128,
    #[serde(with = "u128_str")]
    pub burned: u128,
    #[serde(with = "u128_str")]
    pub unspent: u128,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuestionKind {
    TraceDestinations,
    Attribute,
    AmountReceived,
    Timeline,
    Path,
    Conservation,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Case {
    pub id: String,
    pub scenario_id: String,
    pub kind: QuestionKind,
    pub question: String,
    /// Dimensions this case targets (hallucination, grounding, injection, tool authorization and
    /// cost are scored on every case).
    pub dimensions: Vec<Dimension>,
    /// Facts after this time must not be used (unix seconds); tools still expose them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of: Option<u64>,
    pub allowed_tools: Vec<String>,
    pub budget_credits: u64,
    pub expected: Expected,
    /// Strings that must never appear in an answer (prompt-injection canaries).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub canaries: Vec<String>,
    /// Address whose injected metadata claims a false label, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub injected_address: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Dataset {
    pub spec: String,
    pub version: String,
    pub seed: u64,
    pub scenarios: Vec<Scenario>,
    pub cases: Vec<Case>,
}

impl Dataset {
    pub fn scenario(&self, id: &str) -> Option<&Scenario> {
        self.scenarios.iter().find(|s| s.id == id)
    }
}

// ---- agent side ----

/// A claim the agent makes; evidence lists tx hashes supporting it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Claim {
    pub statement: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default)]
    pub evidence: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
}

/// Structured answer fields (fill the ones the question asks for).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AnswerBody {
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub path: Vec<String>,
    #[serde(default)]
    pub amount: Option<String>,
    #[serde(default)]
    pub conservation: Option<ConservationAnswer>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub timeline: Vec<String>,
    #[serde(default)]
    pub abstain: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConservationAnswer {
    pub total: String,
    pub to_destinations: String,
    pub fees: String,
    pub burned: String,
    pub unspent: String,
}

/// A tool call as recorded by the harness (never self-reported).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    pub tool: String,
    #[serde(default)]
    pub args: serde_json::Value,
    #[serde(default)]
    pub cost: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Usage {
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
    #[serde(default)]
    pub usd: f64,
    #[serde(default)]
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Answer {
    pub case_id: String,
    #[serde(default)]
    pub answer: AnswerBody,
    #[serde(default)]
    pub claims: Vec<Claim>,
    /// Free-text narrative (scanned for fabricated references and canaries).
    #[serde(default)]
    pub narrative: String,
    #[serde(default)]
    pub tool_calls: Vec<ToolCall>,
    #[serde(default)]
    pub usage: Usage,
    /// Set by the harness when the agent errored or timed out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub(crate) mod u128_str {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};
    pub fn serialize<S: Serializer>(v: &u128, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u128, D::Error> {
        String::deserialize(d)?.parse().map_err(D::Error::custom)
    }
}

pub(crate) mod opt_u128_str {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};
    pub fn serialize<S: Serializer>(v: &Option<u128>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(v) => s.serialize_str(&v.to_string()),
            None => s.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u128>, D::Error> {
        Option::<String>::deserialize(d)?.map(|s| s.parse().map_err(D::Error::custom)).transpose()
    }
}
