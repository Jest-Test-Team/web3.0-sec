// Package cegtypes holds the shared ChainEvidence Guard data types for Go.
//
// The source of truth is the Rust crate ceg-types; schemas/common holds the JSON Schemas and
// schemas/fixtures holds canonical samples that the conformance test round-trips.
package cegtypes

// Chain is a chain identifier such as "ethereum", "bitcoin" or "tron". Unknown chains are allowed.
type Chain string

const (
	ChainEthereum Chain = "ethereum"
	ChainBitcoin  Chain = "bitcoin"
	ChainTron     Chain = "tron"
	ChainPolygon  Chain = "polygon"
	ChainArbitrum Chain = "arbitrum"
	ChainOptimism Chain = "optimism"
	ChainBase     Chain = "base"
	ChainBSC      Chain = "bsc"
	ChainSolana   Chain = "solana"
)

// Address is a chain-qualified address.
type Address struct {
	Chain   Chain  `json:"chain"`
	Address string `json:"address"`
}

// RiskLevel is a coarse risk level.
type RiskLevel string

const (
	RiskNone   RiskLevel = "none"
	RiskLow    RiskLevel = "low"
	RiskMedium RiskLevel = "medium"
	RiskHigh   RiskLevel = "high"
	RiskSevere RiskLevel = "severe"
)

var riskRank = map[RiskLevel]int{RiskNone: 0, RiskLow: 1, RiskMedium: 2, RiskHigh: 3, RiskSevere: 4}

// Rank orders levels from none (0) to severe (4); unknown levels rank -1.
func (l RiskLevel) Rank() int {
	if r, ok := riskRank[l]; ok {
		return r
	}
	return -1
}

// RiskLevelFromScore maps a normalized 0-100 score to a level (same thresholds as Rust).
func RiskLevelFromScore(score float64) RiskLevel {
	switch {
	case score >= 90:
		return RiskSevere
	case score >= 70:
		return RiskHigh
	case score >= 40:
		return RiskMedium
	case score > 0:
		return RiskLow
	default:
		return RiskNone
	}
}

// SourceProvenance records where data came from.
type SourceProvenance struct {
	Provider        string  `json:"provider"`
	Method          string  `json:"method"`
	RequestID       *string `json:"request_id,omitempty"`
	RetrievedAt     string  `json:"retrieved_at"`
	ResponseSHA256  *string `json:"response_sha256,omitempty"`
	CreditCost      *uint64 `json:"credit_cost,omitempty"`
	CreditRemaining *uint64 `json:"credit_remaining,omitempty"`
}

// Label is a provider risk label.
type Label struct {
	Name     string  `json:"name"`
	Category string  `json:"category"`
	Entity   *string `json:"entity,omitempty"`
	Version  *string `json:"version,omitempty"`
}

// RiskAssessment is the normalized result of an address risk lookup.
type RiskAssessment struct {
	Subject    Address          `json:"subject"`
	Score      float64          `json:"score"`
	Level      RiskLevel        `json:"level"`
	Labels     []Label          `json:"labels"`
	Sanctioned bool             `json:"sanctioned"`
	Provenance SourceProvenance `json:"provenance"`
}

// Verdict is the outcome of a decision.
type Verdict string

const (
	VerdictAllow  Verdict = "allow"
	VerdictDeny   Verdict = "deny"
	VerdictReview Verdict = "review"
	VerdictStepUp Verdict = "step_up"
)

// Reason is a machine-readable decision reason.
type Reason struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Decision is produced by firewall, intent and policy engines.
type Decision struct {
	Verdict       Verdict  `json:"verdict"`
	Reasons       []Reason `json:"reasons"`
	PolicyVersion string   `json:"policy_version"`
	DecidedAt     string   `json:"decided_at"`
}

// AbiError is the error envelope returned across the WASM ABI.
type AbiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *AbiError) Error() string { return e.Code + ": " + e.Message }

// AddressLabels lists labels attached to an address.
type AddressLabels struct {
	Subject    Address          `json:"subject"`
	Labels     []Label          `json:"labels"`
	Confidence *float64         `json:"confidence,omitempty"`
	Provenance SourceProvenance `json:"provenance"`
}

// SanctionsHit is one sanctions-list match.
type SanctionsHit struct {
	List        string  `json:"list"`
	EntryID     string  `json:"entry_id"`
	Name        string  `json:"name"`
	ListVersion *string `json:"list_version,omitempty"`
}

// SanctionsScreening is the result of screening an address against sanctions lists.
type SanctionsScreening struct {
	Subject    Address          `json:"subject"`
	Sanctioned bool             `json:"sanctioned"`
	Hits       []SanctionsHit   `json:"hits"`
	Provenance SourceProvenance `json:"provenance"`
}

// FlowEdge is one value transfer; Amount is a decimal string.
type FlowEdge struct {
	From      string  `json:"from"`
	To        string  `json:"to"`
	Asset     string  `json:"asset"`
	Amount    string  `json:"amount"`
	TxHash    *string `json:"tx_hash,omitempty"`
	Timestamp *int64  `json:"timestamp,omitempty"`
	Hop       uint32  `json:"hop"`
}

// FlowQuery bounds a fund-flow lookup.
type FlowQuery struct {
	FromTS *int64  `json:"from_ts,omitempty"`
	ToTS   *int64  `json:"to_ts,omitempty"`
	Depth  *uint32 `json:"depth,omitempty"`
	Limit  *uint32 `json:"limit,omitempty"`
}

// FundFlow holds fund flows around an address.
type FundFlow struct {
	Subject    Address          `json:"subject"`
	Edges      []FlowEdge       `json:"edges"`
	Provenance SourceProvenance `json:"provenance"`
}

// BehaviorPattern is a detected behaviour such as rapid_in_out.
type BehaviorPattern struct {
	Code        string    `json:"code"`
	Severity    RiskLevel `json:"severity"`
	Description string    `json:"description"`
}

// TxBehavior is a transaction-behaviour analysis.
type TxBehavior struct {
	Subject    Address           `json:"subject"`
	Patterns   []BehaviorPattern `json:"patterns"`
	Provenance SourceProvenance  `json:"provenance"`
}
