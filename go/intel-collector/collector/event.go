// Package collector polls crypto intelligence providers and chains, and turns what it sees into
// one normalized event stream for SIEM, SOAR and SOC pipelines.
//
// Sources (intelligence snapshots, EVM logs and blocks, JSONL ingest) emit [Event] values. The
// [Collector] de-duplicates them, checkpoints source cursors and hands batches to a [Sink].
// Detection rules and SIEM formats (OCSF, CEF, syslog, OpenTelemetry) live in the SIEM connector
// (agents/siem-connector), which consumes this package.
package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
)

// SpecVersion identifies the event format (schemas/events/chain-event.schema.json).
const SpecVersion = "ceg.event/1"

// Kind names the type of a normalized event. Each kind has a payload struct in this package.
type Kind string

const (
	KindTransfer         Kind = "transfer"          // Transfer
	KindBalance          Kind = "balance"           // Balance
	KindApproval         Kind = "approval"          // Approval
	KindContractUpgrade  Kind = "contract.upgrade"  // ContractUpgrade
	KindMultisigChange   Kind = "multisig.change"   // MultisigChange
	KindStablecoinFreeze Kind = "stablecoin.freeze" // StablecoinFreeze
	KindStablecoinPause  Kind = "stablecoin.pause"  // StablecoinPause
	KindStablecoinSupply Kind = "stablecoin.supply" // StablecoinSupply
	KindBlock            Kind = "block"             // Block
	KindReorg            Kind = "chain.reorg"       // Reorg
	KindIntelRisk        Kind = "intel.risk"        // IntelRisk
	KindIntelLabels      Kind = "intel.labels"      // IntelLabels
	KindIntelSanctions   Kind = "intel.sanctions"   // IntelSanctions
	KindCustodyTx        Kind = "custody.tx"        // CustodyTx (ingested)
	KindAgentSpend       Kind = "agent.spend"       // AgentSpend (ingested)
)

// Kinds lists every kind the collector emits or accepts.
var Kinds = []Kind{KindTransfer, KindBalance, KindApproval, KindContractUpgrade, KindMultisigChange,
	KindStablecoinFreeze, KindStablecoinPause, KindStablecoinSupply, KindBlock, KindReorg,
	KindIntelRisk, KindIntelLabels, KindIntelSanctions, KindCustodyTx, KindAgentSpend}

// BlockRef locates an event in a chain.
type BlockRef struct {
	Number uint64 `json:"number"`
	Hash   string `json:"hash"`
}

// Event is one normalized observation.
type Event struct {
	SpecVersion string              `json:"spec_version"`
	ID          string              `json:"id"`
	Kind        Kind                `json:"kind"`
	Time        string              `json:"time"`        // when it happened (block time), RFC 3339
	ObservedAt  string              `json:"observed_at"` // when the collector saw it, RFC 3339
	Source      string              `json:"source"`      // collector source, e.g. evm:ethereum
	Chain       t.Chain             `json:"chain,omitempty"`
	Subject     *t.Address          `json:"subject,omitempty"` // the watched address the event concerns
	Tags        []string            `json:"tags,omitempty"`    // tags of the watched address
	Block       *BlockRef           `json:"block,omitempty"`
	TxHash      string              `json:"tx_hash,omitempty"`
	LogIndex    *uint64             `json:"log_index,omitempty"`
	Provenance  *t.SourceProvenance `json:"provenance,omitempty"`
	Data        json.RawMessage     `json:"data"`
}

// Now is the collector clock; tests replace it.
var Now = func() time.Time { return time.Now().UTC() }

// EventID derives a stable ID from the parts that make an observation unique, so the same
// on-chain log or snapshot seen twice (or by two collectors) gets the same ID.
func EventID(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x1f")))
	return hex.EncodeToString(h[:16])
}

// NewEvent builds an event with a payload. key makes the ID unique within (source, kind).
func NewEvent(kind Kind, source string, at time.Time, key string, payload any) (Event, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return Event{}, fmt.Errorf("collector: encode %s payload: %w", kind, err)
	}
	if at.IsZero() {
		at = Now()
	}
	return Event{
		SpecVersion: SpecVersion,
		ID:          EventID(source, string(kind), key),
		Kind:        kind,
		Time:        at.UTC().Format(time.RFC3339),
		ObservedAt:  Now().Format(time.RFC3339),
		Source:      source,
		Data:        data,
	}, nil
}

// Decode unmarshals the payload into v (a pointer to the kind's payload struct).
func (e *Event) Decode(v any) error {
	if err := json.Unmarshal(e.Data, v); err != nil {
		return fmt.Errorf("collector: decode %s payload: %w", e.Kind, err)
	}
	return nil
}

// Payload decodes an event's payload into T.
func Payload[T any](e Event) (T, error) {
	var v T
	err := e.Decode(&v)
	return v, err
}

// TimeValue parses Time, falling back to ObservedAt.
func (e *Event) TimeValue() time.Time {
	if ts, err := time.Parse(time.RFC3339, e.Time); err == nil {
		return ts
	}
	ts, _ := time.Parse(time.RFC3339, e.ObservedAt)
	return ts
}

// Validate checks the envelope and that the payload decodes into the kind's struct with its
// required fields present.
func (e *Event) Validate() error {
	if e.SpecVersion != SpecVersion {
		return fmt.Errorf("collector: spec_version %q, want %q", e.SpecVersion, SpecVersion)
	}
	if e.ID == "" || e.Kind == "" || e.Source == "" {
		return fmt.Errorf("collector: event needs id, kind and source")
	}
	if _, err := time.Parse(time.RFC3339, e.Time); err != nil {
		return fmt.Errorf("collector: event time: %w", err)
	}
	p, ok := payloadFor(e.Kind)
	if !ok {
		return fmt.Errorf("collector: unknown kind %q", e.Kind)
	}
	dec := json.NewDecoder(strings.NewReader(string(e.Data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(p); err != nil {
		return fmt.Errorf("collector: %s payload: %w", e.Kind, err)
	}
	if v, ok := p.(interface{ validate() error }); ok {
		if err := v.validate(); err != nil {
			return fmt.Errorf("collector: %s payload: %w", e.Kind, err)
		}
	}
	return nil
}

func payloadFor(k Kind) (any, bool) {
	switch k {
	case KindTransfer:
		return &Transfer{}, true
	case KindBalance:
		return &Balance{}, true
	case KindApproval:
		return &Approval{}, true
	case KindContractUpgrade:
		return &ContractUpgrade{}, true
	case KindMultisigChange:
		return &MultisigChange{}, true
	case KindStablecoinFreeze:
		return &StablecoinFreeze{}, true
	case KindStablecoinPause:
		return &StablecoinPause{}, true
	case KindStablecoinSupply:
		return &StablecoinSupply{}, true
	case KindBlock:
		return &Block{}, true
	case KindReorg:
		return &Reorg{}, true
	case KindIntelRisk:
		return &IntelRisk{}, true
	case KindIntelLabels:
		return &IntelLabels{}, true
	case KindIntelSanctions:
		return &IntelSanctions{}, true
	case KindCustodyTx:
		return &CustodyTx{}, true
	case KindAgentSpend:
		return &AgentSpend{}, true
	}
	return nil, false
}

func need(fields ...string) error {
	for i := 0; i+1 < len(fields); i += 2 {
		if fields[i+1] == "" {
			return fmt.Errorf("missing %s", fields[i])
		}
	}
	return nil
}

// Transfer is a value transfer touching a watched address. Amount is a decimal string in
// whole units; Raw is the integer amount in base units when known.
type Transfer struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Asset     string `json:"asset"`
	Token     string `json:"token,omitempty"` // token contract, empty for the native coin
	Amount    string `json:"amount"`
	Raw       string `json:"raw,omitempty"`
	Direction string `json:"direction,omitempty"` // in | out | self, relative to the subject
}

func (p *Transfer) validate() error {
	return need("from", p.From, "to", p.To, "asset", p.Asset, "amount", p.Amount)
}

// Balance is a balance change of a watched address.
type Balance struct {
	Address  string `json:"address"`
	Asset    string `json:"asset"`
	Balance  string `json:"balance"`
	Previous string `json:"previous,omitempty"` // empty on the first observation
	Delta    string `json:"delta,omitempty"`
}

func (p *Balance) validate() error {
	return need("address", p.Address, "asset", p.Asset, "balance", p.Balance)
}

// Approval is an ERC-20 allowance or an operator approval (ApprovalForAll).
type Approval struct {
	Owner     string `json:"owner"`
	Spender   string `json:"spender"`
	Token     string `json:"token"`
	Amount    string `json:"amount,omitempty"` // base units; empty for ApprovalForAll
	Unlimited bool   `json:"unlimited"`
	ForAll    bool   `json:"for_all,omitempty"`
	Revoked   bool   `json:"revoked,omitempty"`
}

func (p *Approval) validate() error {
	return need("owner", p.Owner, "spender", p.Spender, "token", p.Token)
}

// ContractUpgrade is an EIP-1967 proxy event.
type ContractUpgrade struct {
	Proxy  string `json:"proxy"`
	Change string `json:"change"` // implementation | admin | beacon
	New    string `json:"new"`
	Old    string `json:"old,omitempty"`
}

func (p *ContractUpgrade) validate() error {
	return need("proxy", p.Proxy, "change", p.Change, "new", p.New)
}

// MultisigChange is a Safe configuration change.
type MultisigChange struct {
	Safe      string  `json:"safe"`
	Change    string  `json:"change"` // owner_added | owner_removed | threshold_changed | module_enabled | module_disabled | guard_changed
	Account   string  `json:"account,omitempty"`
	Threshold *uint64 `json:"threshold,omitempty"`
}

func (p *MultisigChange) validate() error { return need("safe", p.Safe, "change", p.Change) }

// StablecoinFreeze is a blacklist action by a stablecoin issuer.
type StablecoinFreeze struct {
	Token   string `json:"token"`
	Symbol  string `json:"symbol,omitempty"`
	Account string `json:"account"`
	Action  string `json:"action"`           // frozen | unfrozen | funds_destroyed
	Amount  string `json:"amount,omitempty"` // base units, for funds_destroyed
}

func (p *StablecoinFreeze) validate() error {
	return need("token", p.Token, "account", p.Account, "action", p.Action)
}

// StablecoinPause is a contract-wide pause or unpause.
type StablecoinPause struct {
	Token  string `json:"token"`
	Symbol string `json:"symbol,omitempty"`
	Paused bool   `json:"paused"`
}

func (p *StablecoinPause) validate() error { return need("token", p.Token) }

// StablecoinSupply is an issuer mint or burn.
type StablecoinSupply struct {
	Token   string `json:"token"`
	Symbol  string `json:"symbol,omitempty"`
	Action  string `json:"action"` // mint | burn
	Amount  string `json:"amount"` // base units
	Account string `json:"account,omitempty"`
}

func (p *StablecoinSupply) validate() error {
	return need("token", p.Token, "action", p.Action, "amount", p.Amount)
}

// Block is a new head seen by an EVM source.
type Block struct {
	Number     uint64 `json:"number"`
	Hash       string `json:"hash"`
	ParentHash string `json:"parent_hash"`
}

func (p *Block) validate() error { return need("hash", p.Hash) }

// Reorg reports that previously seen blocks were replaced. Orphaned lists the events (by ID and
// tx hash) the collector had emitted from the replaced blocks: their state may have changed.
type Reorg struct {
	Depth     uint64        `json:"depth"`
	ForkBlock uint64        `json:"fork_block"` // last common block
	OldHead   BlockRef      `json:"old_head"`
	NewHead   BlockRef      `json:"new_head"`
	Orphaned  []OrphanedRef `json:"orphaned,omitempty"`
}

// OrphanedRef is an event emitted from a block that was reorganized away.
type OrphanedRef struct {
	EventID string `json:"event_id"`
	TxHash  string `json:"tx_hash,omitempty"`
	Block   uint64 `json:"block"`
}

func (p *Reorg) validate() error {
	if p.Depth == 0 {
		return fmt.Errorf("depth must be > 0")
	}
	return nil
}

// IntelRisk is a risk-score observation. Previous is set when the level or score changed.
type IntelRisk struct {
	Score      float64      `json:"score"`
	Level      t.RiskLevel  `json:"level"`
	Sanctioned bool         `json:"sanctioned"`
	Labels     []t.Label    `json:"labels"`
	Previous   *RiskSummary `json:"previous,omitempty"`
	Initial    bool         `json:"initial,omitempty"`
}

// RiskSummary is a prior risk observation.
type RiskSummary struct {
	Score float64     `json:"score"`
	Level t.RiskLevel `json:"level"`
}

func (p *IntelRisk) validate() error { return need("level", string(p.Level)) }

// IntelLabels is a label observation with the change against the previous snapshot.
type IntelLabels struct {
	Labels  []t.Label `json:"labels"`
	Added   []t.Label `json:"added,omitempty"`
	Removed []t.Label `json:"removed,omitempty"`
	Initial bool      `json:"initial,omitempty"`
}

// IntelSanctions is a sanctions-screening observation.
type IntelSanctions struct {
	Sanctioned bool             `json:"sanctioned"`
	Hits       []t.SanctionsHit `json:"hits"`
	Previous   *bool            `json:"previous,omitempty"`
	Initial    bool             `json:"initial,omitempty"`
}

// CustodyTx is a custody-platform transaction, ingested from the custody system's log.
type CustodyTx struct {
	TxID         string   `json:"tx_id"`
	Wallet       string   `json:"wallet"`
	Destination  string   `json:"destination"`
	Asset        string   `json:"asset"`
	Amount       string   `json:"amount"` // whole units
	Approvers    []string `json:"approvers,omitempty"`
	RequiredApps int      `json:"required_approvals,omitempty"`
	Initiator    string   `json:"initiator,omitempty"`
	Status       string   `json:"status,omitempty"` // requested | approved | signed | broadcast | rejected
}

func (p *CustodyTx) validate() error {
	return need("tx_id", p.TxID, "wallet", p.Wallet, "destination", p.Destination, "asset", p.Asset, "amount", p.Amount)
}

// AgentSpend is a payment made or attempted by an AI agent (for example from the Agent Payment
// Firewall's decision log).
type AgentSpend struct {
	AgentID     string `json:"agent_id"`
	Destination string `json:"destination"`
	Asset       string `json:"asset"`
	Amount      string `json:"amount"` // whole units
	Verdict     string `json:"verdict,omitempty"`
	Purpose     string `json:"purpose,omitempty"`
	Protocol    string `json:"protocol,omitempty"` // x402 | ap2 | mcp | other
}

func (p *AgentSpend) validate() error {
	return need("agent_id", p.AgentID, "destination", p.Destination, "asset", p.Asset, "amount", p.Amount)
}
