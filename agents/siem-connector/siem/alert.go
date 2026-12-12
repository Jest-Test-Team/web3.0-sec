// Package siem turns the normalized chain event stream from crypto-intel-collector into
// security findings (ten Web3 detection rules) and delivers them in the formats SOC tooling
// speaks: OCSF Detection Finding with a Web3 extension, CEF, syslog (RFC 5424), OpenTelemetry
// logs (OTLP/HTTP JSON), signed webhooks, JSON Lines and the OpenSearch bulk API.
package siem

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
	"github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/collector"
)

// Severity of a finding.
type Severity string

const (
	SevInfo     Severity = "info"
	SevLow      Severity = "low"
	SevMedium   Severity = "medium"
	SevHigh     Severity = "high"
	SevCritical Severity = "critical"
)

var sevRank = map[Severity]int{SevInfo: 1, SevLow: 2, SevMedium: 3, SevHigh: 4, SevCritical: 5}

// Rank orders severities from info (1) to critical (5); unknown is 0.
func (s Severity) Rank() int { return sevRank[s] }

// OCSFID is the OCSF severity_id (1 informational … 5 critical).
func (s Severity) OCSFID() int { return sevRank[s] }

// CEF is the CEF severity (0-10).
func (s Severity) CEF() int {
	return map[Severity]int{SevInfo: 1, SevLow: 3, SevMedium: 5, SevHigh: 8, SevCritical: 10}[s]
}

// Syslog is the RFC 5424 severity (0 emergency … 7 debug).
func (s Severity) Syslog() int {
	return map[Severity]int{SevInfo: 6, SevLow: 5, SevMedium: 4, SevHigh: 3, SevCritical: 2}[s]
}

// OTel returns the OpenTelemetry SeverityNumber and SeverityText.
func (s Severity) OTel() (int, string) {
	switch s {
	case SevCritical:
		return 21, "FATAL"
	case SevHigh:
		return 17, "ERROR"
	case SevMedium:
		return 13, "WARN"
	case SevLow:
		return 10, "INFO2"
	}
	return 9, "INFO"
}

// ParseSeverity accepts a severity name.
func ParseSeverity(s string) (Severity, error) {
	v := Severity(strings.ToLower(s))
	if v.Rank() == 0 {
		return "", fmt.Errorf("unknown severity %q", s)
	}
	return v, nil
}

// Alert is a finding produced by a rule from one or more events.
type Alert struct {
	ID          string              `json:"id"`
	Rule        string              `json:"rule"`
	Title       string              `json:"title"`
	Description string              `json:"description"`
	Severity    Severity            `json:"severity"`
	Time        string              `json:"time"`       // time of the triggering event
	CreatedAt   string              `json:"created_at"` // when the rule fired
	Chain       t.Chain             `json:"chain,omitempty"`
	Subject     *t.Address          `json:"subject,omitempty"`
	Tags        []string            `json:"tags,omitempty"`
	TxHash      string              `json:"tx_hash,omitempty"`
	Block       *collector.BlockRef `json:"block,omitempty"`
	Events      []string            `json:"events"`          // triggering event IDs
	Facts       map[string]any      `json:"facts,omitempty"` // rule-specific evidence
	Provenance  *t.SourceProvenance `json:"provenance,omitempty"`
}

// TimeValue parses Time.
func (a *Alert) TimeValue() time.Time {
	ts, err := time.Parse(time.RFC3339, a.Time)
	if err != nil {
		return time.Now().UTC()
	}
	return ts
}

func (a Alert) String() string {
	b, _ := json.Marshal(a)
	return string(b)
}

// newAlert fills the envelope from the triggering event.
func newAlert(rule string, sev Severity, ev collector.Event, key, title, desc string, facts map[string]any) Alert {
	return Alert{
		ID:          collector.EventID("alert", rule, key),
		Rule:        rule,
		Title:       title,
		Description: desc,
		Severity:    sev,
		Time:        ev.Time,
		CreatedAt:   collector.Now().Format(time.RFC3339),
		Chain:       ev.Chain,
		Subject:     ev.Subject,
		Tags:        ev.Tags,
		TxHash:      ev.TxHash,
		Block:       ev.Block,
		Events:      []string{ev.ID},
		Facts:       facts,
		Provenance:  ev.Provenance,
	}
}
