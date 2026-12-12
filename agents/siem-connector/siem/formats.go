package siem

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Product identifies the connector in SIEM formats.
var Product = struct{ Vendor, Name, Version string }{"ChainEvidence Guard", "siem-connector", "0.1.0"}

// OCSF extension that adds the web3 object to findings. Its definition (extension.json,
// dictionary.json, objects/web3.json) is in integrations/ocsf/ceg_web3 for loading into an
// OCSF schema server.
const (
	OCSFVersion          = "1.4.0"
	OCSFExtensionName    = "ceg_web3"
	OCSFExtensionUID     = "999"
	OCSFExtensionVersion = "0.1.0"
)

// OCSF encodes an alert as an OCSF Detection Finding (class 2004, category 2 Findings).
func OCSF(a Alert) map[string]any {
	ts := a.TimeValue().UnixMilli()
	created, _ := time.Parse(time.RFC3339, a.CreatedAt)
	web3 := map[string]any{"rule": a.Rule, "events": a.Events}
	if a.Chain != "" {
		web3["chain"] = a.Chain
	}
	if a.Subject != nil {
		web3["address"] = a.Subject.Address
	}
	if a.TxHash != "" {
		web3["tx_hash"] = a.TxHash
	}
	if a.Block != nil {
		web3["block_number"], web3["block_hash"] = a.Block.Number, a.Block.Hash
	}
	if len(a.Tags) > 0 {
		web3["tags"] = a.Tags
	}
	if len(a.Facts) > 0 {
		web3["facts"] = a.Facts
	}
	if a.Provenance != nil {
		web3["provenance"] = a.Provenance
	}
	f := map[string]any{
		"class_uid":     2004,
		"class_name":    "Detection Finding",
		"category_uid":  2,
		"category_name": "Findings",
		"activity_id":   1,
		"activity_name": "Create",
		"type_uid":      200401,
		"type_name":     "Detection Finding: Create",
		"time":          ts,
		"severity_id":   a.Severity.OCSFID(),
		"severity":      ocsfSeverityName(a.Severity),
		"status_id":     1,
		"status":        "New",
		"message":       a.Title,
		"finding_info": map[string]any{
			"uid":             a.ID,
			"title":           a.Title,
			"desc":            a.Description,
			"types":           []string{"web3/" + a.Rule},
			"analytic":        map[string]any{"name": a.Rule, "type_id": 1, "type": "Rule", "uid": a.Rule},
			"created_time":    created.UnixMilli(),
			"first_seen_time": ts,
			"last_seen_time":  ts,
			"related_events":  relatedEvents(a.Events),
		},
		"metadata": map[string]any{
			"version":    OCSFVersion,
			"product":    map[string]any{"name": Product.Name, "vendor_name": Product.Vendor, "version": Product.Version},
			"uid":        a.ID,
			"extensions": []map[string]any{{"name": OCSFExtensionName, "uid": OCSFExtensionUID, "version": OCSFExtensionVersion}},
			"labels":     a.Tags,
		},
		"web3": web3,
	}
	if a.Subject != nil {
		f["resources"] = []map[string]any{{"uid": a.Subject.Address, "type": "blockchain_address", "region": string(a.Subject.Chain)}}
	}
	return f
}

func relatedEvents(ids []string) []map[string]any {
	out := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		out = append(out, map[string]any{"uid": id, "product_uid": "crypto-intel-collector"})
	}
	return out
}

func ocsfSeverityName(s Severity) string {
	return map[Severity]string{SevInfo: "Informational", SevLow: "Low", SevMedium: "Medium", SevHigh: "High", SevCritical: "Critical"}[s]
}

// cefHeader escapes | and \ in CEF header fields.
func cefHeader(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "|", `\|`)
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

// cefValue escapes \, = and newlines in CEF extension values.
func cefValue(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "=", `\=`)
	s = strings.ReplaceAll(s, "\r", `\r`)
	return strings.ReplaceAll(s, "\n", `\n`)
}

// CEF encodes an alert as an ArcSight Common Event Format line (no syslog header).
func CEF(a Alert) string {
	ext := [][2]string{
		{"rt", strconv.FormatInt(a.TimeValue().UnixMilli(), 10)},
		{"externalId", a.ID},
		{"msg", a.Description},
		{"cat", "web3/" + a.Rule},
	}
	if a.Subject != nil {
		ext = append(ext, [2]string{"duser", a.Subject.Address})
	}
	if a.Chain != "" {
		ext = append(ext, [2]string{"cs1Label", "chain"}, [2]string{"cs1", string(a.Chain)})
	}
	if a.TxHash != "" {
		ext = append(ext, [2]string{"cs2Label", "txHash"}, [2]string{"cs2", a.TxHash})
	}
	if a.Block != nil {
		ext = append(ext, [2]string{"cn1Label", "blockNumber"}, [2]string{"cn1", strconv.FormatUint(a.Block.Number, 10)})
	}
	if len(a.Tags) > 0 {
		ext = append(ext, [2]string{"cs3Label", "tags"}, [2]string{"cs3", strings.Join(a.Tags, ",")})
	}
	if len(a.Facts) > 0 {
		b, _ := json.Marshal(a.Facts)
		ext = append(ext, [2]string{"cs4Label", "facts"}, [2]string{"cs4", string(b)})
	}
	ext = append(ext, [2]string{"cs5Label", "events"}, [2]string{"cs5", strings.Join(a.Events, ",")})
	parts := make([]string, 0, len(ext))
	for _, kv := range ext {
		parts = append(parts, kv[0]+"="+cefValue(kv[1]))
	}
	return fmt.Sprintf("CEF:0|%s|%s|%s|%s|%s|%d|%s", cefHeader(Product.Vendor), cefHeader(Product.Name), cefHeader(Product.Version),
		cefHeader(a.Rule), cefHeader(a.Title), a.Severity.CEF(), strings.Join(parts, " "))
}

// SyslogFacility is the facility used for syslog output (default 10, security/authorization).
var SyslogFacility = 10

// SyslogEnterpriseID is the private enterprise number in structured-data IDs. 32473 is the
// IANA number reserved for documentation (RFC 5612); set your own for production.
var SyslogEnterpriseID = "32473"

func sdEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`).Replace(s)
}

func headerField(s string, max int) string {
	if s == "" {
		return "-"
	}
	var b strings.Builder
	for _, r := range s {
		if r > 32 && r < 127 {
			b.WriteRune(r)
		}
		if b.Len() == max {
			break
		}
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

// Syslog encodes an alert as an RFC 5424 message with structured data
// [ceg@PEN rule= severity= chain= address= tx= block= id=] and the CEF line as MSG (BOM-prefixed UTF-8).
func Syslog(a Alert, hostname string) string {
	if hostname == "" {
		hostname, _ = os.Hostname()
	}
	pri := SyslogFacility*8 + a.Severity.Syslog()
	ts := a.TimeValue().UTC().Format("2006-01-02T15:04:05.000Z07:00")
	params := [][2]string{{"id", a.ID}, {"rule", a.Rule}, {"severity", string(a.Severity)}}
	if a.Chain != "" {
		params = append(params, [2]string{"chain", string(a.Chain)})
	}
	if a.Subject != nil {
		params = append(params, [2]string{"address", a.Subject.Address})
	}
	if a.TxHash != "" {
		params = append(params, [2]string{"tx", a.TxHash})
	}
	if a.Block != nil {
		params = append(params, [2]string{"block", strconv.FormatUint(a.Block.Number, 10)})
	}
	var sd strings.Builder
	sd.WriteString("[ceg@" + SyslogEnterpriseID)
	for _, p := range params {
		sd.WriteString(" " + p[0] + `="` + sdEscape(p[1]) + `"`)
	}
	sd.WriteString("]")
	return fmt.Sprintf("<%d>1 %s %s %s %d %s %s \ufeff%s", pri, ts, headerField(hostname, 255), headerField(Product.Name, 48),
		os.Getpid(), headerField(a.Rule, 32), sd.String(), CEF(a))
}

// OTLPLogs encodes alerts as an OTLP/HTTP JSON ExportLogsServiceRequest body.
func OTLPLogs(alerts []Alert, serviceName string) map[string]any {
	if serviceName == "" {
		serviceName = Product.Name
	}
	records := make([]map[string]any, 0, len(alerts))
	for _, a := range alerts {
		num, text := a.Severity.OTel()
		attrs := map[string]any{
			"ceg.alert.id": a.ID, "ceg.rule": a.Rule, "ceg.severity": string(a.Severity), "event.name": "web3." + a.Rule,
		}
		if a.Chain != "" {
			attrs["blockchain.chain"] = string(a.Chain)
		}
		if a.Subject != nil {
			attrs["blockchain.address"] = a.Subject.Address
		}
		if a.TxHash != "" {
			attrs["blockchain.tx_hash"] = a.TxHash
		}
		if a.Block != nil {
			attrs["blockchain.block_number"] = int64(a.Block.Number)
		}
		if len(a.Tags) > 0 {
			attrs["ceg.tags"] = a.Tags
		}
		if len(a.Facts) > 0 {
			b, _ := json.Marshal(a.Facts)
			attrs["ceg.facts"] = string(b)
		}
		created, _ := time.Parse(time.RFC3339, a.CreatedAt)
		records = append(records, map[string]any{
			"timeUnixNano":         strconv.FormatInt(a.TimeValue().UnixNano(), 10),
			"observedTimeUnixNano": strconv.FormatInt(created.UnixNano(), 10),
			"severityNumber":       num,
			"severityText":         text,
			"body":                 map[string]any{"stringValue": a.Title + ": " + a.Description},
			"attributes":           otelAttrs(attrs),
		})
	}
	return map[string]any{"resourceLogs": []any{map[string]any{
		"resource": map[string]any{"attributes": otelAttrs(map[string]any{"service.name": serviceName, "service.version": Product.Version})},
		"scopeLogs": []any{map[string]any{
			"scope":      map[string]any{"name": "github.com/Jest-Test-Team/web3.0-sec/agents/siem-connector", "version": Product.Version},
			"logRecords": records,
		}},
	}}}
}

func otelValue(v any) map[string]any {
	switch x := v.(type) {
	case string:
		return map[string]any{"stringValue": x}
	case int64:
		return map[string]any{"intValue": strconv.FormatInt(x, 10)}
	case bool:
		return map[string]any{"boolValue": x}
	case []string:
		vals := make([]any, 0, len(x))
		for _, s := range x {
			vals = append(vals, map[string]any{"stringValue": s})
		}
		return map[string]any{"arrayValue": map[string]any{"values": vals}}
	}
	return map[string]any{"stringValue": fmt.Sprint(v)}
}

func otelAttrs(m map[string]any) []any {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]any, 0, len(keys))
	for _, k := range keys {
		out = append(out, map[string]any{"key": k, "value": otelValue(m[k])})
	}
	return out
}
