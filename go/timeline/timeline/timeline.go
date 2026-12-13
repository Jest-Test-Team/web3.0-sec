// Package timeline is the Forensic Timeline Correlator (N9). It merges heterogeneous sources
// into one time-ordered timeline: crypto-intel-collector events (E4), SIEM connector alerts (H3),
// evidence bundles (N1), CSV exports (exchange, custody, wallet logs) and generic JSON lines. It
// corrects each source's clock skew and links events that share an entity (address, transaction
// hash, IP address, account) within a time window into incidents.
package timeline

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Severity names (shared with the SIEM connector): info < low < medium < high < critical.
var sevRank = map[string]int{"": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

// Event is one normalized timeline entry.
type Event struct {
	ID           string    `json:"id"`
	Time         time.Time `json:"time"`          // corrected time
	OriginalTime time.Time `json:"original_time"` // as written by the source
	Source       string    `json:"source"`        // input name
	Format       string    `json:"format"`        // events | alerts | bundle | csv | jsonl
	Kind         string    `json:"kind"`
	Title        string    `json:"title"`
	Severity     string    `json:"severity,omitempty"`
	Entities     []string  `json:"entities"` // addr:0x…, tx:0x…, ip:…, account:…, btc:…
	Incident     string    `json:"incident,omitempty"`
}

// Incident is a connected group of events.
type Incident struct {
	ID       string    `json:"id"`
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	Events   []string  `json:"events"`
	Sources  []string  `json:"sources"`
	Entities []string  `json:"entities"` // entities that link two or more events
	Severity string    `json:"severity,omitempty"`
	Summary  string    `json:"summary"`
}

// Timeline is the result.
type Timeline struct {
	Spec      string     `json:"spec"`
	Generated string     `json:"generated_at"`
	Window    string     `json:"window"`
	Sources   []Source   `json:"sources"`
	Events    []Event    `json:"events"`
	Incidents []Incident `json:"incidents"`
	// Skipped lists entities too common to link events (fan-out above the limit).
	Skipped []string `json:"skipped_entities,omitempty"`
}

// Source describes one input after parsing.
type Source struct {
	Name   string `json:"name"`
	Format string `json:"format"`
	Events int    `json:"events"`
	Skew   string `json:"skew_correction"`
}

// Input is one source to merge.
type Input struct {
	Name   string
	Format string        // "" = detect
	Skew   time.Duration // added to every timestamp of this source
	Data   []byte
}

// Options control correlation.
type Options struct {
	Window    time.Duration // max gap between linked events (default 24h)
	MaxFanout int           // entities seen in more events are not used for linking (default 200)
	Now       func() time.Time
}

var (
	reTx   = regexp.MustCompile(`\b0x[0-9a-fA-F]{64}\b`)
	reAddr = regexp.MustCompile(`\b0x[0-9a-fA-F]{40}\b`)
	reIPv4 = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)
	reBTC  = regexp.MustCompile(`\b(?:bc1[02-9ac-hj-np-z]{25,87}|[13][1-9A-HJ-NP-Za-km-z]{25,34})\b`)
)

var accountKeys = []string{"account", "account_id", "user", "user_id", "customer_id", "uid"}
var timeKeys = []string{"time", "timestamp", "@timestamp", "ts", "datetime", "date", "created_at", "at"}
var titleKeys = []string{"title", "message", "msg", "event", "action", "description", "type"}

// entities scans text for identifiers. Hex values are lower-cased; a 64-hex value is a tx hash.
func entities(text string) []string {
	set := map[string]bool{}
	for _, m := range reTx.FindAllString(text, -1) {
		set["tx:"+strings.ToLower(m)] = true
	}
	for _, m := range reAddr.FindAllString(text, -1) {
		set["addr:"+strings.ToLower(m)] = true
	}
	for _, m := range reIPv4.FindAllString(text, -1) {
		set["ip:"+m] = true
	}
	for _, m := range reBTC.FindAllString(text, -1) {
		set["btc:"+m] = true
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	return out
}

// ParseTime accepts RFC 3339, "2006-01-02 15:04:05" (UTC), unix seconds or milliseconds.
func ParseTime(v any) (time.Time, error) {
	switch x := v.(type) {
	case float64:
		return unix(int64(x)), nil
	case json.Number:
		n, err := x.Int64()
		if err != nil {
			return time.Time{}, err
		}
		return unix(n), nil
	case string:
		s := strings.TrimSpace(x)
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return unix(n), nil
		}
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05Z07:00", "2006-01-02 15:04:05", "2006-01-02T15:04:05"} {
			if t, err := time.Parse(layout, s); err == nil {
				return t.UTC(), nil
			}
		}
		return time.Time{}, fmt.Errorf("unrecognized time %q", s)
	}
	return time.Time{}, fmt.Errorf("unrecognized time %v", v)
}

func unix(n int64) time.Time {
	if n > 1e12 { // milliseconds
		return time.UnixMilli(n).UTC()
	}
	return time.Unix(n, 0).UTC()
}

// Detect guesses the format of an input.
func Detect(name string, data []byte) string {
	trim := bytes.TrimSpace(data)
	lower := strings.ToLower(name)
	if strings.HasSuffix(lower, ".csv") {
		return "csv"
	}
	if len(trim) > 0 && trim[0] == '{' {
		var probe map[string]json.RawMessage
		if json.Unmarshal(trim, &probe) == nil {
			if spec, ok := probe["spec"]; ok && bytes.Contains(spec, []byte("ceg-evidence")) {
				return "bundle"
			}
		}
		line := trim
		if i := bytes.IndexByte(trim, '\n'); i > 0 {
			line = trim[:i]
		}
		if bytes.Contains(line, []byte(`"spec_version":"ceg.event/`)) || bytes.Contains(line, []byte(`"spec_version": "ceg.event/`)) {
			return "events"
		}
		if bytes.Contains(line, []byte(`"rule"`)) && bytes.Contains(line, []byte(`"severity"`)) {
			return "alerts"
		}
		return "jsonl"
	}
	return "csv"
}

// Parse turns one input into events.
func Parse(in Input) ([]Event, string, error) {
	format := in.Format
	if format == "" {
		format = Detect(in.Name, in.Data)
	}
	var evs []Event
	var err error
	switch format {
	case "events", "alerts", "jsonl":
		evs, err = parseJSONL(in, format)
	case "bundle":
		evs, err = parseBundle(in)
	case "csv":
		evs, err = parseCSV(in)
	default:
		return nil, format, fmt.Errorf("%s: unknown format %q (events|alerts|bundle|csv|jsonl)", in.Name, format)
	}
	if err != nil {
		return nil, format, err
	}
	for i := range evs {
		evs[i].Source, evs[i].Format = in.Name, format
		evs[i].OriginalTime = evs[i].Time
		evs[i].Time = evs[i].Time.Add(in.Skew)
		sort.Strings(evs[i].Entities)
		if evs[i].ID == "" {
			h := sha256.Sum256(fmt.Appendf(nil, "%s\x00%d\x00%s\x00%s", in.Name, i, evs[i].OriginalTime.Format(time.RFC3339Nano), evs[i].Title))
			evs[i].ID = hex.EncodeToString(h[:8])
		}
	}
	return evs, format, nil
}

func pick(m map[string]any, keys []string) (any, string) {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil && v != "" {
			return v, k
		}
	}
	return nil, ""
}

func parseJSONL(in Input, format string) ([]Event, error) {
	var out []Event
	sc := bufio.NewScanner(bytes.NewReader(in.Data))
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for n := 1; sc.Scan(); n++ {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		var m map[string]any
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.UseNumber()
		if err := dec.Decode(&m); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", in.Name, n, err)
		}
		tv, _ := pick(m, timeKeys)
		ts, err := ParseTime(tv)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", in.Name, n, err)
		}
		ev := Event{Time: ts, Entities: entities(string(line))}
		if id, ok := m["id"].(string); ok {
			ev.ID = id
		}
		switch format {
		case "events":
			ev.Kind, _ = m["kind"].(string)
			ev.Title = ev.Kind
			if src, ok := m["source"].(string); ok {
				ev.Title += " (" + src + ")"
			}
		case "alerts":
			ev.Kind = "alert"
			rule, _ := m["rule"].(string)
			title, _ := m["title"].(string)
			ev.Title = strings.TrimSpace(rule + ": " + title)
			ev.Severity, _ = m["severity"].(string)
		default:
			ev.Kind = "log"
			if v, _ := pick(m, titleKeys); v != nil {
				ev.Title = fmt.Sprint(v)
			}
			if s, ok := m["severity"].(string); ok {
				ev.Severity = strings.ToLower(s)
			}
		}
		if v, k := pick(m, accountKeys); v != nil {
			ev.Entities = append(ev.Entities, "account:"+fmt.Sprint(v))
			_ = k
		}
		out = append(out, ev)
	}
	return out, sc.Err()
}

func parseCSV(in Input) ([]Event, error) {
	r := csv.NewReader(bytes.NewReader(in.Data))
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("%s: header: %w", in.Name, err)
	}
	col := map[string]int{}
	for i, h := range header {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	find := func(keys []string) int {
		for _, k := range keys {
			if i, ok := col[k]; ok {
				return i
			}
		}
		return -1
	}
	tcol, title, acct, sev := find(timeKeys), find(titleKeys), find(accountKeys), find([]string{"severity", "level"})
	if tcol < 0 {
		return nil, fmt.Errorf("%s: no time column (one of %v)", in.Name, timeKeys)
	}
	var out []Event
	for n := 2; ; n++ {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", in.Name, n, err)
		}
		if tcol >= len(rec) {
			continue
		}
		ts, err := ParseTime(rec[tcol])
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", in.Name, n, err)
		}
		ev := Event{Time: ts, Kind: "log", Entities: entities(strings.Join(rec, " "))}
		if title >= 0 && title < len(rec) {
			ev.Title = rec[title]
		} else {
			ev.Title = strings.Join(rec, " | ")
		}
		if acct >= 0 && acct < len(rec) && rec[acct] != "" {
			ev.Entities = append(ev.Entities, "account:"+rec[acct])
		}
		if sev >= 0 && sev < len(rec) {
			ev.Severity = strings.ToLower(rec[sev])
		}
		out = append(out, ev)
	}
	return out, nil
}

// parseBundle emits one event per collected item and per chain-of-custody entry.
func parseBundle(in Input) ([]Event, error) {
	var b struct {
		ID   string `json:"id"`
		Case struct {
			CaseID string `json:"case_id"`
			Title  string `json:"title"`
		} `json:"case"`
		Items   []map[string]any `json:"items"`
		Custody []struct {
			At     string `json:"at"`
			Actor  string `json:"actor"`
			Action string `json:"action"`
			Note   string `json:"note"`
		} `json:"custody"`
	}
	if err := json.Unmarshal(in.Data, &b); err != nil {
		return nil, fmt.Errorf("%s: %w", in.Name, err)
	}
	var out []Event
	for _, it := range b.Items {
		ts, err := ParseTime(it["collected_at"])
		if err != nil {
			return nil, fmt.Errorf("%s: item %v: %w", in.Name, it["id"], err)
		}
		raw, _ := json.Marshal(it)
		typ, _ := it["type"].(string)
		id, _ := it["id"].(string)
		out = append(out, Event{ID: b.ID + "/" + id, Time: ts, Kind: "evidence." + typ,
			Title: fmt.Sprintf("evidence %s collected (case %s)", typ, b.Case.CaseID), Entities: entities(string(raw))})
	}
	for i, c := range b.Custody {
		ts, err := ParseTime(c.At)
		if err != nil {
			return nil, fmt.Errorf("%s: custody %d: %w", in.Name, i, err)
		}
		t := fmt.Sprintf("custody %s by %s (case %s)", c.Action, c.Actor, b.Case.CaseID)
		if c.Note != "" {
			t += ": " + c.Note
		}
		out = append(out, Event{ID: fmt.Sprintf("%s/custody/%d", b.ID, i), Time: ts, Kind: "evidence.custody", Title: t,
			Entities: []string{"case:" + b.Case.CaseID}})
	}
	return out, nil
}

// Build merges inputs and correlates them.
func Build(inputs []Input, o Options) (*Timeline, error) {
	if o.Window == 0 {
		o.Window = 24 * time.Hour
	}
	if o.MaxFanout == 0 {
		o.MaxFanout = 200
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	tl := &Timeline{Spec: "ceg-timeline/1", Generated: o.Now().UTC().Format(time.RFC3339), Window: o.Window.String(), Events: []Event{}, Incidents: []Incident{}}
	seen := map[string]bool{}
	for _, in := range inputs {
		evs, format, err := Parse(in)
		if err != nil {
			return nil, err
		}
		tl.Sources = append(tl.Sources, Source{Name: in.Name, Format: format, Events: len(evs), Skew: in.Skew.String()})
		for _, e := range evs {
			if seen[e.ID] { // the same event exported twice (e.g. two collectors) counts once
				continue
			}
			seen[e.ID] = true
			tl.Events = append(tl.Events, e)
		}
	}
	sort.SliceStable(tl.Events, func(i, j int) bool { return tl.Events[i].Time.Before(tl.Events[j].Time) })
	correlate(tl, o)
	return tl, nil
}

func correlate(tl *Timeline, o Options) {
	n := len(tl.Events)
	parent := make([]int, n)
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	byEntity := map[string][]int{}
	for i, e := range tl.Events {
		for _, en := range e.Entities {
			byEntity[en] = append(byEntity[en], i)
		}
	}
	linking := map[string]bool{}
	for en, idx := range byEntity {
		if len(idx) > o.MaxFanout {
			tl.Skipped = append(tl.Skipped, en)
			continue
		}
		for k := 1; k < len(idx); k++ { // events are time-sorted, so consecutive pairs suffice
			a, b := idx[k-1], idx[k]
			if tl.Events[b].Time.Sub(tl.Events[a].Time) <= o.Window {
				parent[find(a)] = find(b)
				linking[en] = true
			}
		}
	}
	sort.Strings(tl.Skipped)
	groups := map[int][]int{}
	for i := range tl.Events {
		r := find(i)
		groups[r] = append(groups[r], i)
	}
	var comps [][]int
	for _, g := range groups {
		if len(g) >= 2 {
			comps = append(comps, g)
		}
	}
	sort.Slice(comps, func(i, j int) bool { return comps[i][0] < comps[j][0] })
	for k, g := range comps {
		inc := Incident{ID: fmt.Sprintf("INC-%03d", k+1), Start: tl.Events[g[0]].Time, End: tl.Events[g[len(g)-1]].Time}
		srcs, ents, kinds := map[string]bool{}, map[string]int{}, map[string]bool{}
		for _, i := range g {
			e := &tl.Events[i]
			e.Incident = inc.ID
			inc.Events = append(inc.Events, e.ID)
			srcs[e.Source] = true
			kinds[e.Kind] = true
			if sevRank[e.Severity] > sevRank[inc.Severity] {
				inc.Severity = e.Severity
			}
			for _, en := range e.Entities {
				if linking[en] {
					ents[en]++
				}
			}
		}
		for s := range srcs {
			inc.Sources = append(inc.Sources, s)
		}
		sort.Strings(inc.Sources)
		for en, c := range ents {
			if c >= 2 {
				inc.Entities = append(inc.Entities, en)
			}
		}
		sort.Strings(inc.Entities)
		inc.Summary = fmt.Sprintf("%d events from %d source(s) over %s, linked by %d entit(ies)",
			len(g), len(srcs), inc.End.Sub(inc.Start).Round(time.Second), len(inc.Entities))
		tl.Incidents = append(tl.Incidents, inc)
	}
}

// WriteCSV writes the events as CSV.
func WriteCSV(w io.Writer, tl *Timeline) error {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"time", "original_time", "source", "format", "kind", "severity", "incident", "title", "entities", "id"})
	for _, e := range tl.Events {
		_ = cw.Write([]string{e.Time.Format(time.RFC3339Nano), e.OriginalTime.Format(time.RFC3339Nano), e.Source, e.Format, e.Kind,
			e.Severity, e.Incident, e.Title, strings.Join(e.Entities, " "), e.ID})
	}
	cw.Flush()
	return cw.Error()
}
