package timeline

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func load(t *testing.T, name string, skew time.Duration) Input {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "examples", name))
	if err != nil {
		t.Fatal(err)
	}
	return Input{Name: name, Data: b, Skew: skew}
}

func TestDetect(t *testing.T) {
	for name, want := range map[string]string{"collector-events.jsonl": "events", "siem-alerts.jsonl": "alerts", "exchange-log.csv": "csv"} {
		in := load(t, name, 0)
		if got := Detect(in.Name, in.Data); got != want {
			t.Errorf("%s: %s want %s", name, got, want)
		}
	}
	if Detect("x.json", []byte(`{"spec":"ceg-evidence/1","id":"b"}`)) != "bundle" {
		t.Error("bundle")
	}
}

func TestCorrelation(t *testing.T) {
	tl, err := Build([]Input{load(t, "collector-events.jsonl", 0), load(t, "siem-alerts.jsonl", 0), load(t, "exchange-log.csv", -90*time.Second)}, Options{Window: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if len(tl.Events) != 8 {
		t.Fatalf("events: %d", len(tl.Events))
	}
	for i := 1; i < len(tl.Events); i++ {
		if tl.Events[i].Time.Before(tl.Events[i-1].Time) {
			t.Fatal("not sorted")
		}
	}
	if len(tl.Incidents) != 1 {
		t.Fatalf("incidents: %+v", tl.Incidents)
	}
	inc := tl.Incidents[0]
	// login + withdrawal + approval + alert + transfer + alert = 6; the 11:40 deposit is outside the 1h window; the balance event is unrelated.
	if len(inc.Events) != 6 || inc.Severity != "critical" || len(inc.Sources) != 3 {
		t.Fatalf("incident: %+v", inc)
	}
	if !strings.Contains(strings.Join(inc.Entities, " "), "account:U-1029") {
		t.Fatalf("entities: %v", inc.Entities)
	}
	// skew applied: the CSV login is at 09:10:30 local clock → 09:09:00 corrected.
	login := tl.Events[1]
	if login.Title != "login from new device" || login.Time.Format("15:04:05") != "09:09:00" || login.OriginalTime.Format("15:04:05") != "09:10:30" {
		t.Fatalf("skew: %+v", login)
	}
	// A 24h window pulls in the later deposit to the drainer.
	tl2, _ := Build([]Input{load(t, "collector-events.jsonl", 0), load(t, "siem-alerts.jsonl", 0), load(t, "exchange-log.csv", -90*time.Second)}, Options{})
	if len(tl2.Incidents) != 1 || len(tl2.Incidents[0].Events) != 7 {
		t.Fatalf("24h: %+v", tl2.Incidents)
	}
	// Fan-out limit stops hub entities from linking.
	tl3, _ := Build([]Input{load(t, "collector-events.jsonl", 0), load(t, "siem-alerts.jsonl", 0)}, Options{MaxFanout: 1})
	if len(tl3.Incidents) != 0 || len(tl3.Skipped) == 0 {
		t.Fatalf("fanout: %+v %v", tl3.Incidents, tl3.Skipped)
	}
	var h, c bytes.Buffer
	if WriteHTML(&h, tl) != nil || WriteCSV(&c, tl) != nil || !strings.Contains(h.String(), "INC-001") || strings.Count(c.String(), "\n") != 9 {
		t.Fatal("renderers")
	}
}

func TestDuplicateEventsCountOnce(t *testing.T) {
	a := load(t, "collector-events.jsonl", 0)
	b := a
	b.Name = "copy.jsonl"
	tl, err := Build([]Input{a, b}, Options{})
	if err != nil || len(tl.Events) != 3 {
		t.Fatalf("%v %d", err, len(tl.Events))
	}
}

func TestBadInputs(t *testing.T) {
	if _, err := Build([]Input{{Name: "x.csv", Data: []byte("a,b\n1,2\n")}}, Options{}); err == nil {
		t.Fatal("csv without time column")
	}
	if _, err := Build([]Input{{Name: "x.jsonl", Data: []byte(`{"time":"yesterday"}`)}}, Options{}); err == nil {
		t.Fatal("bad time")
	}
	if _, _, err := Parse(Input{Name: "x", Format: "pdf", Data: []byte("x")}); err == nil {
		t.Fatal("unknown format")
	}
}
