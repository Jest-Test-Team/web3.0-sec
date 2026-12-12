package collector

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	t "github.com/Jest-Test-Team/web3.0-sec/go/cegtypes"
)

// IngestSource tails a JSON Lines file written by another system (a custody platform, the Agent
// Payment Firewall, a SOAR) and normalizes each line into an event. A line is either a full
// event (with spec_version) or a bare payload for the configured Kind, optionally with
// "time", "chain", "subject", "tags" and "tx_hash" fields next to the payload fields.
//
// The byte offset is checkpointed; if the file shrinks (rotation) reading restarts at 0.
// Invalid lines are counted and skipped, never emitted.
type IngestSource struct {
	Path string
	Kind Kind // for bare payload lines
	// Label names the source in events (default ingest:<file name>).
	Label string
	// MaxLine bounds a single line (default 1 MiB).
	MaxLine int
	// Invalid counts rejected lines since start.
	Invalid int
}

func (s *IngestSource) Name() string {
	if s.Label != "" {
		return s.Label
	}
	return "ingest:" + s.Path
}

type ingestCursor struct {
	Offset int64 `json:"offset"`
}

type envelopeFields struct {
	SpecVersion string     `json:"spec_version"`
	Time        string     `json:"time"`
	Chain       t.Chain    `json:"chain"`
	Subject     *t.Address `json:"subject"`
	Tags        []string   `json:"tags"`
	TxHash      string     `json:"tx_hash"`
	ID          string     `json:"id"`
}

var envelopeKeys = []string{"time", "chain", "subject", "tags", "tx_hash", "id"}

func (s *IngestSource) Poll(ctx context.Context, st *State, emit func(Event)) error {
	var cur ingestCursor
	if _, err := st.Cursor(s.Name(), &cur); err != nil {
		return err
	}
	f, err := os.Open(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil // not written yet
	}
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.Size() < cur.Offset {
		cur.Offset = 0 // rotated or truncated
	}
	if _, err := f.Seek(cur.Offset, io.SeekStart); err != nil {
		return err
	}
	maxLine := s.MaxLine
	if maxLine <= 0 {
		maxLine = 1 << 20
	}
	r := bufio.NewReaderSize(f, 64<<10)
	var errs []error
	lineNo := 0
	for {
		if ctx.Err() != nil {
			break
		}
		line, err := r.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			break // a partial last line is read again next time
		}
		if err != nil {
			return err
		}
		cur.Offset += int64(len(line))
		lineNo++
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		if len(line) > maxLine {
			s.Invalid++
			errs = append(errs, fmt.Errorf("line at offset %d exceeds %d bytes", cur.Offset-int64(len(line)), maxLine))
			continue
		}
		ev, err := s.normalize(line, cur.Offset)
		if err != nil {
			s.Invalid++
			if len(errs) < 10 {
				errs = append(errs, err)
			}
			continue
		}
		emit(ev)
	}
	if err := st.SetCursor(s.Name(), cur); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (s *IngestSource) normalize(line []byte, offset int64) (Event, error) {
	var env envelopeFields
	if err := json.Unmarshal(line, &env); err != nil {
		return Event{}, fmt.Errorf("offset %d: %w", offset, err)
	}
	if env.SpecVersion != "" {
		var ev Event
		if err := json.Unmarshal(line, &ev); err != nil {
			return Event{}, fmt.Errorf("offset %d: %w", offset, err)
		}
		if ev.ObservedAt == "" {
			ev.ObservedAt = Now().Format(time.RFC3339)
		}
		if err := ev.Validate(); err != nil {
			return Event{}, fmt.Errorf("offset %d: %w", offset, err)
		}
		return ev, nil
	}
	if s.Kind == "" {
		return Event{}, fmt.Errorf("offset %d: bare payload but the ingest source has no kind", offset)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(line, &obj); err != nil {
		return Event{}, fmt.Errorf("offset %d: %w", offset, err)
	}
	for _, k := range envelopeKeys {
		delete(obj, k)
	}
	payload, _ := json.Marshal(obj)
	at := Now()
	if env.Time != "" {
		ts, err := time.Parse(time.RFC3339, env.Time)
		if err != nil {
			return Event{}, fmt.Errorf("offset %d: time: %w", offset, err)
		}
		at = ts
	}
	key := env.ID
	if key == "" {
		key = string(line)
	}
	ev, err := NewEvent(s.Kind, s.Name(), at, key, json.RawMessage(payload))
	if err != nil {
		return Event{}, err
	}
	ev.Chain, ev.Subject, ev.Tags, ev.TxHash = env.Chain, env.Subject, env.Tags, strings.ToLower(env.TxHash)
	if ev.Chain == "" && ev.Subject != nil {
		ev.Chain = ev.Subject.Chain
	}
	if err := ev.Validate(); err != nil {
		return Event{}, fmt.Errorf("offset %d: %w", offset, err)
	}
	return ev, nil
}
