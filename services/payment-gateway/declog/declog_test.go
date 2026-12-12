package declog

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Jest-Test-Team/web3.0-sec/go/signing"
)

func TestSignedChain(t *testing.T) {
	ctx := context.Background()
	s, err := signing.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close(ctx)
	key, err := s.Keygen(ctx, signing.MlDsa65Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "decisions.jsonl")
	l, err := Open(ctx, s, key, path)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if _, err := l.Append(ctx, map[string]any{"i": i, "outcome": "approved"}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	// Re-open continues the chain.
	l, err = Open(ctx, s, key, path)
	if err != nil {
		t.Fatal(err)
	}
	l.Append(ctx, map[string]any{"i": 3})
	l.Close()
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	b, _ := os.ReadFile(path)
	recs, err := Parse(bytes.NewReader(b))
	if err != nil || len(recs) != 4 {
		t.Fatal(err, len(recs))
	}
	trust, _ := signing.NewTrustStore(key.PublicOnly())
	pq, _ := s.StagePolicy(ctx, signing.StagePostQuantum)
	if rep, err := Verify(ctx, s, recs, trust, pq); err != nil || !rep.OK {
		t.Fatalf("%v %+v", err, rep)
	}
	// Each kind of tampering is detected.
	edited := append([]Record(nil), recs...)
	edited[1].Entry = json.RawMessage(`{"i":1,"outcome":"denied"}`)
	deleted := append(append([]Record(nil), recs[:1]...), recs[2:]...)
	resealed := append([]Record(nil), recs...)
	resealed[3].Entry = json.RawMessage(`{"i":99}`)
	resealed[3].Hash = digest(resealed[3].Seq, resealed[3].Time, resealed[3].Prev, resealed[3].Entry)
	for name, rs := range map[string][]Record{"edited": edited, "deleted": deleted, "resealed": resealed} {
		rep, err := Verify(ctx, s, rs, trust, nil)
		if err != nil || rep.OK {
			t.Errorf("%s: %v %+v", name, err, rep)
		}
	}
	// Appending to a tampered file is refused.
	var buf bytes.Buffer
	for _, r := range edited {
		line, _ := json.Marshal(r)
		buf.Write(append(line, '\n'))
	}
	os.WriteFile(path, buf.Bytes(), 0o600)
	if _, err := Open(ctx, s, key, path); err == nil {
		t.Fatal("tampered log reopened")
	}
}
