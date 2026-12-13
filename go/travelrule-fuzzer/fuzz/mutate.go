package fuzz

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"sort"
	"strconv"
	"strings"
)

// Mutation classes decide which oracle applies.
const (
	// Invalidating mutations make a payload non-conformant: a conforming validator must reject it.
	Invalidating = "invalidating"
	// Neutral mutations stress parsing (wrong types, nesting, garbage); only crash and
	// determinism oracles apply.
	Neutral = "neutral"
	// Equivalent mutations change the bytes but not the meaning: the verdict must not change.
	Equivalent = "equivalent"
)

// Mutator is one named transformation.
type Mutator struct {
	Name  string
	Class string
	// Tree mutates the parsed JSON; it reports false when the document has nothing to mutate.
	Tree func(r *rand.Rand, doc any) (any, bool)
	// Raw rewrites the serialized bytes (equivalent transforms only).
	Raw func(r *rand.Rand, b []byte) []byte
}

type hit struct {
	parent any // map[string]any or []any
	key    string
	idx    int
	value  any
}

// walk calls fn for every value whose object key matches pred (array elements have key "").
func walk(doc any, pred func(key string, v any, parent map[string]any) bool) []hit {
	var out []hit
	var rec func(parent any, key string, idx int, v any)
	rec = func(parent any, key string, idx int, v any) {
		if pm, ok := parent.(map[string]any); ok && pred(key, v, pm) {
			out = append(out, hit{parent, key, idx, v})
		}
		switch x := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys) // deterministic order for a given seed
			for _, k := range keys {
				rec(x, k, 0, x[k])
			}
		case []any:
			for i, e := range x {
				rec(x, "", i, e)
			}
		}
	}
	rec(nil, "", 0, doc)
	return out
}

func set(h hit, v any) {
	switch p := h.parent.(type) {
	case map[string]any:
		p[h.key] = v
	case []any:
		p[h.idx] = v
	}
}

func pick[T any](r *rand.Rand, xs []T) T { return xs[r.IntN(len(xs))] }

func keyIn(keys ...string) func(string, any, map[string]any) bool {
	return func(k string, _ any, _ map[string]any) bool {
		for _, x := range keys {
			if k == x {
				return true
			}
		}
		return false
	}
}

func stringKeys(keys ...string) func(string, any, map[string]any) bool {
	in := keyIn(keys...)
	return func(k string, v any, p map[string]any) bool {
		_, ok := v.(string)
		return ok && in(k, v, p)
	}
}

func mutateHit(pred func(string, any, map[string]any) bool, fn func(r *rand.Rand, h hit) bool) func(*rand.Rand, any) (any, bool) {
	return func(r *rand.Rand, doc any) (any, bool) {
		hs := walk(doc, pred)
		if len(hs) == 0 {
			return doc, false
		}
		return doc, fn(r, pick(r, hs))
	}
}

var nameKeys = []string{"primaryIdentifier", "secondaryIdentifier", "legalPersonName"}

// Mutators is the built-in catalogue.
var Mutators = []Mutator{
	// --- invalidating ------------------------------------------------------------------
	{Name: "country-invalid", Class: Invalidating, Tree: mutateHit(stringKeys("country", "countryOfResidence", "countryOfRegistration"), func(r *rand.Rand, h hit) bool {
		set(h, pick(r, []string{"XX", "D1", "DEU", "de", "D", "ZZ"}))
		return true
	})},
	{Name: "lei-checksum", Class: Invalidating, Tree: mutateHit(func(k string, v any, p map[string]any) bool {
		s, ok := v.(string)
		return ok && k == "nationalIdentifier" && p["nationalIdentifierType"] == "LEIX" && len(s) == 20
	}, func(r *rand.Rand, h hit) bool {
		s := h.value.(string)
		last := s[19]
		repl := byte('0' + (int(last-'0')+1+r.IntN(8))%10)
		if last < '0' || last > '9' {
			repl = '0'
		}
		set(h, s[:19]+string(repl))
		return true
	})},
	{Name: "date-invalid", Class: Invalidating, Tree: mutateHit(stringKeys("dateOfBirth"), func(r *rand.Rand, h hit) bool {
		set(h, pick(r, []string{"1988-02-30", "1988-13-01", "02/04/1988", "2999-01-01", "19880402", "1988-4-2"}))
		return true
	})},
	{Name: "name-type-invalid", Class: Invalidating, Tree: mutateHit(stringKeys("nameIdentifierType", "legalPersonNameIdentifierType"), func(r *rand.Rand, h hit) bool {
		set(h, pick(r, []string{"XXXX", "legl", "", "LEGAL"}))
		return true
	})},
	{Name: "name-invisible-char", Class: Invalidating, Tree: mutateHit(stringKeys(nameKeys...), func(r *rand.Rand, h hit) bool {
		rs := []rune(h.value.(string))
		zw := pick(r, []rune{'\u200b', '\u200d', '\u202e', '\u2066', '\ufeff'})
		j := r.IntN(len(rs) + 1)
		set(h, string(rs[:j])+string(zw)+string(rs[j:]))
		return true
	})},
	{Name: "name-control-char", Class: Invalidating, Tree: mutateHit(stringKeys(nameKeys...), func(r *rand.Rand, h hit) bool {
		set(h, h.value.(string)+pick(r, []string{"\u0000", "\u0007", "\u001b[31m", "\r\nX-Injected: 1"}))
		return true
	})},
	{Name: "name-oversize", Class: Invalidating, Tree: mutateHit(stringKeys(nameKeys...), func(r *rand.Rand, h hit) bool {
		set(h, strings.Repeat(pick(r, []string{"A", "é", "名"}), 101+r.IntN(5000)))
		return true
	})},
	{Name: "drop-name", Class: Invalidating, Tree: mutateHit(func(k string, v any, _ map[string]any) bool {
		m, ok := v.(map[string]any)
		_, has := m["name"]
		return ok && has && (k == "naturalPerson" || k == "legalPerson")
	}, func(_ *rand.Rand, h hit) bool {
		delete(h.value.(map[string]any), "name")
		return true
	})},
	{Name: "empty-name-identifiers", Class: Invalidating, Tree: mutateHit(keyIn("nameIdentifier"), func(_ *rand.Rand, h hit) bool {
		set(h, []any{})
		return true
	})},
	{Name: "drop-persons", Class: Invalidating, Tree: mutateHit(keyIn("originatorPersons", "beneficiaryPersons"), func(r *rand.Rand, h hit) bool {
		if r.IntN(2) == 0 {
			delete(h.parent.(map[string]any), h.key)
		} else {
			set(h, []any{})
		}
		return true
	})},
	{Name: "both-person-types", Class: Invalidating, Tree: mutateHit(func(_ string, v any, _ map[string]any) bool {
		m, ok := v.(map[string]any)
		_, np := m["naturalPerson"]
		_, lp := m["legalPerson"]
		return ok && np != lp
	}, func(_ *rand.Rand, h hit) bool {
		m := h.value.(map[string]any)
		if _, ok := m["naturalPerson"]; ok {
			m["legalPerson"] = map[string]any{"name": map[string]any{"nameIdentifier": []any{map[string]any{"legalPersonName": "Shadow Ltd", "legalPersonNameIdentifierType": "LEGL"}}}}
		} else {
			m["naturalPerson"] = map[string]any{"name": map[string]any{"nameIdentifier": []any{map[string]any{"primaryIdentifier": "Shadow", "nameIdentifierType": "LEGL"}}}}
		}
		return true
	})},
	// --- neutral -----------------------------------------------------------------------
	{Name: "wrong-type", Class: Neutral, Tree: mutateHit(func(k string, _ any, _ map[string]any) bool { return k != "" }, func(r *rand.Rand, h hit) bool {
		set(h, pick(r, []any{nil, true, json.Number("0"), json.Number("-1e309"), json.Number("123456789012345678901234567890"), []any{}, map[string]any{}, ""}))
		return true
	})},
	{Name: "deep-nesting", Class: Neutral, Tree: mutateHit(func(k string, _ any, _ map[string]any) bool { return k != "" }, func(r *rand.Rand, h hit) bool {
		var v any = h.value
		for range 64 + r.IntN(400) {
			v = []any{v}
		}
		set(h, v)
		return true
	})},
	{Name: "unknown-field", Class: Neutral, Tree: mutateHit(func(_ string, v any, _ map[string]any) bool { _, ok := v.(map[string]any); return ok }, func(r *rand.Rand, h hit) bool {
		h.value.(map[string]any)[pick(r, []string{"__proto__", "constructor", "$where", "x-extra", "naturalperson"})] = "injected"
		return true
	})},
	{Name: "garbage-string", Class: Neutral, Tree: mutateHit(func(_ string, v any, _ map[string]any) bool { _, ok := v.(string); return ok }, func(r *rand.Rand, h hit) bool {
		set(h, pick(r, []string{"\xed\xa0\x80", "%s%s%n", "'; DROP TABLE vasps; --", "<script>alert(1)</script>", "{{7*7}}", "${jndi:ldap://x}", strings.Repeat("\u0301", 300)}))
		return true
	})},
	{Name: "amount-hostile", Class: Neutral, Tree: mutateHit(stringKeys("amount"), func(r *rand.Rand, h hit) bool {
		set(h, pick(r, []string{"-1", "NaN", "Infinity", "1e400", "0x10", "1,000", " 500", "500.000000000000000000000001", ""}))
		return true
	})},
	// --- equivalent --------------------------------------------------------------------
	{Name: "amount-trailing-zeros", Class: Equivalent, Tree: mutateHit(func(k string, v any, p map[string]any) bool {
		s, ok := v.(string)
		_, err := strconv.ParseFloat(s, 64)
		return ok && k == "amount" && err == nil && !strings.ContainsAny(s, "eE")
	}, func(r *rand.Rand, h hit) bool {
		s := h.value.(string)
		if !strings.Contains(s, ".") {
			s += "."
		}
		set(h, s+strings.Repeat("0", 1+r.IntN(4)))
		return true
	})},
	{Name: "reorder-keys", Class: Equivalent},    // applied at serialization
	{Name: "whitespace", Class: Equivalent},      // applied at serialization
	{Name: "unicode-escapes", Class: Equivalent}, // applied at serialization
}

// ByName returns the mutator.
func ByName(n string) (Mutator, bool) {
	for _, m := range Mutators {
		if m.Name == n {
			return m, true
		}
	}
	return Mutator{}, false
}

// Encode serializes doc with keys in a random (seeded) or sorted order, optionally pretty, and
// optionally escaping every non-ASCII rune as \uXXXX. All variants are the same JSON value.
func Encode(doc any, r *rand.Rand, shuffle, pretty, escape bool) []byte {
	var b bytes.Buffer
	var enc func(v any, depth int)
	nl := func(depth int) {
		if pretty {
			b.WriteByte('\n')
			b.WriteString(strings.Repeat("  ", depth))
		}
	}
	str := func(s string) {
		if !escape {
			j, _ := json.Marshal(s)
			// json.Marshal escapes <, >, & for HTML; that is still the same JSON string.
			b.Write(j)
			return
		}
		b.WriteByte('"')
		for _, c := range s {
			switch {
			case c == '"' || c == '\\':
				b.WriteByte('\\')
				b.WriteRune(c)
			case c < 0x20 || c > 0x7e:
				if c > 0xffff {
					c -= 0x10000
					fmt.Fprintf(&b, `\u%04x\u%04x`, 0xd800+(c>>10), 0xdc00+(c&0x3ff))
				} else {
					fmt.Fprintf(&b, `\u%04x`, c)
				}
			default:
				b.WriteRune(c)
			}
		}
		b.WriteByte('"')
	}
	enc = func(v any, depth int) {
		switch x := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			if shuffle && r != nil {
				r.Shuffle(len(keys), func(i, j int) { keys[i], keys[j] = keys[j], keys[i] })
			}
			b.WriteByte('{')
			for i, k := range keys {
				if i > 0 {
					b.WriteByte(',')
				}
				nl(depth + 1)
				str(k)
				b.WriteByte(':')
				if pretty {
					b.WriteByte(' ')
				}
				enc(x[k], depth+1)
			}
			if len(keys) > 0 {
				nl(depth)
			}
			b.WriteByte('}')
		case []any:
			b.WriteByte('[')
			for i, e := range x {
				if i > 0 {
					b.WriteByte(',')
				}
				nl(depth + 1)
				enc(e, depth+1)
			}
			if len(x) > 0 {
				nl(depth)
			}
			b.WriteByte(']')
		case string:
			str(x)
		case json.Number:
			b.WriteString(x.String())
		case bool:
			b.WriteString(strconv.FormatBool(x))
		case nil:
			b.WriteString("null")
		default:
			j, _ := json.Marshal(x)
			b.Write(j)
		}
	}
	enc(doc, 0)
	return b.Bytes()
}

// Parse decodes a document keeping numbers exact.
func Parse(b []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// Clone deep-copies a parsed document.
func Clone(v any) any {
	switch x := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[k] = Clone(e)
		}
		return m
	case []any:
		s := make([]any, len(x))
		for i, e := range x {
			s[i] = Clone(e)
		}
		return s
	}
	return v
}
