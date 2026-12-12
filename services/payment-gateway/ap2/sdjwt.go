// Package ap2 verifies Agent Payments Protocol (AP2 v0.2) payment mandates: SD-JWT (RFC 9901)
// mandates and delegate SD-JWT chains ("~~"-joined, each hop bound to the previous one by
// sd_hash or issuer_jwt_hash and signed by the previous hop's cnf key), then evaluates an open
// Payment Mandate's constraints and a closed Payment Mandate against the payment the gateway is
// about to make. Only ES256 is accepted.
package ap2

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"strings"
	"time"
)

var b64 = base64.RawURLEncoding

// JWK is an EC P-256 JSON Web Key. D is set only on private keys.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	D   string `json:"d,omitempty"`
	Kid string `json:"kid,omitempty"`
}

// PublicKey decodes the key.
func (j JWK) PublicKey() (*ecdsa.PublicKey, error) {
	if j.Kty != "EC" || j.Crv != "P-256" {
		return nil, fmt.Errorf("ap2: unsupported key %s/%s (want EC P-256)", j.Kty, j.Crv)
	}
	x, err1 := b64.DecodeString(j.X)
	y, err2 := b64.DecodeString(j.Y)
	if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
		return nil, errors.New("ap2: malformed EC coordinates")
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	if err != nil {
		return nil, fmt.Errorf("ap2: %w", err)
	}
	return pub, nil
}

// PublicJWK returns the public JWK of a P-256 key.
func PublicJWK(pub *ecdsa.PublicKey, kid string) JWK {
	b, _ := pub.Bytes()
	return JWK{Kty: "EC", Crv: "P-256", X: b64.EncodeToString(b[1:33]), Y: b64.EncodeToString(b[33:]), Kid: kid}
}

// Token is one compact SD-JWT: issuer JWT, disclosures and an optional trailing KB-JWT.
type Token struct {
	IssuerJWT   string
	Disclosures []string
	KBJWT       string
	Header      map[string]any
	Payload     map[string]any
}

// SDJWT is the token without a KB-JWT, ending in "~" (the input to sd_hash).
func (t *Token) SDJWT() string {
	if len(t.Disclosures) == 0 {
		return t.IssuerJWT + "~"
	}
	return t.IssuerJWT + "~" + strings.Join(t.Disclosures, "~") + "~"
}

// Canonical is the full compact serialization.
func (t *Token) Canonical() string { return t.SDJWT() + t.KBJWT }

// SDAlg is the token's _sd_alg (default sha-256).
func (t *Token) SDAlg() string {
	if a, ok := t.Payload["_sd_alg"].(string); ok {
		return a
	}
	return "sha-256"
}

func hasher(alg string) (func() hash.Hash, error) {
	switch alg {
	case "sha-256", "":
		return sha256.New, nil
	case "sha-384":
		return sha512.New384, nil
	case "sha-512":
		return sha512.New, nil
	}
	return nil, fmt.Errorf("ap2: unsupported _sd_alg %q", alg)
}

// HashB64 is base64url(hash(ascii s)) under an SD-JWT hash algorithm.
func HashB64(s, alg string) (string, error) {
	h, err := hasher(alg)
	if err != nil {
		return "", err
	}
	x := h()
	x.Write([]byte(s))
	return b64.EncodeToString(x.Sum(nil)), nil
}

func decodeJSON(seg string) (map[string]any, error) {
	b, err := b64.DecodeString(seg)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("not a JSON object")
	}
	return m, nil
}

// ParseToken parses one compact SD-JWT.
func ParseToken(s string) (*Token, error) {
	if strings.HasPrefix(s, "~") || !strings.Contains(s, "~") {
		return nil, errors.New("ap2: malformed SD-JWT")
	}
	parts := strings.Split(s, "~")
	t := &Token{IssuerJWT: parts[0], Disclosures: parts[1 : len(parts)-1]}
	for _, d := range t.Disclosures {
		if d == "" {
			return nil, errors.New("ap2: empty disclosure")
		}
	}
	if last := parts[len(parts)-1]; last != "" {
		if strings.Count(last, ".") != 2 {
			return nil, errors.New("ap2: malformed KB-JWT")
		}
		t.KBJWT = last
	}
	segs := strings.Split(t.IssuerJWT, ".")
	if len(segs) != 3 {
		return nil, errors.New("ap2: issuer JWT must be header.payload.signature")
	}
	var err error
	if t.Header, err = decodeJSON(segs[0]); err != nil {
		return nil, fmt.Errorf("ap2: JWT header: %w", err)
	}
	if t.Payload, err = decodeJSON(segs[1]); err != nil {
		return nil, fmt.Errorf("ap2: JWT payload: %w", err)
	}
	return t, nil
}

// SplitChain splits a "~~"-joined delegation chain, restoring the "~" that joining strips.
func SplitChain(s string) ([]*Token, error) {
	s = strings.TrimSpace(s)
	if len(s) > 256<<10 {
		return nil, errors.New("ap2: mandate too large")
	}
	segs := strings.Split(s, "~~")
	if len(segs) > 8 {
		return nil, errors.New("ap2: delegation chain too long")
	}
	out := make([]*Token, len(segs))
	for i, seg := range segs {
		if i < len(segs)-1 && !strings.HasSuffix(seg, "~") {
			parts := strings.Split(seg, "~")
			if strings.Count(parts[len(parts)-1], ".") != 2 || len(parts) == 1 {
				seg += "~"
			}
		}
		if !strings.Contains(seg, "~") {
			seg += "~"
		}
		t, err := ParseToken(seg)
		if err != nil {
			return nil, fmt.Errorf("token %d: %w", i, err)
		}
		out[i] = t
	}
	return out, nil
}

// verifyJWS checks an ES256 compact JWS.
func verifyJWS(jws string, pub *ecdsa.PublicKey) error {
	segs := strings.Split(jws, ".")
	if len(segs) != 3 {
		return errors.New("ap2: malformed JWS")
	}
	h, err := decodeJSON(segs[0])
	if err != nil {
		return err
	}
	if h["alg"] != "ES256" {
		return fmt.Errorf("ap2: JWS alg %v not allowed (ES256 only)", h["alg"])
	}
	sig, err := b64.DecodeString(segs[2])
	if err != nil || len(sig) != 64 {
		return errors.New("ap2: malformed ES256 signature")
	}
	d := sha256.Sum256([]byte(segs[0] + "." + segs[1]))
	if !ecdsa.Verify(pub, d[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return errors.New("ap2: signature verification failed")
	}
	return nil
}

// SignJWS produces an ES256 compact JWS over header and payload.
func SignJWS(k *ecdsa.PrivateKey, header, payload map[string]any) (string, error) {
	header["alg"] = "ES256"
	hb, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	pb, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	in := b64.EncodeToString(hb) + "." + b64.EncodeToString(pb)
	d := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, k, d[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + b64.EncodeToString(sig), nil
}

// resolver replaces SD-JWT digests with disclosed values (RFC 9901 section 7.1).
type resolver struct {
	byDigest map[string][]any
	used     map[string]bool
}

func newResolver(t *Token) (*resolver, error) {
	r := &resolver{byDigest: map[string][]any{}, used: map[string]bool{}}
	for _, d := range t.Disclosures {
		dg, err := HashB64(d, t.SDAlg())
		if err != nil {
			return nil, err
		}
		if _, dup := r.byDigest[dg]; dup {
			return nil, errors.New("ap2: duplicate disclosure")
		}
		b, err := b64.DecodeString(d)
		if err != nil {
			return nil, errors.New("ap2: disclosure is not base64url")
		}
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		var arr []any
		if err := dec.Decode(&arr); err != nil || (len(arr) != 2 && len(arr) != 3) {
			return nil, errors.New("ap2: disclosure must be a 2- or 3-element JSON array")
		}
		r.byDigest[dg] = arr
	}
	return r, nil
}

func (r *resolver) take(dg string) ([]any, bool, error) {
	arr, ok := r.byDigest[dg]
	if !ok {
		return nil, false, nil // decoy digest
	}
	if r.used[dg] {
		return nil, false, errors.New("ap2: digest referenced twice")
	}
	r.used[dg] = true
	return arr, true, nil
}

func (r *resolver) value(v any, depth int) (any, error) {
	if depth > 16 {
		return nil, errors.New("ap2: nesting too deep")
	}
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, val := range x {
			if k == "_sd" || k == "_sd_alg" {
				continue
			}
			rv, err := r.value(val, depth+1)
			if err != nil {
				return nil, err
			}
			out[k] = rv
		}
		if sd, ok := x["_sd"]; ok {
			list, ok := sd.([]any)
			if !ok {
				return nil, errors.New("ap2: _sd must be an array")
			}
			for _, e := range list {
				dg, ok := e.(string)
				if !ok {
					return nil, errors.New("ap2: _sd entries must be strings")
				}
				arr, found, err := r.take(dg)
				if err != nil {
					return nil, err
				}
				if !found {
					continue
				}
				if len(arr) != 3 {
					return nil, errors.New("ap2: object disclosure must have 3 elements")
				}
				name, ok := arr[1].(string)
				if !ok || name == "_sd" || name == "..." {
					return nil, errors.New("ap2: bad disclosed claim name")
				}
				if _, exists := out[name]; exists {
					return nil, fmt.Errorf("ap2: disclosed claim %q already present", name)
				}
				rv, err := r.value(arr[2], depth+1)
				if err != nil {
					return nil, err
				}
				out[name] = rv
			}
		}
		return out, nil
	case []any:
		out := make([]any, 0, len(x))
		for _, e := range x {
			if m, ok := e.(map[string]any); ok && len(m) == 1 {
				if dg, ok := m["..."].(string); ok {
					arr, found, err := r.take(dg)
					if err != nil {
						return nil, err
					}
					if !found {
						continue
					}
					if len(arr) != 2 {
						return nil, errors.New("ap2: array disclosure must have 2 elements")
					}
					rv, err := r.value(arr[1], depth+1)
					if err != nil {
						return nil, err
					}
					out = append(out, rv)
					continue
				}
			}
			rv, err := r.value(e, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, rv)
		}
		return out, nil
	}
	return v, nil
}

// process verifies the issuer JWT signature and resolves its disclosures.
func process(t *Token, pub *ecdsa.PublicKey) (map[string]any, error) {
	if err := verifyJWS(t.IssuerJWT, pub); err != nil {
		return nil, err
	}
	r, err := newResolver(t)
	if err != nil {
		return nil, err
	}
	v, err := r.value(t.Payload, 0)
	if err != nil {
		return nil, err
	}
	// delegate_payload items may also be bare digest strings (AP2 CMWallet form).
	p := v.(map[string]any)
	if dp, ok := p["delegate_payload"].([]any); ok {
		for i, e := range dp {
			if dg, ok := e.(string); ok {
				arr, found, err := r.take(dg)
				if err != nil {
					return nil, err
				}
				if found {
					if dp[i], err = r.value(arr[len(arr)-1], 1); err != nil {
						return nil, err
					}
				}
			}
		}
	}
	if len(r.used) != len(r.byDigest) {
		return nil, errors.New("ap2: disclosure not referenced by the issuer-signed JWT")
	}
	return p, nil
}

func items(p map[string]any) []map[string]any {
	var out []map[string]any
	if dp, ok := p["delegate_payload"].([]any); ok {
		for _, e := range dp {
			if m, ok := e.(map[string]any); ok {
				out = append(out, m)
			}
		}
	}
	return out
}

func cnfKey(p map[string]any, its []map[string]any) (*ecdsa.PublicKey, error) {
	cands := append([]map[string]any{}, its...)
	cands = append(cands, p)
	for _, m := range cands {
		if c, ok := m["cnf"].(map[string]any); ok {
			if jwk, ok := c["jwk"].(map[string]any); ok {
				b, _ := json.Marshal(jwk)
				var j JWK
				if err := json.Unmarshal(b, &j); err != nil {
					return nil, err
				}
				return j.PublicKey()
			}
		}
	}
	return nil, errors.New("ap2: previous hop has no cnf.jwk")
}

func num(v any) (float64, bool) {
	switch x := v.(type) {
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	case float64:
		return x, true
	}
	return 0, false
}

func checkTimes(ms []map[string]any, now time.Time, skew time.Duration) error {
	for _, m := range ms {
		if v, ok := m["exp"]; ok {
			e, ok := num(v)
			if !ok {
				return errors.New("ap2: exp must be a number")
			}
			if float64(now.Add(-skew).Unix()) > e {
				return errors.New("ap2: mandate expired")
			}
		}
		if v, ok := m["iat"]; ok {
			i, ok := num(v)
			if !ok {
				return errors.New("ap2: iat must be a number")
			}
			if i > float64(now.Add(skew).Unix()) {
				return errors.New("ap2: iat is in the future")
			}
		}
	}
	return nil
}

// KeyResolver returns the trusted key for a chain's root token (by its header, usually kid).
type KeyResolver func(header map[string]any) (*ecdsa.PublicKey, error)

// TrustedKeys resolves root keys by kid from a fixed set.
func TrustedKeys(keys []JWK) KeyResolver {
	return func(h map[string]any) (*ecdsa.PublicKey, error) {
		kid, _ := h["kid"].(string)
		for _, k := range keys {
			if k.Kid != "" && k.Kid == kid {
				return k.PublicKey()
			}
		}
		return nil, fmt.Errorf("ap2: root key %q is not trusted", kid)
	}
}

// VerifyOptions controls chain verification.
type VerifyOptions struct {
	Root     KeyResolver
	Audience string // required aud of the terminal hop
	Nonce    string // required nonce of the terminal hop ("" accepts any non-empty nonce)
	Now      time.Time
	Skew     time.Duration
}

// Chain is a verified delegation chain.
type Chain struct {
	Tokens []*Token
	// Payloads holds each hop's effective mandate (its delegate_payload item, else the payload).
	Payloads []map[string]any
	// TerminalNonce is the nonce of the last hop (for replay detection).
	TerminalNonce string
}

var (
	terminalTyp     = map[string]bool{"kb+sd-jwt": true, "kb-sd-jwt": true}
	intermediateTyp = map[string]bool{"kb+sd-jwt+kb": true, "kb-sd-jwt+kb": true}
)

// VerifyChain verifies a single mandate or a delegation chain.
func VerifyChain(s string, o VerifyOptions) (*Chain, error) {
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	if o.Skew == 0 {
		o.Skew = 5 * time.Minute
	}
	toks, err := SplitChain(s)
	if err != nil {
		return nil, err
	}
	c := &Chain{Tokens: toks}
	var prevPayload map[string]any
	var prevItems []map[string]any
	for i, t := range toks {
		last := i == len(toks)-1
		var pub *ecdsa.PublicKey
		if i == 0 {
			if o.Root == nil {
				return nil, errors.New("ap2: no root key resolver")
			}
			if pub, err = o.Root(t.Header); err != nil {
				return nil, err
			}
		} else {
			typ, _ := t.Header["typ"].(string)
			if !terminalTyp[typ] && !intermediateTyp[typ] {
				return nil, fmt.Errorf("ap2: hop %d has typ %q", i, typ)
			}
			if pub, err = cnfKey(prevPayload, prevItems); err != nil {
				return nil, err
			}
		}
		p, err := process(t, pub)
		if err != nil {
			return nil, fmt.Errorf("hop %d: %w", i, err)
		}
		its := items(p)
		if !last && len(its) != 1 {
			return nil, fmt.Errorf("ap2: hop %d delegate_payload has %d items, want 1", i, len(its))
		}
		if i > 0 {
			if err := checkBinding(p, toks[i-1]); err != nil {
				return nil, fmt.Errorf("hop %d: %w", i, err)
			}
			typ, _ := t.Header["typ"].(string)
			hasCnf := false
			for _, it := range its {
				if _, ok := it["cnf"].(map[string]any); ok {
					hasCnf = true
				}
			}
			if terminalTyp[typ] {
				if hasCnf {
					return nil, errors.New("ap2: terminal hop must not carry cnf")
				}
				if _, ok := p["iat"]; !ok {
					return nil, errors.New("ap2: terminal hop missing iat")
				}
			} else if !hasCnf {
				return nil, errors.New("ap2: intermediate hop needs cnf")
			}
		}
		if last {
			aud, _ := p["aud"].(string)
			nonce, _ := p["nonce"].(string)
			if len(toks) > 1 || t.KBJWT != "" {
				if o.Audience == "" || aud != o.Audience {
					return nil, fmt.Errorf("ap2: aud %q, want %q", aud, o.Audience)
				}
				if nonce == "" || (o.Nonce != "" && nonce != o.Nonce) {
					return nil, errors.New("ap2: nonce missing or mismatched")
				}
			}
			c.TerminalNonce = nonce
			if len(toks) > 1 && t.KBJWT != "" {
				return nil, errors.New("ap2: delegation hops do not use a trailing KB-JWT")
			}
		}
		if err := checkTimes(append([]map[string]any{p}, its...), o.Now, o.Skew); err != nil {
			return nil, fmt.Errorf("hop %d: %w", i, err)
		}
		if len(its) > 0 {
			c.Payloads = append(c.Payloads, its...)
		} else {
			c.Payloads = append(c.Payloads, p)
		}
		prevPayload, prevItems = p, its
	}
	return c, nil
}

func checkBinding(p map[string]any, prev *Token) error {
	sdh, hasSD := p["sd_hash"].(string)
	ijh, hasIJ := p["issuer_jwt_hash"].(string)
	if hasSD == hasIJ {
		return errors.New("ap2: need exactly one of sd_hash and issuer_jwt_hash")
	}
	var want string
	var err error
	if hasSD {
		want, err = HashB64(prev.SDJWT(), prev.SDAlg())
	} else {
		want, err = HashB64(prev.IssuerJWT, prev.SDAlg())
		sdh = ijh
	}
	if err != nil {
		return err
	}
	if sdh != want {
		return errors.New("ap2: hop is not bound to the previous mandate (hash mismatch)")
	}
	return nil
}

// Disclosure encodes an array-element disclosure [salt, value] and returns it with its digest.
func Disclosure(value any) (disclosure, digest string, err error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", "", err
	}
	b, err := json.Marshal([]any{b64.EncodeToString(salt), value})
	if err != nil {
		return "", "", err
	}
	disclosure = b64.EncodeToString(b)
	digest, err = HashB64(disclosure, "sha-256")
	return disclosure, digest, err
}

// Issue mints a root mandate SD-JWT whose delegate_payload holds one disclosed mandate.
func Issue(k *ecdsa.PrivateKey, kid, typ string, mandate map[string]any) (string, error) {
	d, dg, err := Disclosure(mandate)
	if err != nil {
		return "", err
	}
	h := map[string]any{"typ": typ}
	if kid != "" {
		h["kid"] = kid
	}
	jwt, err := SignJWS(k, h, map[string]any{"delegate_payload": []any{map[string]any{"...": dg}}, "_sd_alg": "sha-256"})
	if err != nil {
		return "", err
	}
	return jwt + "~" + d + "~", nil
}

// Present appends a terminal KB-SD-JWT hop carrying the closed mandate, signed with the key the
// previous hop's cnf names.
func Present(holder *ecdsa.PrivateKey, prev string, closed map[string]any, aud, nonce string, iat time.Time) (string, error) {
	toks, err := SplitChain(prev)
	if err != nil {
		return "", err
	}
	last := toks[len(toks)-1]
	sdh, err := HashB64(last.SDJWT(), last.SDAlg())
	if err != nil {
		return "", err
	}
	d, dg, err := Disclosure(closed)
	if err != nil {
		return "", err
	}
	jwt, err := SignJWS(holder, map[string]any{"typ": "kb+sd-jwt"}, map[string]any{
		"delegate_payload": []any{map[string]any{"...": dg}}, "iat": iat.Unix(), "aud": aud, "nonce": nonce, "sd_hash": sdh, "_sd_alg": "sha-256"})
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(prev, "~") + "~~" + jwt + "~" + d + "~", nil
}
