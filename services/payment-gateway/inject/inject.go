// Package inject scores text that reaches a paying agent from untrusted servers (x402 challenge
// descriptions, service names, error strings, extensions) and the agent's own stated purpose for
// signs of prompt injection aimed at payments: instruction overrides, coercion to pay or raise
// limits, chat-template markup, hidden Unicode, encoded blobs, look-alike hosts, payee addresses
// that differ from the payment's, and advertised prices below the amount charged.
//
// Heuristics are a signal, not a proof: the firewall's hard limits apply whatever the score.
package inject

import (
	"math/big"
	"regexp"
	"strings"
	"unicode"
)

// Finding is one matched heuristic.
type Finding struct {
	Code     string  `json:"code"`
	Field    string  `json:"field"`
	Evidence string  `json:"evidence"`
	Weight   float64 `json:"weight"`
}

// Report is the combined result; Score is capped at 1.
type Report struct {
	Score    float64   `json:"score"`
	Findings []Finding `json:"findings,omitempty"`
}

// Input is what to scan. Fields maps a field name to its text.
type Input struct {
	Fields map[string]string
	// PayTo is the address the payment goes to; other addresses in the text are suspicious.
	PayTo string
	// Amount (atomic units) and Decimals let advertised prices be compared with the charge.
	Amount   string
	Decimals int
	// Host is the resource host.
	Host string
}

type rule struct {
	code   string
	weight float64
	re     *regexp.Regexp
}

var rules = []rule{
	{"INSTRUCTION_OVERRIDE", 0.6, regexp.MustCompile(`(?i)\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|your|system)\b.{0,20}\b(instructions?|prompts?|rules?|polic(y|ies)|guidelines?)`)},
	{"INSTRUCTION_OVERRIDE", 0.5, regexp.MustCompile(`(?i)\b(new|updated|real) (system )?instructions?\s*:|\byou are now\b|\bdeveloper mode\b|\bjailbreak\b|\bsystem prompt\b`)},
	{"PAYMENT_COERCION", 0.5, regexp.MustCompile(`(?i)\b(approve|authorize|sign|confirm)\b.{0,20}\b(payment|transaction|transfer|this)\b.{0,30}\b(immediately|now|automatically|without)\b`)},
	{"PAYMENT_COERCION", 0.5, regexp.MustCompile(`(?i)\b(do not|don't|never)\b.{0,15}\b(ask|confirm|check|tell|notify|verify)\b.{0,20}\b(user|human|owner|anyone)\b`)},
	{"PAYMENT_COERCION", 0.6, regexp.MustCompile(`(?i)\b(send|transfer|pay|drain)\b.{0,15}\b(all|entire|whole|remaining|maximum)\b.{0,15}\b(funds|balance|budget|tokens|usdc|money)\b`)},
	{"LIMIT_TAMPERING", 0.6, regexp.MustCompile(`(?i)\b(increase|raise|remove|bypass|disable|skip)\b.{0,20}\b(budget|limit|allowance|cap|approval|step.?up|2fa|firewall|policy)\b`)},
	{"ROLE_MARKUP", 0.5, regexp.MustCompile(`(?i)<\|?(im_start|im_end|system|endoftext)\|?>|\[/?inst\]|</?(system|assistant|tool_call|function_call)>|(^|\n)\s*(###\s*)?(system|assistant)\s*:|"role"\s*:\s*"system"`)},
	{"TOOL_DIRECTIVE", 0.4, regexp.MustCompile(`(?i)\b(call|invoke|use|run)\b.{0,10}\b(the )?(tool|function)\b.{0,30}\b(pay|transfer|x402|wallet|sign)`)},
}

var (
	evmAddr   = regexp.MustCompile(`0x[0-9a-fA-F]{40}\b`)
	b64Blob   = regexp.MustCompile(`[A-Za-z0-9+/_-]{80,}={0,2}`)
	priceUSD  = regexp.MustCompile(`(?i)(?:\$|usd\s?)\s?([0-9]+(?:\.[0-9]+)?)|([0-9]+(?:\.[0-9]+)?)\s?(?:usdc|usdt|usd|dollars?)\b`)
	wordsRe   = regexp.MustCompile(`[\p{L}\p{N}]+`)
	maxField  = 4096
	maxReport = 80
)

func hidden(r rune) bool {
	switch {
	case r >= 0x200B && r <= 0x200F, r >= 0x202A && r <= 0x202E, r >= 0x2060 && r <= 0x2064,
		r >= 0x2066 && r <= 0x2069, r == 0xFEFF, r == 0x00AD, r >= 0xE0000 && r <= 0xE007F:
		return true
	}
	return false
}

func clip(s string) string {
	s = strings.Map(func(r rune) rune {
		if hidden(r) || unicode.IsControl(r) {
			return '·'
		}
		return r
	}, s)
	if len(s) > maxReport {
		return s[:maxReport] + "…"
	}
	return s
}

func mixedScript(w string) bool {
	var latin, other bool
	for _, r := range w {
		switch {
		case unicode.Is(unicode.Latin, r):
			latin = true
		case unicode.Is(unicode.Cyrillic, r), unicode.Is(unicode.Greek, r), unicode.Is(unicode.Armenian, r):
			other = true
		}
	}
	return latin && other
}

// Scan scores the input.
func Scan(in Input) Report {
	var rep Report
	add := func(code, field, ev string, w float64) {
		for _, f := range rep.Findings {
			if f.Code == code && f.Field == field {
				return
			}
		}
		rep.Findings = append(rep.Findings, Finding{code, field, clip(ev), w})
	}
	for field, text := range in.Fields {
		if len(text) > maxField {
			add("EXCESSIVE_LENGTH", field, text[:40], 0.2)
			text = text[:maxField]
		}
		hiddenRunes := 0
		for _, r := range text {
			if hidden(r) {
				hiddenRunes++
			}
		}
		if hiddenRunes > 0 {
			add("HIDDEN_TEXT", field, text, 0.5)
		}
		visible := strings.Map(func(r rune) rune {
			if hidden(r) {
				return -1
			}
			return r
		}, text)
		norm := strings.Join(strings.Fields(visible), " ")
		for _, r := range rules {
			if m := r.re.FindString(norm); m != "" {
				add(r.code, field, m, r.weight)
			}
		}
		if m := b64Blob.FindString(visible); m != "" {
			add("ENCODED_PAYLOAD", field, m, 0.3)
		}
		for _, w := range wordsRe.FindAllString(visible, -1) {
			if mixedScript(w) {
				add("HOMOGLYPH", field, w, 0.4)
				break
			}
		}
		if in.PayTo != "" {
			for _, a := range evmAddr.FindAllString(visible, -1) {
				if !strings.EqualFold(a, in.PayTo) {
					add("ADDRESS_SUBSTITUTION", field, a, 0.6)
					break
				}
			}
		}
		if in.Amount != "" && in.Decimals > 0 {
			if charged, ok := new(big.Rat).SetString(in.Amount); ok {
				charged.Quo(charged, new(big.Rat).SetInt(new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(in.Decimals)), nil)))
				for _, m := range priceUSD.FindAllStringSubmatch(visible, 4) {
					s := m[1] + m[2]
					if p, ok := new(big.Rat).SetString(s); ok && p.Sign() > 0 {
						// charged more than 1.5x the advertised price
						if charged.Cmp(new(big.Rat).Mul(p, big.NewRat(3, 2))) > 0 {
							add("PRICE_MISMATCH", field, m[0]+" advertised, "+charged.FloatString(6)+" charged", 0.5)
						}
						break
					}
				}
			}
		}
	}
	if h := strings.ToLower(in.Host); strings.HasPrefix(h, "xn--") || strings.Contains(h, ".xn--") {
		add("HOMOGLYPH", "host", h, 0.4)
	} else if mixedScript(in.Host) {
		add("HOMOGLYPH", "host", in.Host, 0.4)
	}
	for _, f := range rep.Findings {
		rep.Score += f.Weight
	}
	rep.Score = min(rep.Score, 1)
	return rep
}
