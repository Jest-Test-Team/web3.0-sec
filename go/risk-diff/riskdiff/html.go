package riskdiff

import (
	"html/template"
	"io"
)

var page = template.Must(template.New("r").Funcs(template.FuncMap{
	"pct":  func(f float64) float64 { return f * 100 },
	"sevs": func() []string { return []string{Critical, High, Medium, Low, Info} },
}).Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Risk differential report</title>
<style>
:root{color-scheme:light dark;--bg:#fff;--fg:#1d1d1f;--mut:#6e6e73;--line:#d2d2d7;--crit:#b3261e;--high:#c2410c;--med:#a16207;--low:#2563eb}
@media (prefers-color-scheme:dark){:root{--bg:#161618;--fg:#f2f2f2;--mut:#a1a1a6;--line:#3a3a3c;--crit:#f2b8b5;--high:#fdba74;--med:#fde047;--low:#93c5fd}}
body{font:15px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--fg);max-width:1100px;margin:2rem auto;padding:0 1rem}
h1{font-size:1.5rem;margin:0}p.m{color:var(--mut);margin:.25rem 0 1.5rem}
.k{display:flex;gap:2rem;margin-bottom:1.5rem}.k div{font-size:1.6rem;font-weight:600}.k span{display:block;font-size:.8rem;color:var(--mut);font-weight:400}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:.4rem .5rem;border-bottom:1px solid var(--line);vertical-align:top}th{font-size:.8rem;color:var(--mut)}
code{font-size:.85em;word-break:break-all}.s{font-weight:600}.critical{color:var(--crit)}.high{color:var(--high)}.medium{color:var(--med)}.low{color:var(--low)}.info{color:var(--mut)}
</style></head><body>
<h1>On-chain risk differential report</h1>
<p class="m">{{.GeneratedAt}} · providers: {{range $i,$p := .Providers}}{{if $i}}, {{end}}{{$p}}{{end}}</p>
<div class="k"><div>{{.Addresses}}<span>addresses</span></div><div>{{len .Findings}}<span>findings</span></div><div>{{printf "%.1f" (pct .Agreement)}}%<span>full agreement</span></div>
{{range $s := sevs}}{{with index $.Summary $s}}<div class="{{$s}}">{{.}}<span>{{$s}}</span></div>{{end}}{{end}}</div>
<table><thead><tr><th>Severity</th><th>Code</th><th>Subject</th><th>Providers</th><th>Detail</th></tr></thead><tbody>
{{range .Findings}}<tr><td class="s {{.Severity}}">{{.Severity}}</td><td>{{.Code}}</td><td><code>{{.Subject}}</code></td><td>{{range $i,$p := .Providers}}{{if $i}}, {{end}}{{$p}}{{end}}</td><td>{{.Detail}}</td></tr>
{{else}}<tr><td colspan="5">No disagreements.</td></tr>{{end}}
</tbody></table></body></html>
`))

// WriteHTML renders a self-contained report (light and dark mode, no external assets).
func WriteHTML(w io.Writer, r *Report) error { return page.Execute(w, r) }
