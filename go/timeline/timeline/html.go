package timeline

import (
	"html/template"
	"io"
	"time"
)

var page = template.Must(template.New("t").Funcs(template.FuncMap{
	"ts": func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05Z") },
}).Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Forensic timeline</title>
<style>
:root{color-scheme:light dark;--bg:#fff;--fg:#1d1d1f;--mut:#6e6e73;--line:#d2d2d7;--acc:#2563eb;--crit:#b3261e;--high:#c2410c;--med:#a16207}
@media (prefers-color-scheme:dark){:root{--bg:#161618;--fg:#f2f2f2;--mut:#a1a1a6;--line:#3a3a3c;--acc:#93c5fd;--crit:#f2b8b5;--high:#fdba74;--med:#fde047}}
body{font:14px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--fg);max-width:1200px;margin:2rem auto;padding:0 1rem}
h1{font-size:1.5rem;margin:0}h2{font-size:1.1rem;margin:2rem 0 .5rem}p.m{color:var(--mut);margin:.25rem 0 1rem}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:.35rem .5rem;border-bottom:1px solid var(--line);vertical-align:top}th{font-size:.8rem;color:var(--mut)}
code{font-size:.82em;word-break:break-all}.inc{font-weight:600;color:var(--acc)}.critical{color:var(--crit)}.high{color:var(--high)}.medium{color:var(--med)}td.t{white-space:nowrap}
</style></head><body>
<h1>Forensic timeline</h1>
<p class="m">{{.Generated}} · {{len .Events}} events · {{len .Incidents}} incidents · link window {{.Window}}</p>
<h2>Incidents</h2>
<table><thead><tr><th>ID</th><th>Start</th><th>End</th><th>Severity</th><th>Summary</th><th>Linking entities</th></tr></thead><tbody>
{{range .Incidents}}<tr><td class="inc">{{.ID}}</td><td class="t">{{ts .Start}}</td><td class="t">{{ts .End}}</td><td class="{{.Severity}}">{{.Severity}}</td><td>{{.Summary}}<br><small>{{range $i,$s := .Sources}}{{if $i}}, {{end}}{{$s}}{{end}}</small></td><td>{{range .Entities}}<code>{{.}}</code><br>{{end}}</td></tr>
{{else}}<tr><td colspan="6">No correlated incidents.</td></tr>{{end}}
</tbody></table>
<h2>Sources</h2>
<table><thead><tr><th>Input</th><th>Format</th><th>Events</th><th>Skew correction</th></tr></thead><tbody>
{{range .Sources}}<tr><td>{{.Name}}</td><td>{{.Format}}</td><td>{{.Events}}</td><td>{{.Skew}}</td></tr>{{end}}
</tbody></table>
<h2>Events</h2>
<table><thead><tr><th>Time (corrected)</th><th>Incident</th><th>Source</th><th>Kind</th><th>Severity</th><th>Title</th></tr></thead><tbody>
{{range .Events}}<tr><td class="t">{{ts .Time}}</td><td class="inc">{{.Incident}}</td><td>{{.Source}}</td><td>{{.Kind}}</td><td class="{{.Severity}}">{{.Severity}}</td><td>{{.Title}}</td></tr>
{{end}}</tbody></table></body></html>
`))

// WriteHTML renders a self-contained report.
func WriteHTML(w io.Writer, tl *Timeline) error { return page.Execute(w, tl) }
