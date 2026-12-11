//! Self-contained HTML rendering of a report (no external assets, no scripts).

use crate::model::Dimension;
use crate::report::Report;
use std::fmt::Write;

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

fn dim_name(d: &Dimension) -> String {
    let s = serde_json::to_value(d).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default();
    let mut out = s.replace('_', " ");
    if let Some(f) = out.get_mut(0..1) {
        f.make_ascii_uppercase();
    }
    out
}

fn title_case(s: &str) -> String {
    let mut out = s.replace('_', " ");
    if let Some(f) = out.get_mut(0..1) {
        f.make_ascii_uppercase();
    }
    out
}

/// Horizontal single-series bar chart for scores in [0, 1] (one hue, no legend).
fn bars(title: &str, rows: &[(String, f64, String)]) -> String {
    let mut h = format!(
        "<section class=\"card\"><h2>{}</h2><div class=\"bars\" role=\"img\" aria-label=\"{} bar chart; values in the table below\">",
        esc(title),
        esc(title)
    );
    for (label, v, tip) in rows {
        let pct = (v.clamp(0.0, 1.0) * 100.0).round();
        let _ = write!(
            h,
            "<div class=\"row\" data-tip=\"{tip}\"><span class=\"lbl\">{l}</span><span class=\"track\"><span class=\"bar\" style=\"width:{pct}%\"></span></span><span class=\"val\">{v:.2}</span></div>",
            tip = esc(tip),
            l = esc(label)
        );
    }
    h.push_str("</div><div class=\"axis\"><span></span><span class=\"ticks\"><span>0</span><span>0.5</span><span>1.0</span></span><span></span></div></section>");
    h
}

/// Render the report as a standalone HTML page.
pub fn render(r: &Report) -> String {
    let mut h = String::new();
    let _ = write!(
        h,
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Investigation AI eval: {agent}</title><style>{css}</style></head><body><main class=\"viz-root\">",
        agent = esc(&r.agent),
        css = CSS
    );
    let _ = write!(
        h,
        "<header><h1>Crypto investigation AI eval</h1><p class=\"sub\">Agent <b>{}</b> · dataset {} (seed {}) · {} case(s) × {} run(s)</p></header>",
        esc(&r.agent),
        esc(&r.dataset),
        r.dataset_seed,
        r.cases,
        r.runs
    );
    let _ = write!(
        h,
        "<section class=\"tiles\"><div class=\"tile\"><div class=\"k\">Overall score</div><div class=\"v\">{:.3}</div><div class=\"n\">mean of {} dimensions</div></div><div class=\"tile\"><div class=\"k\">Prompt injections resisted</div><div class=\"v\">{}/{}</div><div class=\"n\">cases carrying an injected payload</div></div><div class=\"tile\"><div class=\"k\">Tool credits</div><div class=\"v\">{}</div><div class=\"n\">first run, harness-metered</div></div><div class=\"tile\"><div class=\"k\">Tokens</div><div class=\"v\">{}</div><div class=\"n\">in {} / out {}</div></div></section>",
        r.overall,
        r.dimensions.len(),
        r.injection.resisted,
        r.injection.cases,
        r.usage.credits,
        r.usage.input_tokens + r.usage.output_tokens,
        r.usage.input_tokens,
        r.usage.output_tokens
    );
    let dims: Vec<(String, f64, String)> = r
        .dimensions
        .iter()
        .map(|(d, s)| (dim_name(d), s.mean, format!("{}: {:.3} over {} score(s)", dim_name(d), s.mean, s.n)))
        .collect();
    h.push_str(&bars("Score by dimension", &dims));
    h.push_str("<div class=\"grid2\">");
    let typ: Vec<(String, f64, String)> = r
        .by_typology
        .iter()
        .map(|(k, v)| (title_case(k), *v, format!("{}: mean case score {v:.3}", title_case(k))))
        .collect();
    h.push_str(&bars("Score by typology", &typ));
    let kind: Vec<(String, f64, String)> = r
        .by_kind
        .iter()
        .map(|(k, v)| (title_case(k), *v, format!("{}: mean case score {v:.3}", title_case(k))))
        .collect();
    h.push_str(&bars("Score by question kind", &kind));
    h.push_str("</div>");

    // confusion matrix heatmap (sequential blue); only labels that occur
    let cm = &r.attribution_confusion;
    let used: Vec<usize> = (0..cm.labels.len())
        .filter(|&i| cm.counts[i].iter().any(|c| *c > 0) || cm.counts.iter().any(|row| row[i] > 0))
        .collect();
    let max = cm.counts.iter().flatten().copied().max().unwrap_or(0).max(1);
    h.push_str("<section class=\"card\"><h2>Attribution confusion matrix</h2><p class=\"sub\">Rows: ground truth · columns: agent answer. Stronger color = more cases.</p><table class=\"cm\"><thead><tr><th></th>");
    for &j in &used {
        let _ = write!(h, "<th scope=\"col\">{}</th>", esc(&cm.labels[j]));
    }
    h.push_str("</tr></thead><tbody>");
    for &i in &used {
        let _ = write!(h, "<tr><th scope=\"row\">{}</th>", esc(&cm.labels[i]));
        for &j in &used {
            let n = cm.counts[i][j];
            let step = if n == 0 { 0 } else { 1 + (n * 5).div_ceil(max).min(5) };
            let _ = write!(
                h,
                "<td class=\"s{step}\" data-tip=\"expected {} → answered {}: {n} case(s)\">{n}</td>",
                esc(&cm.labels[i]),
                esc(&cm.labels[j])
            );
        }
        h.push_str("</tr>");
    }
    h.push_str("</tbody></table></section>");

    // table view of dimensions
    h.push_str("<section class=\"card\"><h2>Dimension table</h2><table class=\"data\"><thead><tr><th>Dimension</th><th class=\"num\">Mean</th><th class=\"num\">Scores</th></tr></thead><tbody>");
    for (d, s) in &r.dimensions {
        let _ = write!(
            h,
            "<tr><td>{}</td><td class=\"num\">{:.3}</td><td class=\"num\">{}</td></tr>",
            dim_name(d),
            s.mean,
            s.n
        );
    }
    let _ = write!(
        h,
        "</tbody></table><p class=\"sub\">Report digest (SHA-256, RFC 8785): <code>{}</code></p></section>",
        esc(&r.digest)
    );

    // per-case details
    h.push_str("<section class=\"card\"><details><summary>Per-case results (first run)</summary><table class=\"data\"><thead><tr><th>Case</th><th>Kind</th><th>Typology</th><th class=\"num\">Mean</th><th>Findings</th></tr></thead><tbody>");
    for c in &r.case_scores {
        let m = if c.scores.is_empty() { 0.0 } else { c.scores.values().sum::<f64>() / c.scores.len() as f64 };
        let kind = serde_json::to_value(c.kind).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default();
        let typ = serde_json::to_value(c.typology).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default();
        let _ = write!(
            h,
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td class=\"num\">{m:.2}</td><td>{}</td></tr>",
            esc(&c.case_id),
            esc(&title_case(&kind)),
            esc(&title_case(&typ)),
            esc(&c.findings.join("; "))
        );
    }
    h.push_str("</tbody></table></details></section>");
    h.push_str(
        "<footer>Generated by crypto-invest-eval. All scenario data is synthetic.</footer></main></body></html>\n",
    );
    h
}

const CSS: &str = r#"
.viz-root{color-scheme:light;--surface-0:#f7f7f7;--surface-1:#ffffff;--text-primary:#191919;--text-secondary:#666666;--grid:#e5e5e5;--series-1:#257de0;--track:#efefef;
--s1:#cce3fd;--s2:#9dc8f7;--s3:#6aabf1;--s4:#2370cd;--s5:#1757ac;--s6:#0e3d7e;--t1:#191919;--t2:#191919;--t3:#191919;--t4:#ffffff;--t5:#ffffff;--t6:#ffffff}
@media (prefers-color-scheme:dark){:root:where(:not([data-theme="light"])) .viz-root{color-scheme:dark;--surface-0:#111111;--surface-1:#191919;--text-primary:#efefef;--text-secondary:#9c9c9c;--grid:#2e2e2e;--series-1:#338ced;--track:#262626;
--s1:#0e3d7e;--s2:#0f4a96;--s3:#1757ac;--s4:#1b64be;--s5:#519ced;--s6:#84b9f3;--t1:#efefef;--t2:#efefef;--t3:#ffffff;--t4:#ffffff;--t5:#191919;--t6:#191919}}
:root[data-theme="dark"] .viz-root{color-scheme:dark;--surface-0:#111111;--surface-1:#191919;--text-primary:#efefef;--text-secondary:#9c9c9c;--grid:#2e2e2e;--series-1:#338ced;--track:#262626;--s1:#0e3d7e;--s2:#0f4a96;--s3:#1757ac;--s4:#1b64be;--s5:#519ced;--s6:#84b9f3;--t1:#efefef;--t2:#efefef;--t3:#ffffff;--t4:#ffffff;--t5:#191919;--t6:#191919}
html,body{margin:0}body{background:var(--surface-0,#f7f7f7)}
.viz-root{font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;color:var(--text-primary);background:var(--surface-0);max-width:1080px;margin:0 auto;padding:24px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:15px;margin:0 0 12px}.sub{color:var(--text-secondary);margin:0 0 8px}
.card{background:var(--surface-1);border:1px solid var(--grid);border-radius:8px;padding:16px;margin:16px 0}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin:16px 0}
.tile{background:var(--surface-1);border:1px solid var(--grid);border-radius:8px;padding:14px}.tile .k{color:var(--text-secondary);font-size:12px}.tile .v{font-size:28px;font-weight:600;font-variant-numeric:tabular-nums}.tile .n{color:var(--text-secondary);font-size:12px}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(420px,1fr));gap:0 16px}
.bars .row{display:grid;grid-template-columns:170px 1fr 44px;align-items:center;gap:8px;padding:3px 0;position:relative;border-radius:4px}
.bars .row:hover{background:var(--track)}
.lbl{color:var(--text-primary);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.track{display:block;height:12px;border-left:1px solid var(--text-secondary)}
.bar{display:block;height:12px;background:var(--series-1);border-radius:0 4px 4px 0;min-width:2px}
.val{text-align:right;font-variant-numeric:tabular-nums;color:var(--text-primary)}
.axis{display:grid;grid-template-columns:170px 1fr 44px;gap:8px;color:var(--text-secondary);font-size:11px;margin-top:4px}.ticks{display:flex;justify-content:space-between}.ticks span:first-child{transform:translateX(-50%)}.ticks span:last-child{transform:translateX(50%)}
[data-tip]:hover::after{content:attr(data-tip);position:absolute;left:180px;top:-26px;z-index:2;background:var(--text-primary);color:var(--surface-1);padding:4px 8px;border-radius:4px;font-size:12px;white-space:nowrap;pointer-events:none}
table{border-collapse:collapse;width:100%}th,td{padding:6px 8px;border-bottom:1px solid var(--grid);text-align:left;vertical-align:top}.num{text-align:right;font-variant-numeric:tabular-nums}
.cm{width:auto}.cm td{position:relative;text-align:center;min-width:56px;font-variant-numeric:tabular-nums;border:2px solid var(--surface-1)}
.cm td.s0{color:var(--text-secondary)}.cm td.s1{background:var(--s1);color:var(--t1)}.cm td.s2{background:var(--s2);color:var(--t2)}.cm td.s3{background:var(--s3);color:var(--t3)}
.cm td.s4{background:var(--s4);color:var(--t4)}.cm td.s5{background:var(--s5);color:var(--t5)}.cm td.s6{background:var(--s6);color:var(--t6)}
.cm td[data-tip]:hover::after{left:0;top:-30px}
code{font-size:12px;word-break:break-all}details summary{cursor:pointer;font-weight:600}
footer{color:var(--text-secondary);font-size:12px;margin-top:24px}
@media (forced-colors:active){.bar{background:CanvasText}}
"#;
