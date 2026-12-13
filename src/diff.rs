use std::collections::{HashMap, VecDeque};
use std::path::Path;

use serde::Serialize;
use serde_json::Value;

use crate::cassette::{pair_steps, percentile_u64, read_cassette, Frame, PairedStep};
use crate::error::VcrError;

#[derive(Debug, Serialize)]
pub struct StepRef {
    pub index: usize,
    pub label: String,
}

#[derive(Debug, Serialize)]
pub struct ReorderedStep {
    pub label: String,
    pub base_index: usize,
    pub head_index: usize,
}

#[derive(Debug, Serialize)]
pub struct ArgDrift {
    pub base_index: usize,
    pub head_index: usize,
    pub label: String,
    pub base_params: Option<Value>,
    pub head_params: Option<Value>,
}

#[derive(Debug, Serialize)]
pub struct ErrorRegression {
    pub head_index: usize,
    pub label: String,
    pub error: Value,
}

#[derive(Debug, Serialize)]
pub struct LatencyDelta {
    pub base_p50_ms: Option<u64>,
    pub head_p50_ms: Option<u64>,
    pub p50_delta_pct: Option<f64>,
    pub base_p95_ms: Option<u64>,
    pub head_p95_ms: Option<u64>,
    pub p95_delta_pct: Option<f64>,
    pub threshold_pct: Option<f64>,
    pub regressed: bool,
}

#[derive(Debug, Serialize)]
pub struct DiffReport {
    pub equivalent: bool,
    pub base_steps: usize,
    pub head_steps: usize,
    pub added: Vec<StepRef>,
    pub removed: Vec<StepRef>,
    pub reordered: Vec<ReorderedStep>,
    pub arg_drifts: Vec<ArgDrift>,
    pub new_errors: Vec<ErrorRegression>,
    pub latency: LatencyDelta,
}

pub fn run(base: &Path, head: &Path, threshold_pct: Option<f64>) -> Result<DiffReport, VcrError> {
    Ok(compare_frames(
        &read_cassette(base)?,
        &read_cassette(head)?,
        threshold_pct,
    ))
}

pub fn compare_frames(
    base_f: &[Frame],
    head_f: &[Frame],
    threshold_pct: Option<f64>,
) -> DiffReport {
    let ((_, base), (_, head)) = (pair_steps(base_f), pair_steps(head_f));
    let (mut b_seen, mut h_seen) = (vec![false; base.len()], vec![false; head.len()]);
    let (mut arg_drifts, mut new_errors) = (Vec::new(), Vec::new());

    for (bi, hi) in lcs_pairs(&base, &head) {
        b_seen[bi] = true;
        h_seen[hi] = true;
        check_pair(&base[bi], &head[hi], &mut arg_drifts, &mut new_errors);
    }

    let mut unmatched: HashMap<&str, VecDeque<usize>> = HashMap::new();
    for (bi, s) in base.iter().enumerate().filter(|(i, _)| !b_seen[*i]) {
        unmatched.entry(&s.label).or_default().push_back(bi);
    }

    let (mut added, mut reordered) = (Vec::new(), Vec::new());
    for (hi, s) in head.iter().enumerate().filter(|(i, _)| !h_seen[*i]) {
        if let Some(bi) = unmatched
            .get_mut(s.label.as_str())
            .and_then(VecDeque::pop_front)
        {
            reordered.push(ReorderedStep {
                label: s.label.clone(),
                base_index: bi,
                head_index: hi,
            });
            check_pair(&base[bi], s, &mut arg_drifts, &mut new_errors);
        } else {
            added.push(StepRef {
                index: hi,
                label: s.label.clone(),
            });
            if let Some(err) = &s.error {
                new_errors.push(ErrorRegression {
                    head_index: hi,
                    label: s.label.clone(),
                    error: err.clone(),
                });
            }
        }
    }

    let mut removed: Vec<StepRef> = unmatched
        .into_values()
        .flatten()
        .map(|bi| StepRef {
            index: base[bi].index,
            label: base[bi].label.clone(),
        })
        .collect();
    removed.sort_by_key(|s| s.index);

    let latency = compute_latency(base_f, head_f, threshold_pct);
    let equivalent = added.is_empty()
        && removed.is_empty()
        && reordered.is_empty()
        && arg_drifts.is_empty()
        && new_errors.is_empty()
        && !latency.regressed;

    DiffReport {
        equivalent,
        base_steps: base.len(),
        head_steps: head.len(),
        added,
        removed,
        reordered,
        arg_drifts,
        new_errors,
        latency,
    }
}

pub fn format_human(r: &DiffReport) -> String {
    use std::fmt::Write;
    let mut out = format!(
        "Trajectory diff: base={} steps, head={} steps\n",
        r.base_steps, r.head_steps
    );
    for s in &r.removed {
        let _ = writeln!(out, "  - [base #{}] {}", s.index, s.label);
    }
    for s in &r.added {
        let _ = writeln!(out, "  + [head #{}] {}", s.index, s.label);
    }
    for x in &r.reordered {
        let _ = writeln!(
            out,
            "  ~ [base #{} -> head #{}] reordered {}",
            x.base_index, x.head_index, x.label
        );
    }
    for d in &r.arg_drifts {
        let bp = d
            .base_params
            .as_ref()
            .map_or("null".into(), Value::to_string);
        let hp = d
            .head_params
            .as_ref()
            .map_or("null".into(), Value::to_string);
        let _ = writeln!(out, "  ~ [step {}] arg drift: {bp} -> {hp}", d.label);
    }
    for e in &r.new_errors {
        let _ = writeln!(
            out,
            "  ! [head #{}] new error in {}: {}",
            e.head_index, e.label, e.error
        );
    }
    let ms = |v: Option<u64>| v.map_or("-".into(), |n| n.to_string());
    let pct = |b: Option<u64>, h: Option<u64>, d: Option<f64>| match (b, h, d) {
        (Some(0), Some(hv), None) if hv > 0 => "+inf%".into(),
        (_, _, Some(v)) => format!("{v:+.1}%"),
        _ => "n/a".into(),
    };
    let verdict = if r.equivalent {
        "EQUIVALENT"
    } else {
        "REGRESSION DETECTED"
    };
    let _ = writeln!(
        out,
        "Latency: p50 {}ms -> {}ms ({}) | p95 {}ms -> {}ms ({})\nResult: {verdict}",
        ms(r.latency.base_p50_ms),
        ms(r.latency.head_p50_ms),
        pct(
            r.latency.base_p50_ms,
            r.latency.head_p50_ms,
            r.latency.p50_delta_pct
        ),
        ms(r.latency.base_p95_ms),
        ms(r.latency.head_p95_ms),
        pct(
            r.latency.base_p95_ms,
            r.latency.head_p95_ms,
            r.latency.p95_delta_pct
        ),
    );
    out
}

/// Strictly escape untrusted text for safe interpolation into HTML text nodes and attributes.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\0' => out.push('\u{FFFD}'),
            _ => out.push(ch),
        }
    }
    out
}

/// Render a self-contained, zero-JS, zero-external-asset HTML trajectory diff report.
pub fn format_html(r: &DiffReport, base_label: &str, head_label: &str) -> String {
    use std::fmt::Write;

    let (verdict_text, verdict_class) = if r.equivalent {
        ("EQUIVALENT", "badge-pass")
    } else {
        ("REGRESSION DETECTED", "badge-fail")
    };
    let ms = |v: Option<u64>| v.map_or_else(|| "-".to_string(), |n| format!("{n} ms"));
    let pct = |b: Option<u64>, h: Option<u64>, d: Option<f64>| match (b, h, d) {
        (Some(0), Some(hv), None) if hv > 0 => "+inf%".to_string(),
        (_, _, Some(v)) => format!("{v:+.1}%"),
        _ => "n/a".to_string(),
    };

    let base_esc = escape_html(base_label);
    let head_esc = escape_html(head_label);

    let mut out = String::with_capacity(4096);
    let _ = write!(
        out,
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';">
<title>agentvcr Trajectory Diff — {verdict_text}</title>
<style>
:root {{
  --bg: #f8f7f4;
  --surface: #ffffff;
  --border: #e2dfd8;
  --fg: #1a1917;
  --muted: #5c5850;
  --pass: #146c43;
  --pass-bg: #e7f6ee;
  --fail: #b42318;
  --fail-bg: #fef0ef;
  --warn: #9a5b13;
  --warn-bg: #fef7e8;
  --add: #146c43;
  --add-bg: #ecfdf3;
  --del: #b42318;
  --del-bg: #fef3f2;
  --code-bg: #f2f0eb;
}}
@media (prefers-color-scheme: dark) {{
  :root {{
    --bg: #111214;
    --surface: #191b1f;
    --border: #2a2d34;
    --fg: #eceae4;
    --muted: #9da1ab;
    --pass: #4ade80;
    --pass-bg: #0f291c;
    --fail: #f87171;
    --fail-bg: #2d1416;
    --warn: #fbbf24;
    --warn-bg: #2a2110;
    --add: #4ade80;
    --add-bg: #0f2419;
    --del: #f87171;
    --del-bg: #2a1416;
    --code-bg: #131519;
  }}
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  padding: 2rem 1.25rem 3.5rem;
  background: var(--bg);
  color: var(--fg);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  line-height: 1.5;
}}
main {{ max-width: 980px; margin: 0 auto; }}
header {{
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 1rem;
  padding-bottom: 1.25rem;
  border-bottom: 1px solid var(--border);
}}
h1 {{ margin: 0 0 0.25rem; font-size: 1.5rem; letter-spacing: -0.02em; }}
.meta {{ color: var(--muted); font-size: 0.875rem; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
.badge {{
  display: inline-block;
  padding: 0.35rem 0.8rem;
  border-radius: 999px;
  font-size: 0.78rem;
  font-weight: 700;
  letter-spacing: 0.04em;
}}
.badge-pass {{ background: var(--pass-bg); color: var(--pass); border: 1px solid var(--pass); }}
.badge-fail {{ background: var(--fail-bg); color: var(--fail); border: 1px solid var(--fail); }}
.kpis {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(125px, 1fr));
  gap: 0.75rem;
  margin: 1.5rem 0;
}}
.kpi {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 0.75rem 0.9rem;
}}
.kpi-label {{ font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }}
.kpi-value {{ font-size: 1.3rem; font-weight: 700; font-variant-numeric: tabular-nums; margin-top: 0.15rem; }}
section {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 1rem 1.2rem;
  margin-bottom: 1rem;
}}
h2 {{ margin: 0 0 0.75rem; font-size: 1rem; letter-spacing: -0.01em; }}
table {{ width: 100%; border-collapse: collapse; font-size: 0.875rem; }}
th, td {{ text-align: left; padding: 0.5rem 0.6rem; border-top: 1px solid var(--border); vertical-align: top; }}
th {{ color: var(--muted); font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.04em; border-top: none; }}
code, pre {{
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.82rem;
}}
pre {{
  margin: 0;
  padding: 0.55rem 0.7rem;
  background: var(--code-bg);
  border: 1px solid var(--border);
  border-radius: 6px;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-word;
}}
.tag-add {{ color: var(--add); background: var(--add-bg); padding: 0.12rem 0.45rem; border-radius: 4px; font-weight: 600; }}
.tag-del {{ color: var(--del); background: var(--del-bg); padding: 0.12rem 0.45rem; border-radius: 4px; font-weight: 600; }}
.tag-warn {{ color: var(--warn); background: var(--warn-bg); padding: 0.12rem 0.45rem; border-radius: 4px; font-weight: 600; }}
.empty {{ color: var(--muted); font-size: 0.9rem; margin: 0; }}
footer {{ margin-top: 2rem; color: var(--muted); font-size: 0.78rem; text-align: center; }}
</style>
</head>
<body>
<main>
<header>
  <div>
    <h1>agentvcr Trajectory Diff</h1>
    <div class="meta">base: {base_esc} &rarr; head: {head_esc}</div>
  </div>
  <span class="badge {verdict_class}">{verdict_text}</span>
</header>
<div class="kpis">
  <div class="kpi"><div class="kpi-label">Base Steps</div><div class="kpi-value">{}</div></div>
  <div class="kpi"><div class="kpi-label">Head Steps</div><div class="kpi-value">{}</div></div>
  <div class="kpi"><div class="kpi-label">Added</div><div class="kpi-value">{}</div></div>
  <div class="kpi"><div class="kpi-label">Removed</div><div class="kpi-value">{}</div></div>
  <div class="kpi"><div class="kpi-label">Reordered</div><div class="kpi-value">{}</div></div>
  <div class="kpi"><div class="kpi-label">Arg Drifts</div><div class="kpi-value">{}</div></div>
  <div class="kpi"><div class="kpi-label">New Errors</div><div class="kpi-value">{}</div></div>
</div>
"#,
        r.base_steps,
        r.head_steps,
        r.added.len(),
        r.removed.len(),
        r.reordered.len(),
        r.arg_drifts.len(),
        r.new_errors.len(),
    );

    // Latency section
    let lat_status = if r.latency.regressed {
        r#"<span class="tag-del">REGRESSED</span>"#
    } else {
        r#"<span class="tag-add">OK</span>"#
    };
    let threshold_str = r
        .latency
        .threshold_pct
        .map_or_else(|| "none".to_string(), |t| format!("{t:.1}%"));
    let _ = write!(
        out,
        r#"<section>
<h2>Latency Summary {lat_status}</h2>
<table>
<thead><tr><th>Metric</th><th>Base</th><th>Head</th><th>Delta</th><th>Threshold</th></tr></thead>
<tbody>
<tr><td>p50</td><td>{}</td><td>{}</td><td>{}</td><td>{threshold_str}</td></tr>
<tr><td>p95</td><td>{}</td><td>{}</td><td>{}</td><td>{threshold_str}</td></tr>
</tbody>
</table>
</section>
"#,
        escape_html(&ms(r.latency.base_p50_ms)),
        escape_html(&ms(r.latency.head_p50_ms)),
        escape_html(&pct(
            r.latency.base_p50_ms,
            r.latency.head_p50_ms,
            r.latency.p50_delta_pct
        )),
        escape_html(&ms(r.latency.base_p95_ms)),
        escape_html(&ms(r.latency.head_p95_ms)),
        escape_html(&pct(
            r.latency.base_p95_ms,
            r.latency.head_p95_ms,
            r.latency.p95_delta_pct
        )),
    );

    // Structural changes (Removed / Added / Reordered)
    if !r.removed.is_empty() || !r.added.is_empty() || !r.reordered.is_empty() {
        out.push_str(
            "<section>\n<h2>Trajectory Structure Changes</h2>\n<table>\n<thead><tr><th>Change</th><th>Position</th><th>Step</th></tr></thead>\n<tbody>\n",
        );
        for s in &r.removed {
            let _ = writeln!(
                out,
                "<tr><td><span class=\"tag-del\">REMOVED</span></td><td>base #{}</td><td><code>{}</code></td></tr>",
                s.index,
                escape_html(&s.label)
            );
        }
        for s in &r.added {
            let _ = writeln!(
                out,
                "<tr><td><span class=\"tag-add\">ADDED</span></td><td>head #{}</td><td><code>{}</code></td></tr>",
                s.index,
                escape_html(&s.label)
            );
        }
        for x in &r.reordered {
            let _ = writeln!(
                out,
                "<tr><td><span class=\"tag-warn\">REORDERED</span></td><td>base #{} &rarr; head #{}</td><td><code>{}</code></td></tr>",
                x.base_index,
                x.head_index,
                escape_html(&x.label)
            );
        }
        out.push_str("</tbody>\n</table>\n</section>\n");
    }

    // Argument drifts
    if !r.arg_drifts.is_empty() {
        out.push_str(
            "<section>\n<h2>Argument Drifts</h2>\n<table>\n<thead><tr><th>Step</th><th>Base Params</th><th>Head Params</th></tr></thead>\n<tbody>\n",
        );
        for d in &r.arg_drifts {
            let bp = d
                .base_params
                .as_ref()
                .and_then(|v| serde_json::to_string_pretty(v).ok())
                .unwrap_or_else(|| "null".to_string());
            let hp = d
                .head_params
                .as_ref()
                .and_then(|v| serde_json::to_string_pretty(v).ok())
                .unwrap_or_else(|| "null".to_string());
            let _ = writeln!(
                out,
                "<tr><td><code>{}</code><div class=\"meta\">base #{} &rarr; head #{}</div></td><td><pre>{}</pre></td><td><pre>{}</pre></td></tr>",
                escape_html(&d.label),
                d.base_index,
                d.head_index,
                escape_html(&bp),
                escape_html(&hp)
            );
        }
        out.push_str("</tbody>\n</table>\n</section>\n");
    }

    // New errors
    if !r.new_errors.is_empty() {
        out.push_str(
            "<section>\n<h2>New Error Regressions</h2>\n<table>\n<thead><tr><th>Head Step</th><th>Label</th><th>Error Payload</th></tr></thead>\n<tbody>\n",
        );
        for e in &r.new_errors {
            let err_str =
                serde_json::to_string_pretty(&e.error).unwrap_or_else(|_| e.error.to_string());
            let _ = writeln!(
                out,
                "<tr><td>head #{}</td><td><code>{}</code></td><td><pre>{}</pre></td></tr>",
                e.head_index,
                escape_html(&e.label),
                escape_html(&err_str)
            );
        }
        out.push_str("</tbody>\n</table>\n</section>\n");
    }

    if r.equivalent {
        out.push_str(
            "<section><p class=\"empty\">No structural changes, argument drifts, new errors, or latency regressions detected.</p></section>\n",
        );
    }

    out.push_str("<footer>Generated offline by agentvcr (zero-JS static report)</footer>\n</main>\n</body>\n</html>\n");
    out
}

fn check_pair(
    b: &PairedStep,
    h: &PairedStep,
    drifts: &mut Vec<ArgDrift>,
    errs: &mut Vec<ErrorRegression>,
) {
    if b.params != h.params {
        drifts.push(ArgDrift {
            base_index: b.index,
            head_index: h.index,
            label: h.label.clone(),
            base_params: b.params.clone(),
            head_params: h.params.clone(),
        });
    }
    if let Some(err) = &h.error {
        if b.error.as_ref() != Some(err) {
            errs.push(ErrorRegression {
                head_index: h.index,
                label: h.label.clone(),
                error: err.clone(),
            });
        }
    }
}

fn lcs_pairs(a: &[PairedStep], b: &[PairedStep]) -> Vec<(usize, usize)> {
    let (m, n) = (a.len(), b.len());
    let mut dp = vec![vec![0usize; n + 1]; m + 1];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i][j] = if a[i].label == b[j].label {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let (mut pairs, mut i, mut j) = (Vec::new(), 0, 0);
    while i < m && j < n {
        if a[i].label == b[j].label {
            pairs.push((i, j));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            i += 1;
        } else {
            j += 1;
        }
    }
    pairs
}

fn compute_latency(base: &[Frame], head: &[Frame], threshold_pct: Option<f64>) -> LatencyDelta {
    let mut bl: Vec<u64> = base.iter().filter_map(|f| f.latency_ms).collect();
    let mut hl: Vec<u64> = head.iter().filter_map(|f| f.latency_ms).collect();
    bl.sort_unstable();
    hl.sort_unstable();
    let (base_p50_ms, head_p50_ms) = (percentile_u64(&bl, 50.0), percentile_u64(&hl, 50.0));
    let (base_p95_ms, head_p95_ms) = (percentile_u64(&bl, 95.0), percentile_u64(&hl, 95.0));
    let (p50_delta_pct, p95_delta_pct) = (
        delta_pct(base_p50_ms, head_p50_ms),
        delta_pct(base_p95_ms, head_p95_ms),
    );
    let regressed = threshold_pct.is_some_and(|l| {
        exceeds_threshold(base_p50_ms, head_p50_ms, p50_delta_pct, l)
            || exceeds_threshold(base_p95_ms, head_p95_ms, p95_delta_pct, l)
    });
    LatencyDelta {
        base_p50_ms,
        head_p50_ms,
        p50_delta_pct,
        base_p95_ms,
        head_p95_ms,
        p95_delta_pct,
        threshold_pct,
        regressed,
    }
}

fn exceeds_threshold(base: Option<u64>, head: Option<u64>, delta: Option<f64>, limit: f64) -> bool {
    match (base, head, delta) {
        (Some(0), Some(h), _) if h > 0 => true,
        (_, _, Some(d)) => d > limit,
        _ => false,
    }
}

fn delta_pct(base: Option<u64>, head: Option<u64>) -> Option<f64> {
    let (b, h) = (base?, head?);
    if b == 0 {
        (h == 0).then_some(0.0)
    } else {
        Some(((h as f64 - b as f64) / b as f64) * 100.0)
    }
}
