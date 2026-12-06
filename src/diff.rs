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
