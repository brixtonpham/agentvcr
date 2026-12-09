use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::Path;

use serde::Serialize;

use crate::cassette::{
    has_error, percentile_u64, read_cassette, rpc_method, tool_name, Direction, Frame,
};
use crate::error::VcrError;
use crate::redact::{count_redacted_markers, count_redacted_markers_in_http};

#[derive(Debug, Serialize)]
pub struct InspectReport {
    pub total_frames: usize,
    pub c2s_frames: usize,
    pub s2c_frames: usize,
    pub http_frames: usize,
    pub sse_events: usize,
    pub methods: BTreeMap<String, usize>,
    pub tools: BTreeMap<String, usize>,
    pub error_count: usize,
    pub redacted_frames: usize,
    pub redacted_secrets: usize,
    pub duration_ms: u64,
    pub latency_p50_ms: Option<u64>,
    pub latency_p95_ms: Option<u64>,
}

pub fn run(path: &Path) -> Result<InspectReport, VcrError> {
    Ok(summarize(&read_cassette(path)?))
}

pub fn summarize(frames: &[Frame]) -> InspectReport {
    let (mut c2s_frames, mut s2c_frames, mut error_count) = (0, 0, 0);
    let (mut http_frames, mut sse_events) = (0, 0);
    let (mut redacted_frames, mut redacted_secrets) = (0, 0);
    let (mut methods, mut tools) = (BTreeMap::new(), BTreeMap::new());
    let (mut latencies, mut min_ts, mut max_ts) = (Vec::new(), u64::MAX, 0u64);
    for f in frames {
        min_ts = min_ts.min(f.ts_ms);
        max_ts = max_ts.max(f.ts_ms);
        redacted_frames += usize::from(f.redacted);
        redacted_secrets += count_redacted_markers(&f.msg);
        if let Some(http) = &f.http {
            http_frames += 1;
            sse_events += usize::from(http.sse);
            redacted_secrets += count_redacted_markers_in_http(http);
        }
        match f.dir {
            Direction::C2s => {
                c2s_frames += 1;
                if let Some(m) = rpc_method(&f.msg) {
                    *methods.entry(m.to_string()).or_insert(0) += 1;
                }
                if let Some(t) = tool_name(&f.msg) {
                    *tools.entry(t.to_string()).or_insert(0) += 1;
                }
            }
            Direction::S2c => {
                s2c_frames += 1;
                error_count += usize::from(has_error(&f.msg));
                latencies.extend(f.latency_ms);
            }
        }
    }
    latencies.sort_unstable();
    InspectReport {
        total_frames: frames.len(),
        c2s_frames,
        s2c_frames,
        http_frames,
        sse_events,
        methods,
        tools,
        error_count,
        redacted_frames,
        redacted_secrets,
        duration_ms: if frames.is_empty() {
            0
        } else {
            max_ts.saturating_sub(min_ts)
        },
        latency_p50_ms: percentile_u64(&latencies, 50.0),
        latency_p95_ms: percentile_u64(&latencies, 95.0),
    }
}

pub fn format_human(r: &InspectReport) -> String {
    let ms = |v: Option<u64>| v.map_or("-".into(), |n| n.to_string());
    let mut out = format!(
        "Frames: {} total ({} c2s, {} s2c)\nDuration: {} ms\nLatency: p50={} ms, p95={} ms\nErrors: {}\nRedacted: {} secret(s) across {} frame(s)\n",
        r.total_frames, r.c2s_frames, r.s2c_frames, r.duration_ms,
        ms(r.latency_p50_ms), ms(r.latency_p95_ms), r.error_count, r.redacted_secrets, r.redacted_frames
    );
    if r.http_frames > 0 {
        let _ = writeln!(
            out,
            "Transport: HTTP ({} frame(s), {} SSE event(s))",
            r.http_frames, r.sse_events
        );
    }
    for (title, map) in [("Methods", &r.methods), ("Tools (tools/call)", &r.tools)] {
        if !map.is_empty() {
            let _ = writeln!(out, "{title}:");
            for (k, c) in map {
                let _ = writeln!(out, "  {k}: {c}");
            }
        }
    }
    out
}
