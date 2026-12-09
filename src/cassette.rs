use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::VcrError;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    C2s,
    S2c,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HttpMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sse: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sse_event: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sse_id: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Frame {
    pub seq: u64,
    pub ts_ms: u64,
    pub dir: Direction,
    pub latency_ms: Option<u64>,
    pub msg: Value,
    pub redacted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpMeta>,
}

#[derive(Debug, Clone)]
pub struct PairedStep {
    pub index: usize,
    pub method: String,
    pub tool_name: Option<String>,
    pub label: String,
    pub params: Option<Value>,
    pub notifications: Vec<Value>,
    pub response: Option<Value>,
    pub error: Option<Value>,
    pub used: bool,
    pub sse: bool,
    pub session_id: Option<String>,
    pub http_status: Option<u16>,
}

pub fn pair_steps(frames: &[Frame]) -> (Vec<Value>, Vec<PairedStep>) {
    let mut leading = Vec::new();
    let mut pending_notifs: Vec<(Value, bool)> = Vec::new();
    let mut steps: Vec<PairedStep> = Vec::new();
    let mut pending: HashMap<String, VecDeque<usize>> = HashMap::new();
    let mut last_responded: Option<usize> = None;

    for f in frames {
        let is_sse = f.http.as_ref().is_some_and(|h| h.sse);
        match f.dir {
            Direction::C2s => {
                if let (Some(id), Some(method)) = (rpc_id(&f.msg), rpc_method(&f.msg)) {
                    let index = steps.len();
                    steps.push(PairedStep {
                        index,
                        method: method.to_string(),
                        tool_name: tool_name(&f.msg).map(str::to_string),
                        label: step_label(&f.msg),
                        params: normalized_params(&f.msg),
                        notifications: Vec::new(),
                        response: None,
                        error: None,
                        used: false,
                        sse: false,
                        session_id: f.http.as_ref().and_then(|h| h.session_id.clone()),
                        http_status: None,
                    });
                    pending.entry(id_key(id)).or_default().push_back(index);
                }
            }
            Direction::S2c => {
                let id = rpc_id(&f.msg);
                let method = rpc_method(&f.msg);
                if let (Some(id), None) = (id, method) {
                    if let Some(idx) = pending.get_mut(&id_key(id)).and_then(VecDeque::pop_front) {
                        for (notif, notif_sse) in pending_notifs.drain(..) {
                            steps[idx].notifications.push(notif);
                            if notif_sse {
                                steps[idx].sse = true;
                            }
                        }
                        steps[idx].error = extract_error(&f.msg);
                        steps[idx].response = Some(f.msg.clone());
                        if is_sse {
                            steps[idx].sse = true;
                        }
                        if let Some(http) = &f.http {
                            if http.session_id.is_some() {
                                steps[idx].session_id = http.session_id.clone();
                            }
                            if http.status.is_some() {
                                steps[idx].http_status = http.status;
                            }
                        }
                        last_responded = Some(idx);
                    }
                } else if id.is_none() && method.is_some() {
                    if steps.is_empty() {
                        leading.push(f.msg.clone());
                    } else {
                        pending_notifs.push((f.msg.clone(), is_sse));
                    }
                }
            }
        }
    }
    if !pending_notifs.is_empty() {
        if let Some(idx) = last_responded {
            for (notif, notif_sse) in pending_notifs.drain(..) {
                steps[idx].notifications.push(notif);
                if notif_sse {
                    steps[idx].sse = true;
                }
            }
        } else if let Some(last) = steps.last_mut() {
            for (notif, notif_sse) in pending_notifs.drain(..) {
                last.notifications.push(notif);
                if notif_sse {
                    last.sse = true;
                }
            }
        }
    }
    (leading, steps)
}

pub fn read_cassette(path: &Path) -> Result<Vec<Frame>, VcrError> {
    let reader = BufReader::new(File::open(path)?);
    let mut frames = Vec::new();
    for (idx, line) in reader.lines().enumerate() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let frame = serde_json::from_str(trimmed).map_err(|e| VcrError::CassetteFormat {
            path: path.to_path_buf(),
            line: idx + 1,
            message: e.to_string(),
        })?;
        frames.push(frame);
    }
    Ok(frames)
}

pub fn write_frame<W: Write>(writer: &mut W, frame: &Frame) -> Result<(), VcrError> {
    serde_json::to_writer(&mut *writer, frame)?;
    writer.write_all(b"\n")?;
    Ok(())
}

pub fn parse_wire_line(raw: &[u8]) -> Option<Value> {
    let mut trimmed = raw;
    while matches!(trimmed.last(), Some(b'\n' | b'\r')) {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    if trimmed.is_empty() || trimmed.iter().all(u8::is_ascii_whitespace) {
        return None;
    }
    Some(
        serde_json::from_slice::<Value>(trimmed)
            .unwrap_or_else(|_| json!({ "_raw": String::from_utf8_lossy(trimmed).into_owned() })),
    )
}

pub fn rpc_id(msg: &Value) -> Option<&Value> {
    msg.get("id").filter(|v| !v.is_null())
}

pub fn id_key(id: &Value) -> String {
    serde_json::to_string(id).unwrap_or_else(|_| id.to_string())
}

pub fn rpc_method(msg: &Value) -> Option<&str> {
    msg.get("method").and_then(Value::as_str)
}

pub fn tool_name(msg: &Value) -> Option<&str> {
    (rpc_method(msg) == Some("tools/call"))
        .then(|| msg.get("params")?.get("name")?.as_str())
        .flatten()
}

pub fn step_label(msg: &Value) -> String {
    match tool_name(msg) {
        Some(tool) => format!("tools/call:{tool}"),
        None => rpc_method(msg).unwrap_or("<unknown>").to_string(),
    }
}

pub fn normalized_params(msg: &Value) -> Option<Value> {
    msg.get("params").filter(|v| !v.is_null()).cloned()
}

pub fn extract_error(msg: &Value) -> Option<Value> {
    if let Some(err) = msg.get("error").filter(|v| !v.is_null()) {
        return Some(err.clone());
    }
    if msg.pointer("/result/isError") == Some(&Value::Bool(true)) {
        return Some(
            msg.get("result")
                .cloned()
                .unwrap_or_else(|| json!({ "isError": true })),
        );
    }
    None
}

pub fn has_error(msg: &Value) -> bool {
    extract_error(msg).is_some()
}

pub fn percentile_u64(sorted: &[u64], pct: f64) -> Option<u64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = ((pct / 100.0) * sorted.len() as f64).ceil() as usize;
    Some(sorted[rank.saturating_sub(1).min(sorted.len() - 1)])
}
