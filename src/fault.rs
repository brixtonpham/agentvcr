use std::thread;
use std::time::Duration;

use serde_json::{json, Value};

use crate::error::VcrError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorFault {
    pub target: String,
    pub code: i64,
    pub message: String,
}

impl ErrorFault {
    pub fn parse(spec: &str) -> Result<Self, VcrError> {
        let mut parts = spec.splitn(3, ':');
        let err =
            |msg: &str| VcrError::InvalidArg(format!("invalid --fault-error '{spec}': {msg}"));
        let target = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| err("expected METHOD:CODE:MSG"))?;
        let code_str = parts.next().ok_or_else(|| err("missing CODE"))?;
        let message = parts.next().ok_or_else(|| err("missing MSG"))?;
        let code = code_str
            .parse::<i64>()
            .map_err(|_| err("code is not an integer"))?;
        Ok(Self {
            target: target.to_string(),
            code,
            message: message.to_string(),
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct FaultConfig {
    pub latency_ms: Option<u64>,
    pub errors: Vec<ErrorFault>,
    pub drops: Vec<String>,
    pub corrupts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum FaultAction {
    None,
    Drop,
    Corrupt(String),
    Error(Value),
}

impl FaultConfig {
    pub fn evaluate(&self, method: &str, tool: Option<&str>, req_id: &Value) -> FaultAction {
        if let Some(ms) = self.latency_ms {
            if ms > 0 {
                thread::sleep(Duration::from_millis(ms));
            }
        }
        if self.drops.iter().any(|t| matches_target(t, method, tool)) {
            return FaultAction::Drop;
        }
        if self
            .corrupts
            .iter()
            .any(|t| matches_target(t, method, tool))
        {
            let id_json = serde_json::to_string(req_id).unwrap_or_else(|_| "null".to_string());
            return FaultAction::Corrupt(format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"result\":{{\"truncated\":"
            ));
        }
        if let Some(err) = self
            .errors
            .iter()
            .find(|f| matches_target(&f.target, method, tool))
        {
            return FaultAction::Error(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": err.code,
                    "message": err.message,
                }
            }));
        }
        FaultAction::None
    }
}

fn matches_target(target: &str, method: &str, tool: Option<&str>) -> bool {
    target == "*" || target == method || tool == Some(target)
}
