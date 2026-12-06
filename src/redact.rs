use regex::Regex;
use serde_json::Value;

use crate::error::VcrError;

struct Rule {
    kind: &'static str,
    regex: Regex,
}

pub struct Redactor {
    rules: Vec<Rule>,
}

const BUILTIN_RULES: &[(&str, &str)] = &[
    (
        "private_key",
        r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    ),
    ("private_key", r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    (
        "github_token",
        r"\b(?:gh[pous]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,})\b",
    ),
    ("anthropic_key", r"\bsk-ant-[A-Za-z0-9_-]{8,}\b"),
    ("openai_key", r"\bsk-proj-[A-Za-z0-9_-]{8,}\b"),
    ("api_key", r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    ("aws_access_key", r"\bAKIA[0-9A-Z]{16}\b"),
    ("slack_token", r"\bxox[baprs]-[A-Za-z0-9-]{8,}\b"),
    ("bearer_token", r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    (
        "authorization",
        r"(?i)\bAuthorization:\s*(?:Basic|Token|ApiKey)\s+[A-Za-z0-9._~+/=-]{6,}",
    ),
];

impl Redactor {
    pub fn new(custom_patterns: &[String]) -> Result<Self, VcrError> {
        let mut rules = Vec::with_capacity(BUILTIN_RULES.len() + custom_patterns.len());
        for &(kind, pat) in BUILTIN_RULES {
            rules.push(Rule {
                kind,
                regex: Regex::new(pat).map_err(|source| VcrError::Regex {
                    pattern: pat.to_string(),
                    source,
                })?,
            });
        }
        for pat in custom_patterns {
            rules.push(Rule {
                kind: "custom",
                regex: Regex::new(pat).map_err(|source| VcrError::Regex {
                    pattern: pat.clone(),
                    source,
                })?,
            });
        }
        Ok(Self { rules })
    }

    pub fn redact_str(&self, input: &str) -> (String, usize) {
        let mut current = input.to_string();
        let mut hits = 0usize;
        for rule in &self.rules {
            let count = rule.regex.find_iter(&current).count();
            if count > 0 {
                let tag = format!("[REDACTED:{}]", rule.kind);
                current = rule.regex.replace_all(&current, tag.as_str()).into_owned();
                hits += count;
            }
        }
        (current, hits)
    }

    pub fn redact_value(&self, value: &mut Value) -> usize {
        match value {
            Value::String(s) => {
                let (next, hits) = self.redact_str(s);
                if hits > 0 {
                    *s = next;
                }
                hits
            }
            Value::Array(items) => items.iter_mut().map(|v| self.redact_value(v)).sum(),
            Value::Object(map) => map
                .iter_mut()
                .map(|(k, v)| {
                    if k.eq_ignore_ascii_case("authorization") {
                        if let Value::String(s) = v {
                            let (next, hits) = self.redact_str(s);
                            if hits > 0 {
                                *s = next;
                                return hits;
                            }
                            if !s.trim().is_empty() && !is_redacted_marker(s) {
                                *s = "[REDACTED:authorization]".to_string();
                                return 1;
                            }
                            return 0;
                        }
                    }
                    self.redact_value(v)
                })
                .sum(),
            _ => 0,
        }
    }

    pub fn contains_secret_in_value(&self, value: &Value) -> bool {
        match value {
            Value::String(s) => self.rules.iter().any(|r| r.regex.is_match(s)),
            Value::Array(items) => items.iter().any(|v| self.contains_secret_in_value(v)),
            Value::Object(map) => map.iter().any(|(k, v)| {
                let auth_exposed = k.eq_ignore_ascii_case("authorization")
                    && matches!(v, Value::String(s) if !s.trim().is_empty() && !is_redacted_marker(s));
                auth_exposed || self.contains_secret_in_value(v)
            }),
            _ => false,
        }
    }
}

pub fn count_redacted_markers(value: &Value) -> usize {
    match value {
        Value::String(s) => s.matches("[REDACTED:").count(),
        Value::Array(items) => items.iter().map(count_redacted_markers).sum(),
        Value::Object(map) => map.values().map(count_redacted_markers).sum(),
        _ => 0,
    }
}

fn is_redacted_marker(s: &str) -> bool {
    let t = s.trim();
    t.starts_with("[REDACTED:") && t.ends_with(']')
}
