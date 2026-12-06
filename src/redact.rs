use std::borrow::Cow;

use regex::{Captures, Regex};
use serde_json::{Map, Value};

use crate::error::VcrError;

enum RuleKind {
    Plain(&'static str),
    Prefixed {
        kind: &'static str,
        suffix: &'static str,
    },
}

struct Rule {
    kind: RuleKind,
    regex: Regex,
}

pub struct Redactor {
    rules: Vec<Rule>,
}

const SENSITIVE_KEYS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api_key",
    "api-key",
    "apikey",
    "password",
    "passwd",
    "secret",
    "client_secret",
    "access_token",
    "refresh_token",
    "id_token",
    "session_token",
    "auth_token",
    "private_key",
    "cookie",
    "set-cookie",
];

const PLAIN_RULES: &[(&str, &str)] = &[
    (
        "private_key",
        r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    ),
    (
        "private_key",
        r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*$",
    ),
    (
        "github_token",
        r"(?:gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,})",
    ),
    ("anthropic_key", r"sk-ant-[A-Za-z0-9_-]{8,}"),
    ("openai_key", r"sk-proj-[A-Za-z0-9_-]{8,}"),
    ("aws_access_key", r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    ("slack_token", r"xox[baprs]-[A-Za-z0-9-]{8,}"),
    (
        "jwt",
        r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
    ),
    ("bearer_token", r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    (
        "authorization",
        r"(?i)\bAuthorization:\s*(?:Basic|Token|ApiKey)\s+[A-Za-z0-9._~+/=-]{6,}",
    ),
];

const PREFIXED_RULES: &[(&str, &str, &str)] = &[
    (
        "api_key",
        "",
        r"(?P<p>^|[^A-Za-z0-9])(?P<v>sk-[A-Za-z0-9_-]{16,})",
    ),
    (
        "url_credentials",
        "@",
        r"(?P<p>[a-zA-Z][a-zA-Z0-9+.-]*://)(?P<v>[^/\s:@]+:[^/\s@]+)@",
    ),
    (
        "url_secret",
        "",
        r#"(?i)(?P<p>[?&](?:api_key|apikey|token|access_token|secret|key|auth)=)(?P<v>[^&\s"']+)"#,
    ),
    (
        "header",
        "\"",
        r#"(?i)(?P<p>"(?:authorization|proxy-authorization|x-api-key)"\s*:\s*")(?P<v>[^"]+)""#,
    ),
];

impl Redactor {
    pub fn new(custom_patterns: &[String]) -> Result<Self, VcrError> {
        let mut rules =
            Vec::with_capacity(PLAIN_RULES.len() + PREFIXED_RULES.len() + custom_patterns.len());
        for &(kind, pat) in PLAIN_RULES {
            rules.push(Rule {
                kind: RuleKind::Plain(kind),
                regex: compile_regex(pat)?,
            });
        }
        for &(kind, suffix, pat) in PREFIXED_RULES {
            rules.push(Rule {
                kind: RuleKind::Prefixed { kind, suffix },
                regex: compile_regex(pat)?,
            });
        }
        for pat in custom_patterns {
            rules.push(Rule {
                kind: RuleKind::Plain("custom"),
                regex: compile_regex(pat)?,
            });
        }
        Ok(Self { rules })
    }

    pub fn redact_str(&self, input: &str) -> (String, usize) {
        let mut current = input.to_string();
        let mut hits = 0usize;
        for rule in &self.rules {
            match rule.kind {
                RuleKind::Plain(kind) => {
                    let count = rule.regex.find_iter(&current).count();
                    if count > 0 {
                        let tag = format!("[REDACTED:{kind}]");
                        current = rule.regex.replace_all(&current, tag.as_str()).into_owned();
                        hits += count;
                    }
                }
                RuleKind::Prefixed { kind, suffix } => {
                    let mut rule_hits = 0usize;
                    let replaced = rule.regex.replace_all(&current, |caps: &Captures<'_>| {
                        let v = caps.name("v").map_or("", |m| m.as_str());
                        if is_single_redacted_marker(v) {
                            Cow::Owned(caps[0].to_string())
                        } else {
                            rule_hits += 1;
                            let p = caps.name("p").map_or("", |m| m.as_str());
                            Cow::Owned(format!("{p}[REDACTED:{kind}]{suffix}"))
                        }
                    });
                    if rule_hits > 0 {
                        current = replaced.into_owned();
                        hits += rule_hits;
                    }
                }
            }
        }
        (current, hits)
    }

    pub fn contains_secret_in_str(&self, input: &str) -> bool {
        self.rules.iter().any(|rule| match rule.kind {
            RuleKind::Plain(_) => rule.regex.is_match(input),
            RuleKind::Prefixed { .. } => rule.regex.captures_iter(input).any(|caps| {
                let v = caps.name("v").map_or("", |m| m.as_str());
                !is_single_redacted_marker(v)
            }),
        })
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
            Value::Object(map) => {
                let mut total = 0usize;
                let mut rebuilt = Map::with_capacity(map.len());
                for (k, mut v) in std::mem::take(map) {
                    let (key, k_hits) = self.redact_str(&k);
                    total += k_hits;
                    if let Some(kind) = sensitive_key_kind(&k) {
                        total += self.redact_sensitive_value(&mut v, &kind);
                    } else {
                        total += self.redact_value(&mut v);
                    }
                    rebuilt.insert(key, v);
                }
                *map = rebuilt;
                total
            }
            _ => 0,
        }
    }

    fn redact_sensitive_value(&self, value: &mut Value, kind: &str) -> usize {
        match value {
            Value::String(s) => {
                if !s.trim().is_empty() && !is_single_redacted_marker(s) {
                    *s = format!("[REDACTED:{kind}]");
                    1
                } else {
                    0
                }
            }
            Value::Array(items) => items
                .iter_mut()
                .map(|item| match item {
                    Value::String(s) if !s.trim().is_empty() && !is_single_redacted_marker(s) => {
                        *s = format!("[REDACTED:{kind}]");
                        1
                    }
                    Value::String(_) => 0,
                    other => self.redact_value(other),
                })
                .sum(),
            other => self.redact_value(other),
        }
    }

    pub fn contains_secret_in_value(&self, value: &Value) -> bool {
        match value {
            Value::String(s) => self.contains_secret_in_str(s),
            Value::Array(items) => items.iter().any(|v| self.contains_secret_in_value(v)),
            Value::Object(map) => map.iter().any(|(k, v)| {
                if self.contains_secret_in_str(k) {
                    return true;
                }
                if sensitive_key_kind(k).is_some() {
                    return self.sensitive_value_exposed(v);
                }
                self.contains_secret_in_value(v)
            }),
            _ => false,
        }
    }

    fn sensitive_value_exposed(&self, value: &Value) -> bool {
        match value {
            Value::String(s) => !s.trim().is_empty() && !is_single_redacted_marker(s),
            Value::Array(items) => items.iter().any(|item| match item {
                Value::String(s) => !s.trim().is_empty() && !is_single_redacted_marker(s),
                other => self.contains_secret_in_value(other),
            }),
            other => self.contains_secret_in_value(other),
        }
    }
}

pub fn count_redacted_markers(value: &Value) -> usize {
    match value {
        Value::String(s) => s.matches("[REDACTED:").count(),
        Value::Array(items) => items.iter().map(count_redacted_markers).sum(),
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| k.matches("[REDACTED:").count() + count_redacted_markers(v))
            .sum(),
        _ => 0,
    }
}

pub fn is_single_redacted_marker(s: &str) -> bool {
    let Some(inner) = s
        .trim()
        .strip_prefix("[REDACTED:")
        .and_then(|t| t.strip_suffix(']'))
    else {
        return false;
    };
    !inner.is_empty()
        && inner
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn sensitive_key_kind(key: &str) -> Option<String> {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEYS
        .iter()
        .any(|&s| s == lower)
        .then(|| lower.replace('-', "_"))
}

fn compile_regex(pat: &str) -> Result<Regex, VcrError> {
    Regex::new(pat).map_err(|source| VcrError::Regex {
        pattern: pat.to_string(),
        source,
    })
}
