//! Minimal, deterministic, RFC 8259-compliant JSON value builder and serializer.
//!
//! Avoids external serialization dependencies while guaranteeing strict string escaping,
//! sorted object keys, and reproducible byte-for-byte output across platforms.

use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Minimal JSON DOM for deterministic report, SARIF 2.1.0, and `CycloneDX` 1.7 serialization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonValue {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// JSON signed integer.
    Int(i64),
    /// JSON unsigned integer.
    Uint(u64),
    /// JSON string.
    Str(String),
    /// JSON array.
    Array(Vec<JsonValue>),
    /// JSON object with deterministic lexicographically sorted keys (`BTreeMap`) or insertion-ordered pairs.
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    /// Constructs a JSON object from an iterator of `(key, value)` pairs preserving order.
    pub fn object<I, K>(entries: I) -> Self
    where
        I: IntoIterator<Item = (K, JsonValue)>,
        K: Into<String>,
    {
        Self::Object(entries.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }

    /// Constructs a JSON object with keys sorted lexicographically.
    pub fn sorted_object(map: BTreeMap<String, JsonValue>) -> Self {
        Self::Object(map.into_iter().collect())
    }

    /// Serializes with deterministic 2-space indentation and trailing newline.
    pub fn to_pretty_string(&self) -> String {
        let mut out = String::new();
        self.write_pretty(&mut out, 0);
        out.push('\n');
        out
    }

    /// Serializes compactly without insignificant whitespace.
    pub fn to_compact_string(&self) -> String {
        let mut out = String::new();
        self.write_compact(&mut out);
        out
    }

    fn write_compact(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Int(n) => {
                let _ = write!(out, "{n}");
            }
            Self::Uint(n) => {
                let _ = write!(out, "{n}");
            }
            Self::Str(s) => write_escaped_str(out, s),
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_compact(out);
                }
                out.push(']');
            }
            Self::Object(entries) => {
                out.push('{');
                for (i, (k, v)) in entries.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_escaped_str(out, k);
                    out.push(':');
                    v.write_compact(out);
                }
                out.push('}');
            }
        }
    }

    fn write_pretty(&self, out: &mut String, indent: usize) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Int(n) => {
                let _ = write!(out, "{n}");
            }
            Self::Uint(n) => {
                let _ = write!(out, "{n}");
            }
            Self::Str(s) => write_escaped_str(out, s),
            Self::Array(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push_str("[\n");
                let child_indent = indent + 2;
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    push_spaces(out, child_indent);
                    item.write_pretty(out, child_indent);
                }
                out.push('\n');
                push_spaces(out, indent);
                out.push(']');
            }
            Self::Object(entries) => {
                if entries.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                let child_indent = indent + 2;
                for (i, (k, v)) in entries.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    push_spaces(out, child_indent);
                    write_escaped_str(out, k);
                    out.push_str(": ");
                    v.write_pretty(out, child_indent);
                }
                out.push('\n');
                push_spaces(out, indent);
                out.push('}');
            }
        }
    }
}

impl From<&str> for JsonValue {
    fn from(s: &str) -> Self {
        Self::Str(s.to_owned())
    }
}

impl From<String> for JsonValue {
    fn from(s: String) -> Self {
        Self::Str(s)
    }
}

impl From<bool> for JsonValue {
    fn from(b: bool) -> Self {
        Self::Bool(b)
    }
}

impl From<u64> for JsonValue {
    fn from(n: u64) -> Self {
        Self::Uint(n)
    }
}

impl From<usize> for JsonValue {
    fn from(n: usize) -> Self {
        Self::Uint(n as u64)
    }
}

fn push_spaces(out: &mut String, count: usize) {
    for _ in 0..count {
        out.push(' ');
    }
}

/// Escapes a UTF-8 string strictly per RFC 8259 §7.
pub fn write_escaped_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0C' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_control_and_quote_characters() {
        let val = JsonValue::Str("a\"b\\c\nd\x00e".to_owned());
        assert_eq!(val.to_compact_string(), "\"a\\\"b\\\\c\\nd\\u0000e\"");
    }
}
