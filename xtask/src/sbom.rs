//! Stage 3 supply-chain verification & reproducible `CycloneDX` 1.5 SBOM generator.
//!
//! Invokes `cargo metadata --format-version 1 --locked`, verifies workspace supply-chain
//! invariants without requiring external tooling, and emits a reproducible `CycloneDX` 1.5
//! JSON SBOM at `target/sbom/quantaegis-workspace.cdx.json`.
//!
//! Enforced invariants:
//! 1. All Layer 1 primitive crates (`quantaegis-core`, `quantaegis-sha3`, `quantaegis-ml-kem`, `quantaegis-ml-dsa`,
//!    `quantaegis-slh-dsa`) have ZERO external third-party dependencies.
//! 2. No OpenSSL / native C TLS linkage (`openssl`, `openssl-sys`) appears anywhere.
//! 3. Every external crate originates solely from `crates.io-index` (no unpinned git/unknown registries).
//! 4. Every package license satisfies the workspace permissive allow-list matching `deny.toml`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use quantaegis_sha3::Sha3_256;

const LAYER1_CRATES: &[&str] = &[
    "quantaegis-core",
    "quantaegis-sha3",
    "quantaegis-ml-kem",
    "quantaegis-ml-dsa",
    "quantaegis-slh-dsa",
];

const FORBIDDEN_CRATES: &[&str] = &["openssl", "openssl-sys"];

const CRATES_IO_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";

const ALLOWED_LICENSES: &[&str] = &[
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "MIT",
    "BSD-3-Clause",
    "Unicode-3.0",
];

// ============================================================================
// Minimal Zero-Dependency RFC 8259 JSON Parser
// ============================================================================

#[derive(Debug, Clone)]
enum Json {
    Null,
    Bool,
    Number,
    Str(String),
    Array(Vec<Self>),
    Object(Vec<(String, Self)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Self> {
        if let Self::Object(entries) = self {
            for (k, v) in entries {
                if k == key {
                    return Some(v);
                }
            }
        }
        None
    }

    fn as_str(&self) -> Option<&str> {
        if let Self::Str(s) = self {
            Some(s.as_str())
        } else {
            None
        }
    }

    fn as_array(&self) -> Option<&[Self]> {
        if let Self::Array(arr) = self {
            Some(arr.as_slice())
        } else {
            None
        }
    }

    fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos += 1;
        Some(b)
    }

    fn expect_bytes(&mut self, literal: &[u8]) -> Result<(), String> {
        for &expected in literal {
            if self.bump() != Some(expected) {
                return Err(format!("JSON parse error at byte {}", self.pos));
            }
        }
        Ok(())
    }

    fn parse_value(&mut self) -> Result<Json, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                Ok(Json::Null)
            }
            Some(b't') => {
                self.expect_bytes(b"true")?;
                Ok(Json::Bool)
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(Json::Bool)
            }
            Some(b'"') => self.parse_string().map(Json::Str),
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_object(),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            _ => Err(format!("unexpected JSON token at byte {}", self.pos)),
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self
                .bump()
                .ok_or_else(|| String::from("truncated \\u escape in JSON"))?;
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(format!("invalid hex escape at byte {}", self.pos)),
            };
            val = (val << 4) | digit;
        }
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.bump() != Some(b'"') {
            return Err(format!("expected '\"' at byte {}", self.pos));
        }
        let mut out = String::new();
        while let Some(b) = self.bump() {
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self
                        .bump()
                        .ok_or_else(|| String::from("truncated JSON escape"))?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                self.expect_bytes(b"\\u")?;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(String::from("invalid JSON UTF-16 surrogate pair"));
                                }
                                let cp = 0x10000
                                    + ((u32::from(code - 0xD800) << 10) | u32::from(low - 0xDC00));
                                let ch = char::from_u32(cp)
                                    .ok_or_else(|| String::from("invalid Unicode codepoint"))?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(u32::from(code))
                                    .ok_or_else(|| String::from("invalid Unicode BMP codepoint"))?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(format!("unknown JSON escape at byte {}", self.pos)),
                    }
                }
                _ if b < 0x80 => out.push(char::from(b)),
                _ => {
                    // Valid UTF-8 multibyte sequence copied directly from `&str` source.
                    let start = self.pos - 1;
                    while let Some(&next) = self.bytes.get(self.pos) {
                        if (next & 0xC0) == 0x80 {
                            self.pos += 1;
                        } else {
                            break;
                        }
                    }
                    let slice = self
                        .bytes
                        .get(start..self.pos)
                        .ok_or_else(|| String::from("UTF-8 slice out of bounds"))?;
                    let s = std::str::from_utf8(slice)
                        .map_err(|_| String::from("invalid UTF-8 in JSON string"))?;
                    out.push_str(s);
                }
            }
        }
        Err(String::from("unterminated JSON string"))
    }

    fn parse_number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b) = self.peek() {
            if matches!(b, b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let slice = self
            .bytes
            .get(start..self.pos)
            .ok_or_else(|| String::from("JSON number slice error"))?;
        let _ = std::str::from_utf8(slice).map_err(|_| String::from("non-UTF-8 JSON number"))?;
        Ok(Json::Number)
    }

    fn parse_array(&mut self) -> Result<Json, String> {
        self.bump(); // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.bump();
            return Ok(Json::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.bump() {
                Some(b',') => {}
                Some(b']') => return Ok(Json::Array(items)),
                _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self) -> Result<Json, String> {
        self.bump(); // '{'
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.bump();
            return Ok(Json::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bump() != Some(b':') {
                return Err(format!("expected ':' at byte {}", self.pos));
            }
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws();
            match self.bump() {
                Some(b',') => {}
                Some(b'}') => return Ok(Json::Object(entries)),
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
            }
        }
    }
}

fn parse_json(input: &str) -> Result<Json, String> {
    let mut parser = JsonParser::new(input);
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing bytes in JSON at offset {}", parser.pos));
    }
    Ok(val)
}

// ============================================================================
// SPDX License Expression Evaluator (matches `deny.toml` allow-list)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum SpdxTok {
    LParen,
    RParen,
    And,
    Or,
    Ident(String),
}

fn tokenize_spdx(expr: &str) -> Vec<SpdxTok> {
    // Normalize legacy Cargo `/` separator (e.g. `MIT/Apache-2.0`) to ` OR `.
    let normalized = expr.replace('/', " OR ");
    let mut raw_tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    for ch in normalized.chars() {
        if ch == '(' || ch == ')' {
            if !cur.is_empty() {
                raw_tokens.push(std::mem::take(&mut cur));
            }
            raw_tokens.push(ch.to_string());
        } else if ch.is_whitespace() {
            if !cur.is_empty() {
                raw_tokens.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        raw_tokens.push(cur);
    }

    let mut out = Vec::new();
    let mut i = 0;
    while i < raw_tokens.len() {
        let tok = &raw_tokens[i];
        if tok == "(" {
            out.push(SpdxTok::LParen);
            i += 1;
        } else if tok == ")" {
            out.push(SpdxTok::RParen);
            i += 1;
        } else if tok == "AND" {
            out.push(SpdxTok::And);
            i += 1;
        } else if tok == "OR" {
            out.push(SpdxTok::Or);
            i += 1;
        } else if i + 2 < raw_tokens.len() && raw_tokens[i + 1] == "WITH" {
            out.push(SpdxTok::Ident(format!(
                "{} WITH {}",
                raw_tokens[i],
                raw_tokens[i + 2]
            )));
            i += 3;
        } else {
            out.push(SpdxTok::Ident(tok.clone()));
            i += 1;
        }
    }
    out
}

struct SpdxEval<'a> {
    tokens: &'a [SpdxTok],
    pos: usize,
}

impl SpdxEval<'_> {
    fn eval_or(&mut self) -> Result<bool, String> {
        let mut lhs = self.eval_and()?;
        while self.tokens.get(self.pos) == Some(&SpdxTok::Or) {
            self.pos += 1;
            let rhs = self.eval_and()?;
            lhs = lhs || rhs;
        }
        Ok(lhs)
    }

    fn eval_and(&mut self) -> Result<bool, String> {
        let mut lhs = self.eval_atom()?;
        while self.tokens.get(self.pos) == Some(&SpdxTok::And) {
            self.pos += 1;
            let rhs = self.eval_atom()?;
            lhs = lhs && rhs;
        }
        Ok(lhs)
    }

    fn eval_atom(&mut self) -> Result<bool, String> {
        match self.tokens.get(self.pos) {
            Some(SpdxTok::LParen) => {
                self.pos += 1;
                let inner = self.eval_or()?;
                if self.tokens.get(self.pos) != Some(&SpdxTok::RParen) {
                    return Err(String::from("unclosed '(' in SPDX expression"));
                }
                self.pos += 1;
                Ok(inner)
            }
            Some(SpdxTok::Ident(id)) => {
                self.pos += 1;
                Ok(ALLOWED_LICENSES.contains(&id.as_str()))
            }
            _ => Err(String::from("unexpected token in SPDX expression")),
        }
    }
}

fn license_is_allowed(expr: &str) -> Result<bool, String> {
    let tokens = tokenize_spdx(expr);
    if tokens.is_empty() {
        return Ok(false);
    }
    let mut eval = SpdxEval {
        tokens: &tokens,
        pos: 0,
    };
    let ok = eval.eval_or()?;
    if eval.pos != tokens.len() {
        return Err(format!("unexpected trailing token in SPDX '{expr}'"));
    }
    Ok(ok)
}

// ============================================================================
// CycloneDX 1.5 SBOM Formatting
// ============================================================================

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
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
    out
}

fn layer_for_crate(name: &str) -> Option<&'static str> {
    match name {
        "quantaegis-core" | "quantaegis-sha3" | "quantaegis-ml-kem" | "quantaegis-ml-dsa"
        | "quantaegis-slh-dsa" => Some("layer-1-primitives"),
        "quantaegis-hybrid" | "quantaegis-sdk" => Some("layer-2-migration-sdk"),
        "quantaegis-ffi" | "quantaegis-python" | "quantaegis-wasm" => Some("layer-3-bindings"),
        "xtask" => Some("verification-harness"),
        _ => None,
    }
}

struct PkgInfo {
    bom_ref: String,
    name: String,
    version: String,
    license: String,
    source: Option<String>,
    description: Option<String>,
    is_workspace: bool,
}

#[allow(clippy::too_many_lines)]
pub(crate) fn run() -> Result<(), String> {
    println!("=== [Phase 5] Supply-Chain Verification & CycloneDX 1.5 SBOM ===");

    let output = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--locked"])
        .output()
        .map_err(|e| format!("failed to run `cargo metadata`: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("`cargo metadata --locked` failed:\n{stderr}"));
    }

    let raw_json = String::from_utf8(output.stdout)
        .map_err(|e| format!("`cargo metadata` output is not valid UTF-8: {e}"))?;
    let meta = parse_json(&raw_json)?;

    let workspace_members: BTreeSet<String> = meta
        .get("workspace_members")
        .and_then(Json::as_array)
        .ok_or_else(|| String::from("missing `workspace_members` in cargo metadata"))?
        .iter()
        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
        .collect();

    let packages = meta
        .get("packages")
        .and_then(Json::as_array)
        .ok_or_else(|| String::from("missing `packages` in cargo metadata"))?;

    let mut pkg_list: Vec<PkgInfo> = Vec::with_capacity(packages.len());
    let mut id_to_bom_ref: BTreeMap<String, String> = BTreeMap::new();
    let mut workspace_names: BTreeSet<String> = BTreeSet::new();
    let mut license_counts: BTreeMap<String, usize> = BTreeMap::new();

    for pkg in packages {
        let id = pkg
            .get("id")
            .and_then(Json::as_str)
            .ok_or_else(|| String::from("package missing `id`"))?
            .to_owned();
        let name = pkg
            .get("name")
            .and_then(Json::as_str)
            .ok_or_else(|| String::from("package missing `name`"))?
            .to_owned();
        let version = pkg
            .get("version")
            .and_then(Json::as_str)
            .ok_or_else(|| String::from("package missing `version`"))?
            .to_owned();
        let license = pkg
            .get("license")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_owned();
        let source = pkg
            .get("source")
            .and_then(|v| if v.is_null() { None } else { v.as_str() })
            .map(ToOwned::to_owned);
        let description = pkg
            .get("description")
            .and_then(Json::as_str)
            .map(ToOwned::to_owned);
        let is_workspace = workspace_members.contains(&id);

        if is_workspace {
            workspace_names.insert(name.clone());
        }

        // Policy Rule 2: Forbid OpenSSL / native TLS linkage anywhere.
        if FORBIDDEN_CRATES.contains(&name.as_str()) {
            return Err(format!(
                "forbidden crate `{name}@{version}` found in dependency tree"
            ));
        }

        // Policy Rule 3: External sources must be pinned to crates.io-index.
        if let Some(ref src) = source
            && src != CRATES_IO_SOURCE
        {
            return Err(format!(
                "crate `{name}@{version}` uses unapproved source `{src}`"
            ));
        }

        // Policy Rule 4: License must satisfy workspace allow-list.
        if !license_is_allowed(&license)? {
            return Err(format!(
                "crate `{name}@{version}` has unapproved or missing license `{license}`"
            ));
        }
        *license_counts.entry(license.clone()).or_insert(0) += 1;

        let bom_ref = format!("pkg:cargo/{name}@{version}");
        id_to_bom_ref.insert(id, bom_ref.clone());
        pkg_list.push(PkgInfo {
            bom_ref,
            name,
            version,
            license,
            source,
            description,
            is_workspace,
        });
    }

    // Policy Rule 1: Layer 1 primitives must have ZERO external dependencies.
    let mut layer1_verified = 0usize;
    for pkg in packages {
        let name = pkg.get("name").and_then(Json::as_str).unwrap_or("");
        if !LAYER1_CRATES.contains(&name) {
            continue;
        }
        layer1_verified += 1;
        let deps = pkg
            .get("dependencies")
            .and_then(Json::as_array)
            .ok_or_else(|| format!("missing `dependencies` for {name}"))?;
        for dep in deps {
            let dep_name = dep.get("name").and_then(Json::as_str).unwrap_or("");
            let dep_kind = dep
                .get("kind")
                .and_then(|v| if v.is_null() { None } else { v.as_str() });
            // Check both normal (`None`) and build (`Some("build")`) dependencies.
            if (dep_kind.is_none() || dep_kind == Some("build"))
                && !workspace_names.contains(dep_name)
            {
                return Err(format!(
                    "Layer 1 crate `{name}` has forbidden external dependency `{dep_name}`"
                ));
            }
        }
    }
    if layer1_verified != LAYER1_CRATES.len() {
        return Err(format!(
            "expected {} Layer 1 crates, found {layer1_verified}",
            LAYER1_CRATES.len()
        ));
    }

    // Build reproducible sorted dependency graph from `resolve.nodes`.
    let mut dep_edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(nodes) = meta
        .get("resolve")
        .and_then(|r| r.get("nodes"))
        .and_then(Json::as_array)
    {
        for node in nodes {
            if let Some(id) = node.get("id").and_then(Json::as_str)
                && let Some(bom_ref) = id_to_bom_ref.get(id)
            {
                let mut targets: Vec<String> = node
                    .get("dependencies")
                    .and_then(Json::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|d| d.as_str().and_then(|s| id_to_bom_ref.get(s)).cloned())
                            .collect()
                    })
                    .unwrap_or_default();
                targets.sort();
                targets.dedup();
                dep_edges.insert(bom_ref.clone(), targets);
            }
        }
    }

    // Sort components deterministically for reproducible SBOM hashing.
    pkg_list.sort_by(|a, b| a.bom_ref.cmp(&b.bom_ref));

    // Versions come from `cargo metadata`, not hard-coded strings: every workspace member inherits
    // `version.workspace`, so they must agree on a single release version.
    let workspace_versions: BTreeSet<&str> = pkg_list
        .iter()
        .filter(|p| p.is_workspace)
        .map(|p| p.version.as_str())
        .collect();
    let workspace_version = match workspace_versions.len() {
        1 => workspace_versions
            .iter()
            .next()
            .copied()
            .unwrap_or_default(),
        0 => return Err(String::from("no workspace members found in cargo metadata")),
        _ => {
            return Err(format!(
                "workspace members disagree on their version ({}); cannot version the workspace SBOM component",
                workspace_versions
                    .into_iter()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    };
    let tool_version = pkg_list
        .iter()
        .find(|p| p.is_workspace && p.name == "xtask")
        .map_or(env!("CARGO_PKG_VERSION"), |p| p.version.as_str());

    let mut sbom = String::with_capacity(32 * 1024);
    sbom.push_str("{\n");
    sbom.push_str("  \"bomFormat\": \"CycloneDX\",\n");
    sbom.push_str("  \"specVersion\": \"1.5\",\n");
    sbom.push_str("  \"version\": 1,\n");
    sbom.push_str("  \"metadata\": {\n");
    sbom.push_str("    \"tools\": {\n");
    sbom.push_str("      \"components\": [\n");
    sbom.push_str("        {\n");
    sbom.push_str("          \"type\": \"application\",\n");
    sbom.push_str("          \"name\": \"quantaegis-xtask-sbom\",\n");
    let _ = writeln!(sbom, "          \"version\": {}", json_escape(tool_version));
    sbom.push_str("        }\n");
    sbom.push_str("      ]\n");
    sbom.push_str("    },\n");
    sbom.push_str("    \"component\": {\n");
    sbom.push_str("      \"type\": \"library\",\n");
    let _ = writeln!(
        sbom,
        "      \"bom-ref\": {},",
        json_escape(&format!(
            "pkg:cargo/quantaegis-workspace@{workspace_version}"
        ))
    );
    sbom.push_str("      \"name\": \"quantaegis-workspace\",\n");
    let _ = writeln!(
        sbom,
        "      \"version\": {},",
        json_escape(workspace_version)
    );
    sbom.push_str("      \"licenses\": [{ \"expression\": \"Apache-2.0\" }]\n");
    sbom.push_str("    }\n");
    sbom.push_str("  },\n");

    // Components array
    sbom.push_str("  \"components\": [\n");
    for (idx, pkg) in pkg_list.iter().enumerate() {
        sbom.push_str("    {\n");
        sbom.push_str("      \"type\": \"library\",\n");
        let _ = writeln!(sbom, "      \"bom-ref\": {},", json_escape(&pkg.bom_ref));
        let _ = writeln!(sbom, "      \"name\": {},", json_escape(&pkg.name));
        let _ = writeln!(sbom, "      \"version\": {},", json_escape(&pkg.version));
        let _ = writeln!(sbom, "      \"purl\": {},", json_escape(&pkg.bom_ref));
        if let Some(ref desc) = pkg.description {
            let _ = writeln!(sbom, "      \"description\": {},", json_escape(desc));
        }
        let _ = writeln!(
            sbom,
            "      \"scope\": \"{}\",",
            if pkg.is_workspace {
                "required"
            } else {
                "optional"
            }
        );
        if let Some(layer) = layer_for_crate(&pkg.name) {
            let _ = writeln!(
                sbom,
                "      \"properties\": [{{ \"name\": \"quantaegis:layer\", \"value\": \"{layer}\" }}],"
            );
        } else if let Some(ref src) = pkg.source {
            let _ = writeln!(
                sbom,
                "      \"properties\": [{{ \"name\": \"cargo:source\", \"value\": {} }}],",
                json_escape(src)
            );
        }
        let _ = writeln!(
            sbom,
            "      \"licenses\": [{{ \"expression\": {} }}]",
            json_escape(&pkg.license)
        );
        if idx + 1 < pkg_list.len() {
            sbom.push_str("    },\n");
        } else {
            sbom.push_str("    }\n");
        }
    }
    sbom.push_str("  ],\n");

    // Dependencies array
    sbom.push_str("  \"dependencies\": [\n");
    let dep_vec: Vec<(&String, &Vec<String>)> = dep_edges.iter().collect();
    for (idx, (src, targets)) in dep_vec.iter().enumerate() {
        sbom.push_str("    {\n");
        let _ = writeln!(sbom, "      \"ref\": {},", json_escape(src));
        if targets.is_empty() {
            sbom.push_str("      \"dependsOn\": []\n");
        } else {
            sbom.push_str("      \"dependsOn\": [\n");
            for (t_idx, tgt) in targets.iter().enumerate() {
                let comma = if t_idx + 1 < targets.len() { "," } else { "" };
                let _ = writeln!(sbom, "        {}{comma}", json_escape(tgt));
            }
            sbom.push_str("      ]\n");
        }
        if idx + 1 < dep_vec.len() {
            sbom.push_str("    },\n");
        } else {
            sbom.push_str("    }\n");
        }
    }
    sbom.push_str("  ]\n");
    sbom.push_str("}\n");

    // Self-verify the emitted SBOM parses cleanly as valid RFC 8259 JSON.
    let _ = parse_json(&sbom)
        .map_err(|e| format!("generated CycloneDX JSON failed self-parse: {e}"))?;

    let out_dir = PathBuf::from("target/sbom");
    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("failed to create {}: {e}", out_dir.display()))?;
    let out_path = out_dir.join("quantaegis-workspace.cdx.json");
    fs::write(&out_path, sbom.as_bytes())
        .map_err(|e| format!("failed to write {}: {e}", out_path.display()))?;

    // Emit deterministic THIRD_PARTY_NOTICES.txt bundled into PyPI wheels and sdists.
    let mut notices = String::with_capacity(8 * 1024);
    notices.push_str("QuantAegis - Third-Party Software Notices\n");
    notices.push_str("=========================================\n\n");
    notices.push_str(
        "QuantAegis itself is licensed under the Apache License, Version 2.0 (see LICENSE).\n",
    );
    notices.push_str(
        "Layer 1 core primitives (quantaegis-core, quantaegis-sha3, quantaegis-ml-kem,\n",
    );
    notices.push_str(
        "quantaegis-ml-dsa, quantaegis-slh-dsa) have ZERO third-party runtime dependencies.\n\n",
    );
    notices.push_str(
        "Layer 2/3 crates and compiled Python wheels incorporate the following open-source\n",
    );
    notices
        .push_str("Rust crates from crates.io (generated deterministically by `xtask sbom`):\n\n");
    for pkg in pkg_list.iter().filter(|p| !p.is_workspace) {
        let _ = writeln!(
            notices,
            "- {} {} | License: {} | https://crates.io/crates/{}/{}",
            pkg.name, pkg.version, pkg.license, pkg.name, pkg.version
        );
    }
    let notices_path = PathBuf::from("THIRD_PARTY_NOTICES.txt");
    fs::write(&notices_path, notices.as_bytes())
        .map_err(|e| format!("failed to write {}: {e}", notices_path.display()))?;

    let digest = Sha3_256::digest(sbom.as_bytes());
    let mut digest_hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(digest_hex, "{b:02x}");
    }

    let ws_count = pkg_list.iter().filter(|p| p.is_workspace).count();
    let ext_count = pkg_list.len().saturating_sub(ws_count);

    println!(
        "  [PASS] Layer 1 zero-dependency gate: {layer1_verified}/{} primitive crates have 0 external normal/build dependencies",
        LAYER1_CRATES.len()
    );
    println!("  [PASS] Pure-Rust gate: 0 forbidden OpenSSL / native TLS crates detected");
    println!(
        "  [PASS] Registry & license gate: all {} resolved crates ({ws_count} workspace + {ext_count} external from crates.io) satisfy permissive SPDX policy",
        pkg_list.len()
    );
    println!(
        "  [PASS] Generated CycloneDX 1.5 SBOM: {} ({} bytes)",
        out_path.display(),
        sbom.len()
    );
    println!("         SHA3-256: {digest_hex}");
    println!(
        "  [PASS] Generated wheel/sdist notices: {} ({ext_count} third-party crates)",
        notices_path.display()
    );
    Ok(())
}
