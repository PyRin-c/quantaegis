//! Supply-chain verification & reproducible `CycloneDX` 1.5 SBOM generator.
//!
//! Invokes `cargo metadata --format-version 1 --locked`, verifies workspace supply-chain
//! invariants without requiring external tooling, and emits a reproducible `CycloneDX` 1.5
//! JSON SBOM at `target/sbom/quantaegis-workspace.cdx.json`.
//!
//! Enforced invariants:
//! 1. All Layer 1 primitive crates (`quantaegis-core`, `quantaegis-sha3`, `quantaegis-drbg`,
//!    `quantaegis-ml-kem`, `quantaegis-ml-dsa`, `quantaegis-slh-dsa`) and the FIPS 140-3 module
//!    core (`quantaegis-fips`) have ZERO external third-party dependencies.
//! 2. No OpenSSL / native C TLS linkage (`openssl`, `openssl-sys`) appears anywhere.
//! 3. Every external crate originates solely from `crates.io-index` (no unpinned git/unknown registries).
//! 4. Every package license satisfies the workspace permissive allow-list matching `deny.toml`.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

use quantaegis_sha3::Sha3_256;
use sha2::{Digest as _, Sha256};

const LAYER1_CRATES: &[&str] = &[
    "quantaegis-core",
    "quantaegis-sha3",
    "quantaegis-drbg",
    "quantaegis-ml-kem",
    "quantaegis-ml-dsa",
    "quantaegis-slh-dsa",
    "quantaegis-fips",
    "quantaegis-fips-cdylib",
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
enum Json<'a> {
    Null,
    Bool,
    Number,
    Str(Cow<'a, str>),
    Array(Vec<Self>),
    Object(Vec<(Cow<'a, str>, Self)>),
}

impl Json<'_> {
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
            Some(s.as_ref())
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
    input: &'a str,
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self { input, pos: 0 }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.input.as_bytes().get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.input.as_bytes().get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.input.as_bytes().get(self.pos).copied()?;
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

    fn parse_value(&mut self) -> Result<Json<'a>, String> {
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

    fn parse_string(&mut self) -> Result<Cow<'a, str>, String> {
        if self.bump() != Some(b'"') {
            return Err(format!("expected '\"' at byte {}", self.pos));
        }
        // Quotes and backslashes are ASCII, so both ends of each run are
        // UTF-8 boundaries. Only escaped strings need their own allocation.
        let mut out = String::new();
        let mut start = self.pos;
        while let Some(b) = self.bump() {
            match b {
                b'"' => {
                    let tail = &self.input[start..self.pos - 1];
                    if out.is_empty() {
                        return Ok(Cow::Borrowed(tail));
                    }
                    out.push_str(tail);
                    return Ok(Cow::Owned(out));
                }
                b'\\' => {
                    out.push_str(&self.input[start..self.pos - 1]);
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
                    start = self.pos;
                }
                _ => {}
            }
        }
        Err(String::from("unterminated JSON string"))
    }

    fn parse_number(&mut self) -> Result<Json<'a>, String> {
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
            .input
            .as_bytes()
            .get(start..self.pos)
            .ok_or_else(|| String::from("JSON number slice error"))?;
        let _ = std::str::from_utf8(slice).map_err(|_| String::from("non-UTF-8 JSON number"))?;
        Ok(Json::Number)
    }

    fn parse_array(&mut self) -> Result<Json<'a>, String> {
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

    fn parse_object(&mut self) -> Result<Json<'a>, String> {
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

fn parse_json(input: &str) -> Result<Json<'_>, String> {
    let mut parser = JsonParser::new(input);
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.input.len() {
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

/// Write quoted JSON directly into the document, copying ordinary UTF-8 in runs.
struct JsonString<'a>(&'a str);

impl std::fmt::Display for JsonString<'_> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("\"")?;
        let mut start = 0;
        for (i, byte) in self.0.bytes().enumerate() {
            if byte >= 0x20 && byte != b'"' && byte != b'\\' {
                continue;
            }
            out.write_str(&self.0[start..i])?;
            match byte {
                b'"' => out.write_str("\\\"")?,
                b'\\' => out.write_str("\\\\")?,
                b'\n' => out.write_str("\\n")?,
                b'\r' => out.write_str("\\r")?,
                b'\t' => out.write_str("\\t")?,
                _ => write!(out, "\\u{byte:04x}")?,
            }
            start = i + 1;
        }
        out.write_str(&self.0[start..])?;
        out.write_str("\"")
    }
}

fn layer_for_crate(name: &str) -> Option<&'static str> {
    match name {
        "quantaegis-core" | "quantaegis-sha3" | "quantaegis-drbg" | "quantaegis-ml-kem"
        | "quantaegis-ml-dsa" | "quantaegis-slh-dsa" => Some("layer-1-primitives"),
        "quantaegis-fips" | "quantaegis-fips-cdylib" => Some("fips-140-3-module"),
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
    manifest_dir: Option<PathBuf>,
    is_workspace: bool,
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn normalize_notice_text(raw: &str) -> String {
    // lines() consumes CRLF as one delimiter. Also accept a lone CR.
    let mut text = String::with_capacity(raw.len());
    for line in raw.lines().flat_map(|line| line.split('\r')) {
        let line = line.trim_end();
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(line);
    }
    text.truncate(text.trim_end_matches('\n').len());
    text
}

fn is_primary_notice_file(file_name: &str) -> bool {
    let upper = file_name.to_ascii_uppercase();
    upper.starts_with("LICENSE")
        || upper.starts_with("COPYING")
        || upper.starts_with("COPYRIGHT")
        || upper.starts_with("NOTICE")
}

fn collect_crate_notice_files(pkg: &PkgInfo) -> Result<Vec<(String, String)>, String> {
    let Some(ref dir) = pkg.manifest_dir else {
        return Err(format!(
            "external crate `{}@{}` is missing `manifest_path` in cargo metadata",
            pkg.name, pkg.version
        ));
    };
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read crate directory {}: {e}", dir.display()))?;
    let mut names: Vec<String> = Vec::new();
    let mut has_authors = false;
    for entry in entries {
        let entry =
            entry.map_err(|e| format!("failed to read dir entry in {}: {e}", dir.display()))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if is_primary_notice_file(fname) {
            names.push(fname.to_owned());
        } else if fname.eq_ignore_ascii_case("AUTHORS") {
            has_authors = true;
        }
    }
    if names.is_empty() && has_authors {
        names.push(String::from("AUTHORS"));
    }
    names.sort();
    if names.is_empty() {
        return Err(format!(
            "external crate `{}@{}` has no LICENSE/COPYING/COPYRIGHT/NOTICE/AUTHORS file in {}",
            pkg.name,
            pkg.version,
            dir.display()
        ));
    }

    let mut out = Vec::with_capacity(names.len());
    for fname in names {
        let raw = fs::read_to_string(dir.join(&fname)).map_err(|e| {
            format!(
                "failed to read notice file {} for `{}@{}`: {e}",
                fname, pkg.name, pkg.version
            )
        })?;
        let norm = normalize_notice_text(&raw);
        if !norm.is_empty() {
            out.push((fname, norm));
        }
    }
    if out.is_empty() {
        return Err(format!(
            "all notice files for `{}@{}` were empty",
            pkg.name, pkg.version
        ));
    }
    Ok(out)
}

fn build_third_party_notices(pkg_list: &[PkgInfo]) -> Result<(String, usize, usize), String> {
    let mut external: Vec<&PkgInfo> = pkg_list.iter().filter(|p| !p.is_workspace).collect();
    external.sort_by(|a, b| a.name.cmp(&b.name).then(a.version.cmp(&b.version)));

    // Deduplicate identical verbatim license/copyright texts across crates by SHA3-256 hash.
    let mut by_hash: BTreeMap<[u8; 32], (String, Vec<String>)> = BTreeMap::new();
    for pkg in &external {
        for (fname, norm) in collect_crate_notice_files(pkg)? {
            let hash = Sha3_256::digest(norm.as_bytes());
            let owner = format!("{} {} ({fname})", pkg.name, pkg.version);
            by_hash
                .entry(hash)
                .or_insert_with(|| (norm, Vec::new()))
                .1
                .push(owner);
        }
    }

    // Order deduplicated sections deterministically by their first sorted owner label.
    let mut sections: Vec<(String, Vec<String>)> = by_hash
        .into_values()
        .map(|(text, mut owners)| {
            owners.sort();
            owners.dedup();
            (text, owners)
        })
        .collect();
    sections.sort_by(|a, b| a.1.cmp(&b.1));

    let mut notices = String::with_capacity(192 * 1024);
    notices.push_str("QuantAegis - Third-Party Software Notices\n");
    notices.push_str("=========================================\n\n");
    notices.push_str(
        "QuantAegis itself is licensed under the Apache License, Version 2.0 (see LICENSE).\n",
    );
    notices
        .push_str("Layer 1 core primitives (quantaegis-core, quantaegis-sha3, quantaegis-drbg,\n");
    notices.push_str(
        "quantaegis-ml-kem, quantaegis-ml-dsa, quantaegis-slh-dsa) and FIPS module crates\n",
    );
    notices.push_str(
        "(quantaegis-fips, quantaegis-fips-cdylib) have ZERO third-party runtime dependencies.\n\n",
    );
    notices.push_str(
        "Layer 2/3 crates and compiled Python wheels incorporate the following open-source\n",
    );
    notices
        .push_str("Rust crates from crates.io (generated deterministically by `xtask sbom`):\n\n");
    for pkg in &external {
        let _ = writeln!(
            notices,
            "- {} {} | License: {} | https://crates.io/crates/{}/{}",
            pkg.name, pkg.version, pkg.license, pkg.name, pkg.version
        );
    }

    notices.push_str(
        "\n================================================================================\n",
    );
    notices.push_str(
        "Full Third-Party Copyright Notices and License Texts (Verbatim, Deduplicated)\n",
    );
    notices.push_str(
        "================================================================================\n",
    );

    let section_count = sections.len();
    for (idx, (text, owners)) in sections.iter().enumerate() {
        let _ = writeln!(
            notices,
            "\n--------------------------------------------------------------------------------\nNotice {} of {} — Applies to:\n",
            idx + 1,
            section_count
        );
        for owner in owners {
            let _ = writeln!(notices, "  * {owner}");
        }
        notices.push_str(
            "--------------------------------------------------------------------------------\n\n",
        );
        notices.push_str(text);
        notices.push('\n');
    }

    Ok((notices, external.len(), section_count))
}

struct ReleaseArtifact {
    file_name: String,
    name: &'static str,
    crate_name: &'static str,
    version: String,
    purl: String,
    sha256: String,
    sha3_256: String,
    size_bytes: u64,
}

impl ReleaseArtifact {
    fn dependency_edge(&self, workspace_version: &str) -> (String, Vec<String>) {
        let crate_name = self.crate_name;
        (
            self.purl.clone(),
            vec![format!("pkg:cargo/{crate_name}@{workspace_version}")],
        )
    }
}

fn release_artifact_identity(
    file_name: &str,
    workspace_version: &str,
) -> Result<(&'static str, &'static str, String, String), String> {
    let (name, crate_name, package, version) = if file_name.starts_with("quantaegis-wasm-") {
        if file_name != format!("quantaegis-wasm-{workspace_version}.tgz") {
            return Err(format!("unexpected npm artifact filename: {file_name}"));
        }
        (
            "@quantaegis/wasm",
            "quantaegis-wasm",
            "pkg:npm/%40quantaegis/wasm",
            workspace_version.to_owned(),
        )
    } else if file_name.starts_with("quantaegis-ffi-") {
        let target = file_name.strip_prefix(&format!("quantaegis-ffi-{workspace_version}-"));
        if !matches!(
            target,
            Some(
                "x86_64-unknown-linux-gnu.tar.gz"
                    | "aarch64-apple-darwin.tar.gz"
                    | "x86_64-pc-windows-msvc.zip"
            )
        ) {
            return Err(format!("unexpected C ABI artifact filename: {file_name}"));
        }
        (
            "quantaegis-ffi",
            "quantaegis-ffi",
            "pkg:generic/quantaegis-ffi",
            workspace_version.to_owned(),
        )
    } else if Path::new(file_name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("whl"))
        || file_name.ends_with(".tar.gz")
    {
        (
            "quantaegis",
            "quantaegis-python",
            "pkg:pypi/quantaegis",
            infer_pypi_version(file_name, workspace_version),
        )
    } else {
        return Err(format!("unrecognized release artifact: {file_name}"));
    };
    let purl = format!("{package}@{version}?file_name={file_name}");
    Ok((name, crate_name, version, purl))
}

fn infer_pypi_version(file_name: &str, fallback: &str) -> String {
    file_name
        .strip_prefix("quantaegis-")
        .and_then(|tail| tail.split('-').next())
        .map_or(fallback, |v| v.trim_end_matches(".tar.gz"))
        .to_owned()
}

fn write_components_and_deps(
    sbom: &mut String,
    pkg_list: &[PkgInfo],
    dep_edges: &BTreeMap<String, Vec<String>>,
    extra_components: &[ReleaseArtifact],
    extra_dep_edges: &[(String, Vec<String>)],
) {
    sbom.push_str("  \"components\": [\n");
    let total_components = extra_components.len() + pkg_list.len();
    let mut emitted = 0usize;

    for art in extra_components {
        emitted += 1;
        sbom.push_str("    {\n");
        sbom.push_str("      \"type\": \"library\",\n");
        let _ = writeln!(sbom, "      \"bom-ref\": {},", JsonString(&art.purl));
        let _ = writeln!(sbom, "      \"name\": {},", JsonString(art.name));
        let _ = writeln!(sbom, "      \"version\": {},", JsonString(&art.version));
        let _ = writeln!(sbom, "      \"purl\": {},", JsonString(&art.purl));
        sbom.push_str("      \"hashes\": [\n");
        let _ = writeln!(
            sbom,
            "        {{ \"alg\": \"SHA-256\", \"content\": {} }},",
            JsonString(&art.sha256)
        );
        let _ = writeln!(
            sbom,
            "        {{ \"alg\": \"SHA3-256\", \"content\": {} }}",
            JsonString(&art.sha3_256)
        );
        sbom.push_str("      ],\n");
        sbom.push_str("      \"properties\": [\n");
        let _ = writeln!(
            sbom,
            "        {{ \"name\": \"quantaegis:artifact_file\", \"value\": {} }},",
            JsonString(&art.file_name)
        );
        let _ = writeln!(
            sbom,
            "        {{ \"name\": \"quantaegis:artifact_bytes\", \"value\": \"{}\" }}",
            art.size_bytes
        );
        sbom.push_str("      ],\n");
        sbom.push_str("      \"licenses\": [{ \"expression\": \"Apache-2.0\" }]\n");
        if emitted < total_components {
            sbom.push_str("    },\n");
        } else {
            sbom.push_str("    }\n");
        }
    }

    for pkg in pkg_list {
        emitted += 1;
        sbom.push_str("    {\n");
        sbom.push_str("      \"type\": \"library\",\n");
        let _ = writeln!(sbom, "      \"bom-ref\": {},", JsonString(&pkg.bom_ref));
        let _ = writeln!(sbom, "      \"name\": {},", JsonString(&pkg.name));
        let _ = writeln!(sbom, "      \"version\": {},", JsonString(&pkg.version));
        let _ = writeln!(sbom, "      \"purl\": {},", JsonString(&pkg.bom_ref));
        if let Some(ref desc) = pkg.description {
            let _ = writeln!(sbom, "      \"description\": {},", JsonString(desc));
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
                JsonString(src)
            );
        }
        let _ = writeln!(
            sbom,
            "      \"licenses\": [{{ \"expression\": {} }}]",
            JsonString(&pkg.license)
        );
        if emitted < total_components {
            sbom.push_str("    },\n");
        } else {
            sbom.push_str("    }\n");
        }
    }
    sbom.push_str("  ],\n");

    // Dependencies array
    sbom.push_str("  \"dependencies\": [\n");
    let total_edges = extra_dep_edges.len() + dep_edges.len();
    let mut edge_idx = 0usize;
    for (src, targets) in extra_dep_edges {
        edge_idx += 1;
        write_dep_edge(sbom, src, targets, edge_idx < total_edges);
    }
    for (src, targets) in dep_edges {
        edge_idx += 1;
        write_dep_edge(sbom, src, targets, edge_idx < total_edges);
    }
    sbom.push_str("  ]\n");
}

fn write_dep_edge(sbom: &mut String, src: &str, targets: &[String], has_more: bool) {
    sbom.push_str("    {\n");
    let _ = writeln!(sbom, "      \"ref\": {},", JsonString(src));
    if targets.is_empty() {
        sbom.push_str("      \"dependsOn\": []\n");
    } else {
        sbom.push_str("      \"dependsOn\": [\n");
        for (t_idx, tgt) in targets.iter().enumerate() {
            let comma = if t_idx + 1 < targets.len() { "," } else { "" };
            let _ = writeln!(sbom, "        {}{comma}", JsonString(tgt));
        }
        sbom.push_str("      ]\n");
    }
    if has_more {
        sbom.push_str("    },\n");
    } else {
        sbom.push_str("    }\n");
    }
}

fn artifact_hashes(mut reader: impl Read, buffer: &mut [u8]) -> io::Result<(String, String, u64)> {
    let mut sha256 = Sha256::new();
    let mut sha3 = Sha3_256::new();
    let mut size = 0u64;
    loop {
        let n = match reader.read(buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        sha256.update(&buffer[..n]);
        sha3.update(&buffer[..n]);
        size += n as u64;
    }
    Ok((
        hex_lower(&sha256.finalize()),
        hex_lower(&sha3.finalize()),
        size,
    ))
}

#[allow(clippy::too_many_lines)]
fn emit_release_artifact_sboms(
    release_dir: &Path,
    release_out: &Path,
    tool_version: &str,
    workspace_version: &str,
    pkg_list: &[PkgInfo],
    dep_edges: &BTreeMap<String, Vec<String>>,
) -> Result<(), String> {
    let entries = fs::read_dir(release_dir)
        .map_err(|e| format!("failed to read release dir {}: {e}", release_dir.display()))?;
    let mut file_paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry
            .map_err(|e| format!("failed to read dir entry in {}: {e}", release_dir.display()))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.ends_with(".tar.gz")
            || path.extension().is_some_and(|ext| {
                ["whl", "tgz", "zip"]
                    .iter()
                    .any(|kind| ext.eq_ignore_ascii_case(kind))
            })
        {
            file_paths.push(path);
        }
    }
    file_paths.sort();
    if file_paths.is_empty() {
        return Err(format!(
            "no release artifacts found in {}",
            release_dir.display()
        ));
    }

    let mut artifacts: Vec<ReleaseArtifact> = Vec::with_capacity(file_paths.len());
    let mut buffer = vec![0; 64 * 1024];
    for path in &file_paths {
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("non-UTF-8 artifact filename: {}", path.display()))?
            .to_owned();
        let (sha256, sha3_256, size_bytes) = fs::File::open(path)
            .and_then(|file| artifact_hashes(file, &mut buffer))
            .map_err(|e| format!("failed to read artifact {}: {e}", path.display()))?;
        let (name, crate_name, version, purl) =
            release_artifact_identity(&file_name, workspace_version)?;
        artifacts.push(ReleaseArtifact {
            file_name,
            name,
            crate_name,
            version,
            purl,
            sha256,
            sha3_256,
            size_bytes,
        });
    }

    drop(buffer);
    fs::create_dir_all(release_out)
        .map_err(|e| format!("failed to create {}: {e}", release_out.display()))?;
    let per_artifact_dir = release_out.join("artifacts");
    fs::create_dir_all(&per_artifact_dir)
        .map_err(|e| format!("failed to create {}: {e}", per_artifact_dir.display()))?;

    // 1. Emit per-artifact CycloneDX 1.5 SBOM (<filename>.cdx.json)
    let mut doc = String::with_capacity(36 * 1024);
    for art in &artifacts {
        doc.clear();
        doc.push_str("{\n");
        doc.push_str("  \"bomFormat\": \"CycloneDX\",\n");
        doc.push_str("  \"specVersion\": \"1.5\",\n");
        doc.push_str("  \"version\": 1,\n");
        doc.push_str("  \"metadata\": {\n");
        doc.push_str("    \"tools\": {\n");
        doc.push_str("      \"components\": [\n");
        doc.push_str("        {\n");
        doc.push_str("          \"type\": \"application\",\n");
        doc.push_str("          \"name\": \"quantaegis-xtask-sbom\",\n");
        let _ = writeln!(doc, "          \"version\": {}", JsonString(tool_version));
        doc.push_str("        }\n");
        doc.push_str("      ]\n");
        doc.push_str("    },\n");
        doc.push_str("    \"component\": {\n");
        doc.push_str("      \"type\": \"library\",\n");
        let _ = writeln!(doc, "      \"bom-ref\": {},", JsonString(&art.purl));
        let _ = writeln!(doc, "      \"name\": {},", JsonString(art.name));
        let _ = writeln!(doc, "      \"version\": {},", JsonString(&art.version));
        let _ = writeln!(doc, "      \"purl\": {},", JsonString(&art.purl));
        doc.push_str("      \"hashes\": [\n");
        let _ = writeln!(
            doc,
            "        {{ \"alg\": \"SHA-256\", \"content\": {} }},",
            JsonString(&art.sha256)
        );
        let _ = writeln!(
            doc,
            "        {{ \"alg\": \"SHA3-256\", \"content\": {} }}",
            JsonString(&art.sha3_256)
        );
        doc.push_str("      ],\n");
        doc.push_str("      \"properties\": [\n");
        let _ = writeln!(
            doc,
            "        {{ \"name\": \"quantaegis:artifact_file\", \"value\": {} }},",
            JsonString(&art.file_name)
        );
        let _ = writeln!(
            doc,
            "        {{ \"name\": \"quantaegis:artifact_bytes\", \"value\": \"{}\" }}",
            art.size_bytes
        );
        doc.push_str("      ],\n");
        doc.push_str("      \"licenses\": [{ \"expression\": \"Apache-2.0\" }]\n");
        doc.push_str("    }\n");
        doc.push_str("  },\n");
        let extra_edges = [art.dependency_edge(workspace_version)];
        write_components_and_deps(&mut doc, pkg_list, dep_edges, &[], &extra_edges);
        doc.push_str("}\n");

        let _ = parse_json(&doc).map_err(|e| {
            format!(
                "generated per-artifact SBOM for {} failed self-parse: {e}",
                art.file_name
            )
        })?;
        let out_file = per_artifact_dir.join(format!("{}.cdx.json", art.file_name));
        fs::write(&out_file, doc.as_bytes())
            .map_err(|e| format!("failed to write {}: {e}", out_file.display()))?;
    }

    // 2. Emit consolidated release-artifacts CycloneDX 1.5 SBOM
    let mut bundle = doc;
    bundle.clear();
    bundle.push_str("{\n");
    bundle.push_str("  \"bomFormat\": \"CycloneDX\",\n");
    bundle.push_str("  \"specVersion\": \"1.5\",\n");
    bundle.push_str("  \"version\": 1,\n");
    bundle.push_str("  \"metadata\": {\n");
    bundle.push_str("    \"tools\": {\n");
    bundle.push_str("      \"components\": [\n");
    bundle.push_str("        {\n");
    bundle.push_str("          \"type\": \"application\",\n");
    bundle.push_str("          \"name\": \"quantaegis-xtask-sbom\",\n");
    let _ = writeln!(
        bundle,
        "          \"version\": {}",
        JsonString(tool_version)
    );
    bundle.push_str("        }\n");
    bundle.push_str("      ]\n");
    bundle.push_str("    },\n");
    bundle.push_str("    \"component\": {\n");
    bundle.push_str("      \"type\": \"library\",\n");
    let _ = writeln!(
        bundle,
        "      \"bom-ref\": {},",
        JsonString(&format!(
            "pkg:generic/quantaegis-release@{workspace_version}"
        ))
    );
    bundle.push_str("      \"name\": \"quantaegis-release\",\n");
    let _ = writeln!(
        bundle,
        "      \"version\": {},",
        JsonString(workspace_version)
    );
    bundle.push_str("      \"licenses\": [{ \"expression\": \"Apache-2.0\" }]\n");
    bundle.push_str("    }\n");
    bundle.push_str("  },\n");
    let extra_edges: Vec<(String, Vec<String>)> = artifacts
        .iter()
        .map(|a| a.dependency_edge(workspace_version))
        .collect();
    write_components_and_deps(&mut bundle, pkg_list, dep_edges, &artifacts, &extra_edges);
    bundle.push_str("}\n");

    let _ = parse_json(&bundle)
        .map_err(|e| format!("generated consolidated release SBOM failed self-parse: {e}"))?;
    let bundle_path = release_out.join("quantaegis-release-artifacts.cdx.json");
    fs::write(&bundle_path, bundle.as_bytes())
        .map_err(|e| format!("failed to write {}: {e}", bundle_path.display()))?;

    // 3. Emit SHA256SUMS.txt and SHA3-256SUMS.txt
    let mut sha256_sums = String::new();
    let mut sha3_sums = String::new();
    for art in &artifacts {
        let _ = writeln!(sha256_sums, "{}  {}", art.sha256, art.file_name);
        let _ = writeln!(sha3_sums, "{}  {}", art.sha3_256, art.file_name);
    }
    fs::write(release_out.join("SHA256SUMS.txt"), sha256_sums.as_bytes())
        .map_err(|e| format!("failed to write SHA256SUMS.txt: {e}"))?;
    fs::write(release_out.join("SHA3-256SUMS.txt"), sha3_sums.as_bytes())
        .map_err(|e| format!("failed to write SHA3-256SUMS.txt: {e}"))?;

    println!(
        "  [PASS] Generated per-artifact CycloneDX 1.5 SBOMs ({} artifacts) + SHA256SUMS.txt + SHA3-256SUMS.txt in {}",
        artifacts.len(),
        release_out.display()
    );
    Ok(())
}

/// Returns the map of `workspace_member_name -> (version, canonical_manifest_dir)` derived
/// strictly from Cargo's `workspace_members` package IDs (`cargo metadata --format-version 1 --locked`).
pub(crate) fn workspace_member_specs() -> Result<BTreeMap<String, (String, PathBuf)>, String> {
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
    let workspace_members: BTreeSet<&str> = meta
        .get("workspace_members")
        .and_then(Json::as_array)
        .ok_or_else(|| String::from("missing `workspace_members` in cargo metadata"))?
        .iter()
        .filter_map(Json::as_str)
        .collect();
    let packages = meta
        .get("packages")
        .and_then(Json::as_array)
        .ok_or_else(|| String::from("missing `packages` in cargo metadata"))?;

    let mut out = BTreeMap::new();
    for pkg in packages {
        let Some(id) = pkg.get("id").and_then(Json::as_str) else {
            continue;
        };
        if !workspace_members.contains(id) {
            continue;
        }
        let name = pkg
            .get("name")
            .and_then(Json::as_str)
            .ok_or_else(|| String::from("workspace package missing `name`"))?;
        let version = pkg
            .get("version")
            .and_then(Json::as_str)
            .ok_or_else(|| String::from("workspace package missing `version`"))?;
        let manifest_path = pkg
            .get("manifest_path")
            .and_then(Json::as_str)
            .ok_or_else(|| String::from("workspace package missing `manifest_path`"))?;
        let dir = Path::new(manifest_path)
            .parent()
            .ok_or_else(|| format!("invalid manifest_path `{manifest_path}`"))?;
        let canon = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        out.insert(name.to_owned(), (version.to_owned(), canon));
    }
    Ok(out)
}

#[allow(clippy::too_many_lines)]
pub(crate) fn run(release_dir: Option<&str>, release_out: Option<&str>) -> Result<(), String> {
    println!("=== [Supply Chain] Verification & CycloneDX 1.5 SBOM ===");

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

    let workspace_members: BTreeSet<&str> = meta
        .get("workspace_members")
        .and_then(Json::as_array)
        .ok_or_else(|| String::from("missing `workspace_members` in cargo metadata"))?
        .iter()
        .filter_map(Json::as_str)
        .collect();

    let packages = meta
        .get("packages")
        .and_then(Json::as_array)
        .ok_or_else(|| String::from("missing `packages` in cargo metadata"))?;

    let mut pkg_list: Vec<PkgInfo> = Vec::with_capacity(packages.len());
    // Indices are valid until the component list is sorted below.
    let mut indices = BTreeMap::new();
    let mut name_to_ws_id = BTreeMap::new();

    for pkg in packages {
        let id = pkg
            .get("id")
            .and_then(Json::as_str)
            .ok_or_else(|| String::from("package missing `id`"))?;
        let name = pkg
            .get("name")
            .and_then(Json::as_str)
            .ok_or_else(|| String::from("package missing `name`"))?;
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
        let manifest_dir = pkg
            .get("manifest_path")
            .and_then(Json::as_str)
            .and_then(|p| Path::new(p).parent())
            .map(Path::to_path_buf);
        let is_workspace = workspace_members.contains(id);

        // Policy Rule 2: Forbid OpenSSL / native TLS linkage anywhere.
        if FORBIDDEN_CRATES.contains(&name) {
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

        let bom_ref = format!("pkg:cargo/{name}@{version}");
        indices.insert(id, pkg_list.len());
        if is_workspace {
            name_to_ws_id.insert(name, id);
        }
        pkg_list.push(PkgInfo {
            bom_ref,
            name: name.to_owned(),
            version,
            license,
            source,
            description,
            manifest_dir,
            is_workspace,
        });
    }

    // Membership comes strictly from Cargo's workspace IDs, including for path dependencies.
    let by_id = |id: &str| indices.get(id).map(|&index| &pkg_list[index]);

    // Extract normal + build dependency edges by resolved package ID from `resolve.nodes`.
    let mut dep_edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut normal_build_edges: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    if let Some(nodes) = meta
        .get("resolve")
        .and_then(|r| r.get("nodes"))
        .and_then(Json::as_array)
    {
        for node in nodes {
            if let Some(id) = node.get("id").and_then(Json::as_str) {
                if let Some(pkg) = by_id(id) {
                    let mut targets: Vec<String> = node
                        .get("dependencies")
                        .and_then(Json::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|d| d.as_str().and_then(by_id))
                                .map(|target| target.bom_ref.clone())
                                .collect()
                        })
                        .unwrap_or_default();
                    targets.sort();
                    targets.dedup();
                    dep_edges.insert(pkg.bom_ref.clone(), targets);
                }

                let nb_targets: Vec<&str> = node
                    .get("deps")
                    .and_then(Json::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|d| {
                                let pkg_id = d.get("pkg").and_then(Json::as_str)?;
                                let is_nb = d.get("dep_kinds").and_then(Json::as_array).is_none_or(
                                    |kinds| {
                                        kinds.is_empty()
                                            || kinds.iter().any(|k| {
                                                let kind = k.get("kind").and_then(|v| {
                                                    if v.is_null() { None } else { v.as_str() }
                                                });
                                                kind.is_none() || kind == Some("build")
                                            })
                                    },
                                );
                                is_nb.then_some(pkg_id)
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                normal_build_edges.insert(id, nb_targets);
            }
        }
    }

    // Policy Rule 1: Layer 1 primitives & `quantaegis-fips` must have ZERO external normal/build
    // dependencies (both directly AND transitively), and `quantaegis-fips` must NEVER resolve any
    // `hazmat` feature across its normal/build closure under no-default, default, or all-features.
    let mut layer1_verified = 0usize;
    for &root_name in LAYER1_CRATES {
        let root_id = *name_to_ws_id.get(root_name).ok_or_else(|| {
            format!("missing Layer 1 / FIPS crate `{root_name}` in cargo metadata")
        })?;
        layer1_verified += 1;

        let mut visited: BTreeSet<&str> = BTreeSet::new();
        let mut stack = vec![root_id];
        while let Some(cur_id) = stack.pop() {
            if !visited.insert(cur_id) {
                continue;
            }
            let current = by_id(cur_id);
            if !current.is_some_and(|pkg| pkg.is_workspace) {
                let dep_name = current.map_or(cur_id, |pkg| pkg.name.as_str());
                return Err(format!(
                    "Layer 1 / FIPS crate `{root_name}` transitively depends on forbidden external crate `{dep_name}`"
                ));
            }
            if let Some(nexts) = normal_build_edges.get(cur_id) {
                for &next_id in nexts {
                    if !visited.contains(next_id) {
                        stack.push(next_id);
                    }
                }
            }
        }
    }
    if layer1_verified != LAYER1_CRATES.len() {
        return Err(format!(
            "expected {} Layer 1 crates, found {layer1_verified}",
            LAYER1_CRATES.len()
        ));
    }
    // Only the owned component list and edges are needed for the output.
    drop(normal_build_edges);
    drop(indices);
    drop(name_to_ws_id);
    drop(workspace_members);
    drop(meta);
    drop(raw_json);
    verify_fips_resolved_no_hazmat()?;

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
    let _ = writeln!(sbom, "          \"version\": {}", JsonString(tool_version));
    sbom.push_str("        }\n");
    sbom.push_str("      ]\n");
    sbom.push_str("    },\n");
    sbom.push_str("    \"component\": {\n");
    sbom.push_str("      \"type\": \"library\",\n");
    let _ = writeln!(
        sbom,
        "      \"bom-ref\": {},",
        JsonString(&format!(
            "pkg:cargo/quantaegis-workspace@{workspace_version}"
        ))
    );
    sbom.push_str("      \"name\": \"quantaegis-workspace\",\n");
    let _ = writeln!(
        sbom,
        "      \"version\": {},",
        JsonString(workspace_version)
    );
    sbom.push_str("      \"licenses\": [{ \"expression\": \"Apache-2.0\" }]\n");
    sbom.push_str("    }\n");
    sbom.push_str("  },\n");

    write_components_and_deps(&mut sbom, &pkg_list, &dep_edges, &[], &[]);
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

    // Emit deterministic THIRD_PARTY_NOTICES.txt with verbatim copyright & license texts.
    let (notices, ext_notice_count, unique_notice_sections) = build_third_party_notices(&pkg_list)?;
    let notices_path = PathBuf::from("THIRD_PARTY_NOTICES.txt");
    fs::write(&notices_path, notices.as_bytes())
        .map_err(|e| format!("failed to write {}: {e}", notices_path.display()))?;

    let digest_hex = hex_lower(&Sha3_256::digest(sbom.as_bytes()));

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
        "  [PASS] Generated wheel/sdist notices: {} ({ext_notice_count} third-party crates, {unique_notice_sections} verbatim license/copyright sections, {} bytes)",
        notices_path.display(),
        notices.len()
    );

    drop(notices);
    drop(sbom);
    if let Some(rel_dir) = release_dir {
        let out_root = release_out.map_or_else(|| out_dir.clone(), PathBuf::from);
        emit_release_artifact_sboms(
            Path::new(rel_dir),
            &out_root,
            tool_version,
            workspace_version,
            &pkg_list,
            &dep_edges,
        )?;
    }

    Ok(())
}

/// Checks a `cargo tree -f "{p} [{f}]"` output for any resolved `hazmat` feature across
/// `pkg_name`'s normal/build dependency graph.
fn check_tree_output_no_hazmat(
    tree_output: &str,
    pkg_name: &str,
    profile: &str,
) -> Result<(), String> {
    let mut saw_root = false;
    let root_prefix = format!("{pkg_name} ");
    for raw_line in tree_output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.contains(&root_prefix) {
            saw_root = true;
        }
        let open = line.rfind('[').ok_or_else(|| {
            format!("unexpected cargo tree line without feature brackets ({pkg_name} {profile}): `{line}`")
        })?;
        let close = line[open..].find(']').ok_or_else(|| {
            format!(
                "unexpected cargo tree line with unclosed feature bracket ({pkg_name} {profile}): `{line}`"
            )
        })? + open;
        let feats = &line[open + 1..close];
        if feats.split(',').map(str::trim).any(|feat| feat == "hazmat") {
            return Err(format!(
                "`{pkg_name}` resolved forbidden `hazmat` feature under `{profile}`: `{line}`"
            ));
        }
    }
    if !saw_root {
        return Err(format!(
            "`cargo tree` output for `{pkg_name}` ({profile}) did not contain `{pkg_name}`"
        ));
    }
    Ok(())
}

/// Invokes Cargo's own feature resolver scoped strictly to `quantaegis-fips` and
/// `quantaegis-fips-cdylib`'s normal/build graphs (under `--no-default-features`, default
/// features, and `--all-features`) so default features, forwarded `dep/hazmat` features, or
/// transitive feature unification cannot enable `hazmat`.
fn verify_fips_resolved_no_hazmat() -> Result<(), String> {
    let profiles: &[(&str, &[&str])] = &[
        ("no-default-features", &["--no-default-features"]),
        ("default-features", &[]),
        ("all-features", &["--all-features"]),
    ];
    for &pkg_name in &["quantaegis-fips", "quantaegis-fips-cdylib"] {
        for &(label, extra_args) in profiles {
            let mut cmd = Command::new("cargo");
            cmd.args([
                "tree",
                "--color",
                "never",
                "--locked",
                "-p",
                pkg_name,
                "-e",
                "normal,build",
                "--target",
                "all",
                "--prefix",
                "none",
                "-f",
                "{p} [{f}]",
            ]);
            cmd.args(extra_args);
            let output = cmd
                .output()
                .map_err(|e| format!("failed to run `cargo tree` ({pkg_name} {label}): {e}"))?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(format!(
                    "`cargo tree` ({pkg_name} {label}) failed: {stderr}"
                ));
            }
            let stdout = String::from_utf8(output.stdout).map_err(|e| {
                format!("`cargo tree` ({pkg_name} {label}) produced non-UTF-8 output: {e}")
            })?;
            check_tree_output_no_hazmat(&stdout, pkg_name, label)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        Cow, Json, JsonString, Read, artifact_hashes, check_tree_output_no_hazmat, io,
        normalize_notice_text, parse_json, release_artifact_identity,
    };

    #[test]
    fn json_strings_borrow_plain_utf8_and_round_trip_escapes() -> Result<(), String> {
        assert!(matches!(
            parse_json(r#""文字""#)?,
            Json::Str(Cow::Borrowed("文字"))
        ));
        let value = "茶😀\\\"\n\t\r\u{1}尾";
        let quoted = JsonString(value).to_string();
        assert_eq!(quoted, r#""茶😀\\\"\n\t\r\u0001尾""#);
        assert!(matches!(parse_json(&quoted)?, Json::Str(Cow::Owned(s)) if s == value));
        assert_eq!(
            parse_json(r#""茶\ud83d\ude00尾""#)?.as_str(),
            Some("茶😀尾")
        );
        for invalid in [
            r#""\ud800""#,
            r#""\ud800\u0041""#,
            r#""\udc00""#,
            r#""漢\q""#,
        ] {
            assert!(parse_json(invalid).is_err());
        }
        Ok(())
    }

    #[test]
    fn notice_line_endings_and_internal_blanks() {
        assert_eq!(
            normalize_notice_text("\r\n \r  A \r\n\rB\t\n\n"),
            "  A\n\nB"
        );
        assert_eq!(normalize_notice_text(" \t\r\n\r"), "");
        assert_eq!(normalize_notice_text("A\r\r\nB"), "A\n\nB");
    }

    #[test]
    fn artifact_reads_handle_boundaries_interrupts_and_errors() -> io::Result<()> {
        struct Reader(io::ErrorKind);
        impl Read for Reader {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                let kind = std::mem::replace(&mut self.0, io::ErrorKind::Other);
                Err(kind.into())
            }
        }
        for size in [0, 1, 65535, 65536, 65537] {
            let input = vec![0xAB; size];
            let mut buffer = vec![0; 65536];
            let result = artifact_hashes(&input[..], &mut buffer)?;
            assert_eq!(result.2, size as u64);
            assert_eq!(result, artifact_hashes(&input[..], &mut [0; 67])?);
        }
        let mut reader = Reader(io::ErrorKind::Interrupted);
        let result = artifact_hashes(&mut reader, &mut [0; 8]);
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::Other));
        Ok(())
    }

    #[test]
    fn fips_resolved_feature_check_accepts_clean_graph_and_rejects_hazmat() {
        let clean = "\
quantaegis-fips v0.1.0-alpha.0 (/ws/crates/quantaegis-fips) [default,std]
quantaegis-ml-kem v0.1.0-alpha.0 (/ws/crates/quantaegis-ml-kem) [std]
quantaegis-ml-dsa v0.1.0-alpha.0 (/ws/crates/quantaegis-ml-dsa) [std] (*)
";
        assert!(check_tree_output_no_hazmat(clean, "quantaegis-fips", "all-features").is_ok());

        let leaked_default = "\
quantaegis-fips v0.1.0-alpha.0 (/ws/crates/quantaegis-fips) [default]
quantaegis-ml-kem v0.1.0-alpha.0 (/ws/crates/quantaegis-ml-kem) [default,hazmat]
";
        assert!(
            check_tree_output_no_hazmat(leaked_default, "quantaegis-fips", "default-features")
                .is_err()
        );

        let leaked_forwarded = "\
quantaegis-fips-cdylib v0.1.0-alpha.0 (/ws/crates/quantaegis-fips-cdylib) [dev-os-getrandom]
quantaegis-slh-dsa v0.1.0-alpha.0 (/ws/crates/quantaegis-slh-dsa) [hazmat,std] (*)
";
        assert!(
            check_tree_output_no_hazmat(leaked_forwarded, "quantaegis-fips-cdylib", "all-features")
                .is_err()
        );
    }

    #[test]
    fn release_artifact_identity_maps_pypi_npm_and_c_abi_distributions() {
        assert_eq!(
            release_artifact_identity("quantaegis-wasm-0.1.1.tgz", "0.1.1"),
            Ok((
                "@quantaegis/wasm",
                "quantaegis-wasm",
                String::from("0.1.1"),
                String::from(
                    "pkg:npm/%40quantaegis/wasm@0.1.1?file_name=quantaegis-wasm-0.1.1.tgz"
                ),
            ))
        );

        for file_name in [
            "quantaegis-ffi-0.1.1-x86_64-unknown-linux-gnu.tar.gz",
            "quantaegis-ffi-0.1.1-aarch64-apple-darwin.tar.gz",
            "quantaegis-ffi-0.1.1-x86_64-pc-windows-msvc.zip",
        ] {
            assert_eq!(
                release_artifact_identity(file_name, "0.1.1"),
                Ok((
                    "quantaegis-ffi",
                    "quantaegis-ffi",
                    String::from("0.1.1"),
                    format!("pkg:generic/quantaegis-ffi@0.1.1?file_name={file_name}"),
                ))
            );
        }

        assert_eq!(
            release_artifact_identity(
                "quantaegis-0.1.1-cp310-abi3-manylinux_2_17_x86_64.whl",
                "0.1.1",
            ),
            Ok((
                "quantaegis",
                "quantaegis-python",
                String::from("0.1.1"),
                String::from(
                    "pkg:pypi/quantaegis@0.1.1?file_name=quantaegis-0.1.1-cp310-abi3-manylinux_2_17_x86_64.whl",
                ),
            ))
        );
        assert_eq!(
            release_artifact_identity("quantaegis-0.1.1.tar.gz", "0.1.1"),
            Ok((
                "quantaegis",
                "quantaegis-python",
                String::from("0.1.1"),
                String::from("pkg:pypi/quantaegis@0.1.1?file_name=quantaegis-0.1.1.tar.gz"),
            ))
        );

        assert!(release_artifact_identity("quantaegis-wasm-0.1.0.tgz", "0.1.1").is_err());
        assert!(
            release_artifact_identity(
                "quantaegis-ffi-0.1.1-aarch64-unknown-linux-gnu.tar.gz",
                "0.1.1",
            )
            .is_err()
        );
        assert!(release_artifact_identity("unexpected-0.1.1.zip", "0.1.1").is_err());
    }
}
