//! Shared reader for repository test fixtures. Keep only the current record in memory.
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::path::Path;

pub(super) fn load_blocks(rel_path: &str) -> impl Iterator<Item = BTreeMap<String, String>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel_path);
    let file = std::fs::File::open(&path)
        .unwrap_or_else(|e| panic!("failed to open {}: {e}", path.display()));
    read_blocks(BufReader::new(file))
}

pub(super) fn read_blocks(
    mut source: impl BufRead,
) -> impl Iterator<Item = BTreeMap<String, String>> {
    let mut raw = String::new();
    std::iter::from_fn(move || {
        let mut block = BTreeMap::new();
        loop {
            raw.clear();
            if source.read_line(&mut raw).expect("read vector line") == 0 {
                return (!block.is_empty()).then_some(block);
            }
            let line = raw.trim();
            if line.is_empty() {
                if !block.is_empty() {
                    return Some(block);
                }
            } else if !line.starts_with('#') {
                let (key, value) = line.split_once('=').expect("expected key=value line");
                block.insert(key.to_owned(), value.to_owned());
            }
        }
    })
}

pub(super) fn b64_decode(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    assert_eq!(bytes.len() % 4, 0, "invalid base64 length");
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let val = |c: u8| -> u8 {
        match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("invalid base64 char: {c}"),
        }
    };
    for chunk in bytes.as_chunks::<4>().0 {
        let a = val(chunk[0]);
        let b = val(chunk[1]);
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2]);
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3]);
                out.push((c << 6) | d);
            }
        }
    }
    out
}

pub(super) fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0x0F)] as char);
    }
    s
}
