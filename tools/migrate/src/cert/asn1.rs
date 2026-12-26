//! Strict, bounded ASN.1 DER TLV parser (no `unsafe`, no panics, canonical DER checks).

use crate::error::{MigrateError, Result};
use std::fmt::Write as _;

/// Maximum nesting depth permitted during DER traversal.
pub const MAX_DER_DEPTH: usize = 32;

/// ASN.1 universal tags used in X.509 v3 and SPKI structures.
pub mod tag {
    pub const BOOLEAN: u8 = 0x01;
    pub const INTEGER: u8 = 0x02;
    pub const BIT_STRING: u8 = 0x03;
    pub const OCTET_STRING: u8 = 0x04;
    pub const NULL: u8 = 0x05;
    pub const OID: u8 = 0x06;
    pub const UTF8_STRING: u8 = 0x0C;
    pub const PRINTABLE_STRING: u8 = 0x13;
    pub const TELETEX_STRING: u8 = 0x14;
    pub const IA5_STRING: u8 = 0x16;
    pub const UTC_TIME: u8 = 0x17;
    pub const GENERALIZED_TIME: u8 = 0x18;
    pub const BMP_STRING: u8 = 0x1E;
    pub const SEQUENCE: u8 = 0x30;
    pub const SET: u8 = 0x31;
}

/// A parsed ASN.1 DER Tag-Length-Value element borrowing from the input buffer.
#[derive(Clone, Copy, Debug)]
pub struct Tlv<'a> {
    /// Raw tag byte (single-octet tags cover all X.509 v3 fields).
    pub tag: u8,
    /// Full raw DER encoding of this element (tag + length + value).
    pub raw: &'a [u8],
    /// Value bytes only.
    pub value: &'a [u8],
}

/// Bounded cursor over a DER byte slice.
#[derive(Clone, Copy, Debug)]
pub struct DerReader<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> DerReader<'a> {
    /// Creates a new root-level DER reader.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            pos: 0,
            depth: 0,
        }
    }

    /// Creates a nested DER reader with incremented depth, enforcing `MAX_DER_DEPTH`.
    pub fn nested(&self, inner: &'a [u8]) -> Result<Self> {
        let next_depth = self
            .depth
            .checked_add(1)
            .ok_or_else(|| MigrateError::InvalidInput("ASN.1 depth overflow".to_owned()))?;
        if next_depth > MAX_DER_DEPTH {
            return Err(MigrateError::InvalidInput(
                "ASN.1 nesting depth limit exceeded".to_owned(),
            ));
        }
        Ok(Self {
            bytes: inner,
            pos: 0,
            depth: next_depth,
        })
    }

    /// Returns `true` if all bytes have been consumed.
    pub const fn is_empty(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    /// Peeks the next tag byte without advancing.
    pub fn peek_tag(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    /// Reads the next DER TLV element, enforcing canonical DER lengths.
    pub fn read_tlv(&mut self) -> Result<Tlv<'a>> {
        let start = self.pos;
        let tag = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| MigrateError::InvalidInput("unexpected EOF in ASN.1 tag".to_owned()))?;
        if (tag & 0x1F) == 0x1F {
            return Err(MigrateError::InvalidInput(
                "high-tag-number ASN.1 form is unsupported".to_owned(),
            ));
        }
        self.pos += 1;

        let len_first = *self.bytes.get(self.pos).ok_or_else(|| {
            MigrateError::InvalidInput("unexpected EOF in ASN.1 length".to_owned())
        })?;
        self.pos += 1;

        let len: usize = match len_first.cmp(&0x80) {
            std::cmp::Ordering::Less => usize::from(len_first),
            std::cmp::Ordering::Equal => {
                return Err(MigrateError::InvalidInput(
                    "indefinite ASN.1 length is forbidden in DER".to_owned(),
                ));
            }
            std::cmp::Ordering::Greater => {
                let num_octets = usize::from(len_first & 0x7F);
                if num_octets > 3 {
                    return Err(MigrateError::InvalidInput(
                        "ASN.1 length exceeds 3-octet limit".to_owned(),
                    ));
                }
                let len_end = self.pos.checked_add(num_octets).ok_or_else(|| {
                    MigrateError::InvalidInput("ASN.1 length overflow".to_owned())
                })?;
                let len_slice = self.bytes.get(self.pos..len_end).ok_or_else(|| {
                    MigrateError::InvalidInput("truncated ASN.1 multi-byte length".to_owned())
                })?;
                if len_slice.first() == Some(&0x00) {
                    return Err(MigrateError::InvalidInput(
                        "non-canonical leading zero in ASN.1 DER length".to_owned(),
                    ));
                }
                let mut acc: usize = 0;
                for &b in len_slice {
                    acc = (acc << 8) | usize::from(b);
                }
                if acc < 0x80 {
                    return Err(MigrateError::InvalidInput(
                        "non-canonical long-form ASN.1 DER length for value < 128".to_owned(),
                    ));
                }
                self.pos = len_end;
                acc
            }
        };

        let val_end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| MigrateError::InvalidInput("ASN.1 value length overflow".to_owned()))?;
        let value = self
            .bytes
            .get(self.pos..val_end)
            .ok_or_else(|| MigrateError::InvalidInput("truncated ASN.1 value".to_owned()))?;
        let raw = self
            .bytes
            .get(start..val_end)
            .ok_or_else(|| MigrateError::InvalidInput("invalid ASN.1 slice bounds".to_owned()))?;
        self.pos = val_end;
        Ok(Tlv { tag, raw, value })
    }

    /// Reads a TLV and verifies it has the expected tag.
    pub fn expect_tag(&mut self, expected: u8) -> Result<Tlv<'a>> {
        let tlv = self.read_tlv()?;
        if tlv.tag != expected {
            return Err(MigrateError::InvalidInput(format!(
                "ASN.1 tag mismatch: expected 0x{expected:02x}, got 0x{:02x}",
                tlv.tag
            )));
        }
        Ok(tlv)
    }

    /// Ensures no trailing bytes remain in the current buffer.
    pub fn finish(self) -> Result<()> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(MigrateError::InvalidInput(
                "unexpected trailing bytes in ASN.1 DER element".to_owned(),
            ))
        }
    }
}

/// Decodes a DER Object Identifier value into canonical dotted-decimal form per X.690 §8.19,
/// supporting full base-128 encoding on the first subidentifier as well as subsequent arcs.
pub fn decode_oid(bytes: &[u8]) -> Result<String> {
    if bytes.is_empty() {
        return Err(MigrateError::InvalidInput("empty ASN.1 OID".to_owned()));
    }

    let mut i = 0usize;
    let first_subid = read_base128_subid(bytes, &mut i)?;
    let (arc0, arc1) = if first_subid < 40 {
        (0u128, first_subid)
    } else if first_subid < 80 {
        (1u128, first_subid - 40)
    } else {
        (2u128, first_subid - 80)
    };

    let mut out = format!("{arc0}.{arc1}");
    let mut arc_count = 2usize;
    while i < bytes.len() {
        arc_count += 1;
        if arc_count > 64 {
            return Err(MigrateError::InvalidInput(
                "ASN.1 OID arc count exceeds limit".to_owned(),
            ));
        }
        let val = read_base128_subid(bytes, &mut i)?;
        let _ = write!(out, ".{val}");
    }
    Ok(out)
}

fn read_base128_subid(bytes: &[u8], idx: &mut usize) -> Result<u128> {
    let first = *bytes
        .get(*idx)
        .ok_or_else(|| MigrateError::InvalidInput("unexpected EOF in ASN.1 OID".to_owned()))?;
    if first == 0x80 {
        return Err(MigrateError::InvalidInput(
            "non-canonical leading 0x80 in ASN.1 OID subidentifier".to_owned(),
        ));
    }
    let mut val: u128 = 0;
    let mut terminated = false;
    while *idx < bytes.len() {
        let b = bytes[*idx];
        *idx += 1;
        if val > (u128::MAX >> 7) {
            return Err(MigrateError::InvalidInput(
                "ASN.1 OID subidentifier overflow".to_owned(),
            ));
        }
        val = (val << 7) | u128::from(b & 0x7F);
        if (b & 0x80) == 0 {
            terminated = true;
            break;
        }
    }
    if !terminated {
        return Err(MigrateError::InvalidInput(
            "unterminated ASN.1 OID subidentifier".to_owned(),
        ));
    }
    Ok(val)
}

/// Decodes a DER BIT STRING, enforcing X.690 §11.2.2 zero unused trailing bits.
pub fn decode_bit_string(bytes: &[u8]) -> Result<(u8, &[u8])> {
    let (&unused, rest) = bytes
        .split_first()
        .ok_or_else(|| MigrateError::InvalidInput("empty ASN.1 BIT STRING".to_owned()))?;
    if unused > 7 {
        return Err(MigrateError::InvalidInput(
            "invalid unused bit count in ASN.1 BIT STRING".to_owned(),
        ));
    }
    if rest.is_empty() && unused != 0 {
        return Err(MigrateError::InvalidInput(
            "empty ASN.1 BIT STRING with non-zero unused bits".to_owned(),
        ));
    }
    if unused > 0
        && let Some(&last) = rest.last()
    {
        let mask = (1u8 << unused) - 1;
        if (last & mask) != 0 {
            return Err(MigrateError::InvalidInput(
                "non-zero unused trailing bits in DER BIT STRING".to_owned(),
            ));
        }
    }
    Ok((unused, rest))
}

/// Validates a signed or unsigned DER INTEGER for canonical minimal encoding (X.690 §8.3).
pub fn validate_canonical_integer(bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() {
        return Err(MigrateError::InvalidInput("empty ASN.1 INTEGER".to_owned()));
    }
    if bytes.len() > 1 {
        if bytes[0] == 0x00 && (bytes[1] & 0x80) == 0 {
            return Err(MigrateError::InvalidInput(
                "non-canonical leading 0x00 in ASN.1 INTEGER".to_owned(),
            ));
        }
        if bytes[0] == 0xFF && (bytes[1] & 0x80) != 0 {
            return Err(MigrateError::InvalidInput(
                "non-canonical leading 0xFF in ASN.1 INTEGER".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Validates and returns the unsigned magnitude bytes of a non-negative DER INTEGER.
pub fn decode_non_negative_integer(bytes: &[u8]) -> Result<&[u8]> {
    validate_canonical_integer(bytes)?;
    if (bytes[0] & 0x80) != 0 {
        return Err(MigrateError::InvalidInput(
            "negative ASN.1 INTEGER where non-negative expected".to_owned(),
        ));
    }
    let stripped = if bytes.len() > 1 && bytes[0] == 0x00 {
        &bytes[1..]
    } else {
        bytes
    };
    Ok(stripped)
}

/// Parses and calendar-validates an ASN.1 `UTCTime` (`0x17`) or `GeneralizedTime` (`0x18`)
/// into canonical ISO-8601 `YYYY-MM-DDTHH:MM:SSZ`.
pub fn decode_x509_time(tlv: Tlv<'_>) -> Result<String> {
    let s = std::str::from_utf8(tlv.value)
        .map_err(|_| MigrateError::InvalidInput("non-UTF-8 ASN.1 time".to_owned()))?;
    let (year, month, day, hour, minute, second) = match tlv.tag {
        tag::UTC_TIME => {
            if s.len() != 13 || !s.ends_with('Z') || !s[..12].bytes().all(|b| b.is_ascii_digit()) {
                return Err(MigrateError::InvalidInput(
                    "malformed ASN.1 UTCTime".to_owned(),
                ));
            }
            let yy: u32 = parse_u32_field(&s[0..2])?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (
                year,
                parse_u32_field(&s[2..4])?,
                parse_u32_field(&s[4..6])?,
                parse_u32_field(&s[6..8])?,
                parse_u32_field(&s[8..10])?,
                parse_u32_field(&s[10..12])?,
            )
        }
        tag::GENERALIZED_TIME => {
            if s.len() != 15 || !s.ends_with('Z') || !s[..14].bytes().all(|b| b.is_ascii_digit()) {
                return Err(MigrateError::InvalidInput(
                    "malformed ASN.1 GeneralizedTime".to_owned(),
                ));
            }
            (
                parse_u32_field(&s[0..4])?,
                parse_u32_field(&s[4..6])?,
                parse_u32_field(&s[6..8])?,
                parse_u32_field(&s[8..10])?,
                parse_u32_field(&s[10..12])?,
                parse_u32_field(&s[12..14])?,
            )
        }
        _ => {
            return Err(MigrateError::InvalidInput(
                "unexpected tag for ASN.1 time".to_owned(),
            ));
        }
    };

    validate_calendar_date(year, month, day, hour, minute, second)?;
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

fn parse_u32_field(s: &str) -> Result<u32> {
    s.parse::<u32>()
        .map_err(|_| MigrateError::InvalidInput("invalid numeric time field".to_owned()))
}

fn validate_calendar_date(
    year: u32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Result<()> {
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return Err(MigrateError::InvalidInput(
            "impossible X.509 date/time component".to_owned(),
        ));
    }
    let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => 0,
    };
    if day < 1 || day > max_day {
        return Err(MigrateError::InvalidInput(
            "impossible calendar day in X.509 time".to_owned(),
        ));
    }
    Ok(())
}

/// Decodes common X.509 string types (`UTF8String`, `PrintableString`, `IA5String`, `TeletexString`, `BMPString`).
pub fn decode_x509_string(tlv: Tlv<'_>) -> String {
    match tlv.tag {
        tag::UTF8_STRING | tag::PRINTABLE_STRING | tag::IA5_STRING | tag::TELETEX_STRING => {
            String::from_utf8_lossy(tlv.value).into_owned()
        }
        tag::BMP_STRING if tlv.value.len().is_multiple_of(2) => {
            let units: Vec<u16> = tlv
                .value
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
        _ => hex_encode(tlv.value),
    }
}

/// Encodes bytes as lowercase hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Minimal DER builder helpers for deterministic tests and synthetic certificate generation.
#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
pub mod test_builder {
    use super::tag;

    pub fn tlv(tag_byte: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(body.len() + 5);
        out.push(tag_byte);
        let len = body.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else if len <= 0xFFFF {
            out.push(0x82);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            out.push(0x83);
            out.push(((len >> 16) & 0xFF) as u8);
            out.push(((len >> 8) & 0xFF) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(body);
        out
    }

    pub fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        tlv(tag::SEQUENCE, &body)
    }

    pub fn set(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        tlv(tag::SET, &body)
    }

    pub fn oid(arcs: &[u32]) -> Vec<u8> {
        let mut body = Vec::new();
        if arcs.len() >= 2 {
            let first = arcs[0] * 40 + arcs[1];
            push_base128(&mut body, first);
            for &arc in &arcs[2..] {
                push_base128(&mut body, arc);
            }
        }
        tlv(tag::OID, &body)
    }

    fn push_base128(out: &mut Vec<u8>, mut v: u32) {
        let mut tmp = vec![(v & 0x7F) as u8];
        v >>= 7;
        while v > 0 {
            tmp.push(((v & 0x7F) as u8) | 0x80);
            v >>= 7;
        }
        tmp.reverse();
        out.extend_from_slice(&tmp);
    }

    pub fn bit_string(data: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(data.len() + 1);
        body.push(0);
        body.extend_from_slice(data);
        tlv(tag::BIT_STRING, &body)
    }

    pub fn octet_string(data: &[u8]) -> Vec<u8> {
        tlv(tag::OCTET_STRING, data)
    }

    pub fn integer_u64(v: u64) -> Vec<u8> {
        let bytes = v.to_be_bytes();
        let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        let slice = &bytes[first_nz..];
        let mut body = Vec::new();
        if (slice[0] & 0x80) != 0 {
            body.push(0);
        }
        body.extend_from_slice(slice);
        tlv(tag::INTEGER, &body)
    }

    pub fn boolean(v: bool) -> Vec<u8> {
        tlv(tag::BOOLEAN, &[if v { 0xFF } else { 0x00 }])
    }

    pub fn null() -> Vec<u8> {
        tlv(tag::NULL, &[])
    }

    pub fn utf8_string(s: &str) -> Vec<u8> {
        tlv(tag::UTF8_STRING, s.as_bytes())
    }

    pub fn utc_time(s: &str) -> Vec<u8> {
        tlv(tag::UTC_TIME, s.as_bytes())
    }

    pub fn explicit(num: u8, inner: &[u8]) -> Vec<u8> {
        tlv(0xA0 | num, inner)
    }
}
