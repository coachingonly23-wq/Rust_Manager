use crate::error::{Result, RvError};
/// Minimal DER (Distinguished Encoding Rules) encoder/decoder.
///
/// Only single-byte tags are supported (all tags used by PKCS#8,
/// X.509 and PKCS#7 are single-byte). Lengths use definite form.
pub fn encode_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let mut tmp = [0u8; 8];
        let mut n = len;
        let mut i = 8;
        while n > 0 {
            i -= 1;
            tmp[i] = (n & 0xFF) as u8;
            n >>= 8;
        }
        out.push(0x80 | ((8 - i) as u8));
        out.extend_from_slice(&tmp[i..]);
    }
}

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 10);
    out.push(tag);
    encode_length(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

pub fn sequence(content: &[u8]) -> Vec<u8> {
    tlv(0x30, content)
}

pub fn set_of(members: &[Vec<u8>]) -> Vec<u8> {
    let mut sorted: Vec<&Vec<u8>> = members.iter().collect();
    sorted.sort();
    let mut content = Vec::new();
    for m in sorted {
        content.extend_from_slice(m);
    }
    tlv(0x31, &content)
}

pub fn integer_from_bytes_be(bytes: &[u8]) -> Vec<u8> {
    // bytes are the big-endian magnitude of a non-negative integer.
    let mut start = 0usize;
    while start + 1 < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    let trimmed = if bytes.is_empty() {
        &[0u8][..]
    } else {
        &bytes[start..]
    };
    let mut content = Vec::new();
    if trimmed[0] & 0x80 != 0 {
        content.push(0);
    }
    content.extend_from_slice(trimmed);
    tlv(0x02, &content)
}

pub fn integer_u64(v: u64) -> Vec<u8> {
    integer_from_bytes_be(&v.to_be_bytes())
}

pub fn integer_i64(v: i64) -> Vec<u8> {
    if v >= 0 {
        return integer_u64(v as u64);
    }
    // Two's complement minimal big-endian.
    let bytes = v.to_be_bytes();
    let mut start = 0usize;
    while start + 1 < bytes.len() && bytes[start] == 0xFF && (bytes[start + 1] & 0x80) != 0 {
        start += 1;
    }
    tlv(0x02, &bytes[start..])
}

pub fn oid_from_str(oid: &str) -> Result<Vec<u8>> {
    let parts: Vec<u64> = oid
        .split('.')
        .map(|p| {
            p.parse::<u64>()
                .map_err(|_| RvError::invalid_argument(format!("invalid OID component '{p}'")))
        })
        .collect::<Result<_>>()?;
    if parts.len() < 2 {
        return Err(RvError::invalid_argument(format!(
            "OID '{oid}' has fewer than 2 arcs"
        )));
    }
    let mut content = vec![(parts[0] * 40 + parts[1]) as u8];
    for &arc in &parts[2..] {
        // base-128, most significant group first
        let mut groups = vec![(arc & 0x7F) as u8];
        let mut v = arc >> 7;
        while v > 0 {
            groups.push(((v & 0x7F) as u8) | 0x80);
            v >>= 7;
        }
        groups.reverse();
        content.extend_from_slice(&groups);
    }
    Ok(tlv(0x06, &content))
}

pub fn oid_bytes(content: &[u8]) -> Vec<u8> {
    tlv(0x06, content)
}

pub fn decode_oid_content(content: &[u8]) -> Result<String> {
    if content.is_empty() {
        return Err(RvError::invalid_data("empty OID content"));
    }
    let mut arcs: Vec<u64> = vec![(content[0] / 40) as u64, (content[0] % 40) as u64];
    let mut value: u64 = 0;
    let mut in_arc = false;
    for &b in &content[1..] {
        value = (value << 7) | ((b & 0x7F) as u64);
        in_arc = true;
        if b & 0x80 == 0 {
            arcs.push(value);
            value = 0;
            in_arc = false;
        }
    }
    if in_arc {
        return Err(RvError::invalid_data("truncated OID arc"));
    }
    Ok(arcs
        .iter()
        .map(|a| a.to_string())
        .collect::<Vec<_>>()
        .join("."))
}

pub fn utf8_string(s: &str) -> Vec<u8> {
    tlv(0x0C, s.as_bytes())
}

pub fn printable_string(s: &str) -> Vec<u8> {
    tlv(0x13, s.as_bytes())
}

pub fn ia5_string(s: &str) -> Vec<u8> {
    tlv(0x16, s.as_bytes())
}

pub fn octet_string(data: &[u8]) -> Vec<u8> {
    tlv(0x04, data)
}

pub fn bit_string(data: &[u8]) -> Vec<u8> {
    let mut content = vec![0u8];
    content.extend_from_slice(data);
    tlv(0x03, &content)
}

pub fn null() -> Vec<u8> {
    tlv(0x05, &[])
}

pub fn boolean(v: bool) -> Vec<u8> {
    tlv(0x01, &[if v { 0xFF } else { 0x00 }])
}

/// Days-from-civil inverse (Howard Hinnant's algorithm): (y, m, d)
/// for a count of days since 1970-01-01.
pub fn civil_from_days(z_in: i64) -> (i64, u32, u32) {
    let z = z_in + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn unix_to_utc(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let (y, mo, d) = civil_from_days(days);
    (
        y,
        mo,
        d,
        (rem / 3600) as u32,
        ((rem % 3600) / 60) as u32,
        (rem % 60) as u32,
    )
}

/// UTCTime (tag 0x17) for years 1950..2049, GeneralizedTime otherwise.
pub fn time_from_unix(secs: u64) -> Vec<u8> {
    let (y, mo, d, h, mi, s) = unix_to_utc(secs);
    if (1950..2050).contains(&y) {
        let text = format!("{:02}{:02}{:02}{:02}{:02}{:02}Z", y % 100, mo, d, h, mi, s);
        tlv(0x17, text.as_bytes())
    } else {
        let text = format!("{y:04}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z");
        tlv(0x18, text.as_bytes())
    }
}

/// Parse a UTCTime/GeneralizedTime content to (unix_seconds_approx_text).
/// Returns the raw ASCII text; callers compare/display it.
pub fn parse_time_content(tag: u8, content: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(content)
        .map_err(|_| RvError::invalid_data("ASN.1 time is not ASCII"))?;
    if tag != 0x17 && tag != 0x18 {
        return Err(RvError::invalid_data(format!(
            "expected UTCTime/GeneralizedTime tag, got 0x{tag:02x}"
        )));
    }
    Ok(text.to_string())
}

pub fn explicit(tag_no: u8, inner_der: &[u8]) -> Vec<u8> {
    tlv(0xA0 | tag_no, inner_der)
}

#[derive(Debug, Clone, PartialEq)]
pub struct DerNode<'a> {
    pub tag: u8,
    pub constructed: bool,
    pub content: &'a [u8],
    pub raw: &'a [u8],
}

/// Parse the first TLV in `data`; returns (node, bytes_consumed).
pub fn parse_first(data: &[u8]) -> Result<(DerNode<'_>, usize)> {
    if data.len() < 2 {
        return Err(RvError::truncated(0, 2, data.len(), "DER TLV header"));
    }
    let tag = data[0];
    if tag & 0x1F == 0x1F {
        return Err(RvError::unsupported(
            "multi-byte ASN.1 tags are not supported",
        ));
    }
    let constructed = tag & 0x20 != 0;
    let mut pos = 1usize;
    let first_len = data[pos];
    pos += 1;
    let len: usize = if first_len & 0x80 == 0 {
        first_len as usize
    } else {
        let n = (first_len & 0x7F) as usize;
        if n == 0 {
            return Err(RvError::invalid_data("indefinite DER length not allowed"));
        }
        if n > 4 || pos + n > data.len() {
            return Err(RvError::invalid_data("DER length field too long/truncated"));
        }
        let mut v: usize = 0;
        for i in 0..n {
            v = (v << 8) | data[pos + i] as usize;
        }
        pos += n;
        v
    };
    let end = pos
        .checked_add(len)
        .ok_or_else(|| RvError::invalid_data("DER length overflow"))?;
    if end > data.len() {
        return Err(RvError::truncated(pos, len, data.len(), "DER value"));
    }
    Ok((
        DerNode {
            tag,
            constructed,
            content: &data[pos..end],
            raw: &data[..end],
        },
        end,
    ))
}

/// Parse exactly one DER value covering all of `data`.
pub fn parse_one(data: &[u8]) -> Result<DerNode<'_>> {
    let (node, used) = parse_first(data)?;
    if used != data.len() {
        return Err(RvError::invalid_data(format!(
            "DER data has {} trailing byte(s)",
            data.len() - used
        )));
    }
    Ok(node)
}

impl<'a> DerNode<'a> {
    pub fn children(&self) -> Result<Vec<DerNode<'a>>> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < self.content.len() {
            let (child, used) = parse_first(&self.content[pos..])?;
            // SAFETY of lifetimes: child borrows from self.content
            // which borrows from the original input with lifetime 'a.
            let child = DerNode {
                tag: child.tag,
                constructed: child.constructed,
                content: child.content,
                raw: child.raw,
            };
            out.push(child);
            pos += used;
        }
        Ok(out)
    }

    pub fn expect_tag(&self, tag: u8, what: &str) -> Result<()> {
        if self.tag != tag {
            return Err(RvError::invalid_data(format!(
                "expected {what} (tag 0x{tag:02x}), found tag 0x{:02x}",
                self.tag
            )));
        }
        Ok(())
    }

    pub fn as_oid_string(&self) -> Result<String> {
        self.expect_tag(0x06, "OID")?;
        decode_oid_content(self.content)
    }

    /// Non-negative integer content as big-endian magnitude bytes
    /// (leading zero sign bytes stripped).
    pub fn as_unsigned_bytes(&self) -> Result<Vec<u8>> {
        self.expect_tag(0x02, "INTEGER")?;
        let mut start = 0;
        while start + 1 < self.content.len() && self.content[start] == 0 {
            start += 1;
        }
        if self.content.is_empty() {
            return Err(RvError::invalid_data("empty INTEGER"));
        }
        Ok(self.content[start..].to_vec())
    }

    pub fn as_u64(&self) -> Result<u64> {
        let bytes = self.as_unsigned_bytes()?;
        let mut v: u64 = 0;
        for &b in &bytes {
            v = v
                .checked_shl(8)
                .and_then(|x| x.checked_add(b as u64))
                .ok_or_else(|| RvError::invalid_data("INTEGER overflows u64"))?;
        }
        Ok(v)
    }

    pub fn as_text(&self) -> Result<String> {
        // UTF8String / PrintableString / IA5String / TeletexString
        match self.tag {
            0x0C | 0x13 | 0x16 | 0x14 | 0x1E => {
                if self.tag == 0x1E {
                    let units: Vec<u16> = self
                        .content
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_be_bytes(*c))
                        .collect();
                    Ok(String::from_utf16_lossy(&units))
                } else {
                    Ok(String::from_utf8_lossy(self.content).into_owned())
                }
            }
            other => Err(RvError::invalid_data(format!(
                "tag 0x{other:02x} is not a string type"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integer_encodings() {
        assert_eq!(integer_i64(0), vec![0x02, 0x01, 0x00]);
        assert_eq!(integer_i64(127), vec![0x02, 0x01, 0x7F]);
        assert_eq!(integer_i64(128), vec![0x02, 0x02, 0x00, 0x80]);
        assert_eq!(integer_i64(-1), vec![0x02, 0x01, 0xFF]);
        assert_eq!(integer_i64(-128), vec![0x02, 0x01, 0x80]);
        assert_eq!(integer_i64(-129), vec![0x02, 0x02, 0xFF, 0x7F]);
        // big unsigned with sign padding
        assert_eq!(
            integer_from_bytes_be(&[0xFF, 0x01]),
            vec![0x02, 0x03, 0x00, 0xFF, 0x01]
        );
    }

    #[test]
    fn oid_roundtrip() {
        for oid in [
            "1.2.840.113549.1.1.11",
            "2.5.4.3",
            "1.2.840.113549.1.7.2",
            "2.16.840.1.101.3.4.2.1",
        ] {
            let der = oid_from_str(oid).unwrap();
            let node = parse_one(&der).unwrap();
            assert_eq!(node.as_oid_string().unwrap(), oid);
        }
        // sha256WithRSAEncryption content bytes are well-known
        let der = oid_from_str("1.2.840.113549.1.1.11").unwrap();
        assert_eq!(
            der,
            vec![0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]
        );
    }

    #[test]
    fn length_forms() {
        let small = tlv(0x04, &[1u8; 127]);
        assert_eq!(small[1], 127);
        let big = tlv(0x04, &[1u8; 300]);
        assert_eq!(big[1], 0x82);
        let node = parse_one(&big).unwrap();
        assert_eq!(node.content.len(), 300);
        let huge = tlv(0x04, &vec![0u8; 70000]);
        let node = parse_one(&huge).unwrap();
        assert_eq!(node.content.len(), 70000);
    }

    #[test]
    fn nested_parse() {
        let inner = sequence(&[integer_i64(-5), utf8_string("héllo")].concat());
        let node = parse_one(&inner).unwrap();
        assert_eq!(node.tag, 0x30);
        let kids = node.children().unwrap();
        assert_eq!(kids.len(), 2);
        assert_eq!(kids[1].as_text().unwrap(), "héllo");
        assert_eq!(kids[0].as_unsigned_bytes().unwrap(), vec![0xFB]);
    }

    #[test]
    fn time_conversion() {
        // 1704067200 = 2024-01-01T00:00:00Z
        assert_eq!(unix_to_utc(1704067200), (2024, 1, 1, 0, 0, 0));
        // 0 = epoch
        assert_eq!(unix_to_utc(0), (1970, 1, 1, 0, 0, 0));
        // 951782400 = 2000-02-29T00:00:00Z (leap day)
        assert_eq!(unix_to_utc(951782400), (2000, 2, 29, 0, 0, 0));
        let t = time_from_unix(1704067200);
        let node = parse_one(&t).unwrap();
        assert_eq!(node.tag, 0x17);
        assert_eq!(node.content, b"240101000000Z");
    }

    #[test]
    fn malformed_der_errors() {
        assert!(parse_one(&[]).is_err());
        assert!(parse_one(&[0x30]).is_err());
        assert!(parse_one(&[0x30, 0x80]).is_err()); // indefinite length
        assert!(parse_one(&[0x30, 0x05, 0x02, 0x01, 0x01]).is_err()); // short content
        assert!(parse_one(&[0x1F, 0x01, 0x00]).is_err()); // multi-byte tag
        let good = sequence(&integer_i64(1));
        for cut in 0..good.len() {
            let _ = parse_one(&good[..cut]);
        }
    }
}
