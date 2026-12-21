use crate::dex::header::DexHeader;
use crate::dex::read_uleb128;
use crate::error::{Result, RvError};

/// Decode a Modified UTF-8 (MUTF-8) byte sequence (without terminator).
///
/// Differences from standard UTF-8: NUL is encoded as `C0 80`, and
/// astral characters are encoded as CESU-8 surrogate pairs. Lone
/// surrogates (not representable in a Rust `String`) become U+FFFD.
/// Genuinely malformed sequences are an error, never a panic.
pub fn decode_mutf8(bytes: &[u8]) -> Result<String> {
    let mut out = String::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == 0 {
            return Err(RvError::invalid_data(
                "raw NUL byte inside DEX string (MUTF-8 encodes NUL as C0 80)",
            ));
        } else if b < 0x80 {
            out.push(b as char);
            i += 1;
        } else if b & 0xE0 == 0xC0 {
            if i + 1 >= bytes.len() {
                return Err(RvError::truncated(
                    i,
                    2,
                    bytes.len(),
                    "MUTF-8 2-byte sequence",
                ));
            }
            let b2 = bytes[i + 1];
            if b2 & 0xC0 != 0x80 {
                return Err(RvError::invalid_data(format!(
                    "invalid MUTF-8 continuation byte at {i}"
                )));
            }
            let cp = (((b & 0x1F) as u32) << 6) | ((b2 & 0x3F) as u32);
            if cp == 0 {
                out.push('\0');
            } else if cp < 0x80 {
                return Err(RvError::invalid_data(format!(
                    "overlong MUTF-8 encoding at {i}"
                )));
            } else {
                out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
            }
            i += 2;
        } else if b & 0xF0 == 0xE0 {
            if i + 2 >= bytes.len() {
                return Err(RvError::truncated(
                    i,
                    3,
                    bytes.len(),
                    "MUTF-8 3-byte sequence",
                ));
            }
            let b2 = bytes[i + 1];
            let b3 = bytes[i + 2];
            if b2 & 0xC0 != 0x80 || b3 & 0xC0 != 0x80 {
                return Err(RvError::invalid_data(format!(
                    "invalid MUTF-8 continuation byte at {i}"
                )));
            }
            let cp =
                (((b & 0x0F) as u32) << 12) | (((b2 & 0x3F) as u32) << 6) | ((b3 & 0x3F) as u32);
            if (0xD800..0xDC00).contains(&cp) {
                // High surrogate: try to pair with a following low surrogate.
                let paired = decode_three_byte_at(bytes, i + 3);
                match paired {
                    Some(lo) if (0xDC00..0xE000).contains(&lo) => {
                        let c = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                        out.push(char::from_u32(c).unwrap_or('\u{FFFD}'));
                        i += 6;
                    }
                    _ => {
                        out.push('\u{FFFD}');
                        i += 3;
                    }
                }
            } else if (0xDC00..0xE000).contains(&cp) {
                out.push('\u{FFFD}');
                i += 3;
            } else {
                out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                i += 3;
            }
        } else if b & 0xF8 == 0xF0 {
            // Lenient: accept standard 4-byte UTF-8 as well.
            if i + 3 >= bytes.len() {
                return Err(RvError::truncated(
                    i,
                    4,
                    bytes.len(),
                    "UTF-8 4-byte sequence",
                ));
            }
            let mut cp = (b & 0x07) as u32;
            for k in 1..4 {
                let cb = bytes[i + k];
                if cb & 0xC0 != 0x80 {
                    return Err(RvError::invalid_data(format!(
                        "invalid UTF-8 continuation byte at {}",
                        i + k
                    )));
                }
                cp = (cp << 6) | ((cb & 0x3F) as u32);
            }
            match char::from_u32(cp) {
                Some(c) => {
                    out.push(c);
                    i += 4;
                }
                None => {
                    return Err(RvError::invalid_data(format!(
                        "invalid UTF-8 code point at {i}"
                    )));
                }
            }
        } else {
            return Err(RvError::invalid_data(format!(
                "invalid MUTF-8 lead byte 0x{b:02x} at {i}"
            )));
        }
    }
    Ok(out)
}

fn decode_three_byte_at(bytes: &[u8], i: usize) -> Option<u32> {
    if i + 2 >= bytes.len() {
        return None;
    }
    let b = bytes[i];
    if b & 0xF0 != 0xE0 {
        return None;
    }
    let b2 = bytes[i + 1];
    let b3 = bytes[i + 2];
    if b2 & 0xC0 != 0x80 || b3 & 0xC0 != 0x80 {
        return None;
    }
    Some((((b & 0x0F) as u32) << 12) | (((b2 & 0x3F) as u32) << 6) | ((b3 & 0x3F) as u32))
}

/// Encode a Rust string as MUTF-8 (with `C0 80` for NUL and CESU-8
/// surrogate pairs for astral characters).
pub fn encode_mutf8(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for ch in s.chars() {
        let cp = ch as u32;
        if cp == 0 {
            out.extend_from_slice(&[0xC0, 0x80]);
        } else if cp < 0x80 {
            out.push(cp as u8);
        } else if cp < 0x800 {
            out.push(0xC0 | ((cp >> 6) as u8));
            out.push(0x80 | ((cp & 0x3F) as u8));
        } else if cp < 0x10000 {
            push_three_byte(&mut out, cp);
        } else {
            let v = cp - 0x10000;
            push_three_byte(&mut out, 0xD800 + (v >> 10));
            push_three_byte(&mut out, 0xDC00 + (v & 0x3FF));
        }
    }
    out
}

fn push_three_byte(out: &mut Vec<u8>, cp: u32) {
    out.push(0xE0 | ((cp >> 12) as u8));
    out.push(0x80 | (((cp >> 6) & 0x3F) as u8));
    out.push(0x80 | ((cp & 0x3F) as u8));
}

/// Parse one `string_data_item` at `off`:
/// `uleb128 utf16_size`, MUTF-8 bytes, `0x00` terminator.
pub fn parse_string_data(data: &[u8], off: usize) -> Result<String> {
    if off >= data.len() {
        return Err(RvError::truncated(off, 1, data.len(), "string_data_item"));
    }
    let mut pos = off;
    let _utf16_size = read_uleb128(data, &mut pos)?;
    let start = pos;
    let mut i = start;
    while i < data.len() {
        if data[i] == 0 {
            return decode_mutf8(&data[start..i]).map_err(|e| match e {
                RvError::InvalidData(m) => {
                    RvError::invalid_data(format!("string_data at {off}: {m}"))
                }
                other => other,
            });
        }
        i += 1;
    }
    Err(RvError::truncated(
        start,
        1,
        data.len(),
        "string_data terminator",
    ))
}

/// Parse the whole string_ids table.
pub fn parse_strings(data: &[u8], header: &DexHeader) -> Result<Vec<String>> {
    DexHeader::check_section(
        data.len(),
        header.string_ids_off,
        header.string_ids_size,
        4,
        "string_ids",
    )?;
    let mut out = Vec::with_capacity(header.string_ids_size as usize);
    for i in 0..header.string_ids_size as usize {
        let id_off = header.string_ids_off as usize + i * 4;
        let str_off = crate::core::reader::Reader::new(data).u32_le_at(id_off)? as usize;
        out.push(parse_string_data(data, str_off)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_ascii_and_nul() {
        assert_eq!(decode_mutf8(b"hello").unwrap(), "hello");
        assert_eq!(decode_mutf8(&[0xC0, 0x80]).unwrap(), "\0");
        assert_eq!(decode_mutf8("héllo".as_bytes()).unwrap(), "héllo");
    }

    #[test]
    fn decodes_astral_cesu_and_roundtrips() {
        let s = "a\u{1F600}b\0c";
        let enc = encode_mutf8(s);
        assert_eq!(decode_mutf8(&enc).unwrap(), s);
    }

    #[test]
    fn malformed_mutf8_errors() {
        assert!(decode_mutf8(&[0xFF]).is_err());
        assert!(decode_mutf8(&[0xC3]).is_err());
        assert!(decode_mutf8(&[0xC3, 0x28]).is_err());
        assert!(decode_mutf8(&[0xE0, 0x80]).is_err());
        assert!(decode_mutf8(&[0x61, 0x00, 0x62]).is_err());
        assert!(decode_mutf8(&[0xC0, 0x81]).is_err()); // overlong 1
    }

    #[test]
    fn parse_string_data_bounds() {
        // uleb len=3, "abc", NUL
        let data = [3u8, b'a', b'b', b'c', 0];
        assert_eq!(parse_string_data(&data, 0).unwrap(), "abc");
        assert!(parse_string_data(&data, 99).is_err());
        assert!(parse_string_data(&data[..4], 0).is_err()); // no terminator
        assert!(parse_string_data(&[], 0).is_err());
    }

    #[test]
    fn lone_surrogate_becomes_replacement() {
        // ED A0 80 = U+D800 lone high surrogate
        let s = decode_mutf8(&[0xED, 0xA0, 0x80, b'x']).unwrap();
        assert_eq!(s, "\u{FFFD}x");
    }

    #[test]
    fn truncations_never_panic() {
        let full = encode_mutf8("héllo\u{1F600}");
        for cut in 0..full.len() {
            let _ = decode_mutf8(&full[..cut]);
        }
    }
}
