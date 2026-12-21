use crate::core::reader::Reader;
use crate::core::writer::Writer;
use crate::dex::strings::encode_mutf8;
use crate::error::{Result, RvError};

pub const CHUNK_STRING_POOL: u16 = 0x0001;
pub const FLAG_UTF8: u32 = 0x0000_0100;
pub const NO_INDEX: u32 = 0xFFFF_FFFF;

/// A parsed ResStringPool (string pool chunk).
#[derive(Debug, Clone, PartialEq)]
pub struct StringPool {
    pub strings: Vec<String>,
    pub utf8: bool,
}

fn read_len16(data: &[u8], pos: &mut usize) -> Result<u32> {
    let first = Reader::new(data).u16_le_at(*pos)?;
    *pos += 2;
    if first & 0x8000 != 0 {
        let second = Reader::new(data).u16_le_at(*pos)?;
        *pos += 2;
        Ok((((first & 0x7FFF) as u32) << 16) | (second as u32))
    } else {
        Ok(first as u32)
    }
}

fn read_len8(data: &[u8], pos: &mut usize) -> Result<u32> {
    if *pos >= data.len() {
        return Err(RvError::truncated(
            *pos,
            1,
            data.len(),
            "string pool length",
        ));
    }
    let first = data[*pos];
    *pos += 1;
    if first & 0x80 != 0 {
        if *pos >= data.len() {
            return Err(RvError::truncated(
                *pos,
                1,
                data.len(),
                "string pool length",
            ));
        }
        let second = data[*pos];
        *pos += 1;
        Ok((((first & 0x7F) as u32) << 8) | (second as u32))
    } else {
        Ok(first as u32)
    }
}

fn decode_utf8_pool_string(data: &[u8], base: usize) -> Result<String> {
    let mut pos = base;
    let _utf16_len = read_len8(data, &mut pos)?;
    let byte_len = read_len8(data, &mut pos)? as usize;
    let end = pos
        .checked_add(byte_len)
        .ok_or_else(|| RvError::invalid_data("string pool string overflow"))?;
    if end >= data.len() {
        return Err(RvError::truncated(
            pos,
            byte_len,
            data.len(),
            "string pool UTF-8 string",
        ));
    }
    // MUTF-8 and UTF-8 coincide away from NUL/astral CESU cases; reuse
    // the DEX MUTF-8 decoder which also handles standard UTF-8.
    crate::dex::strings::decode_mutf8(&data[pos..end])
}

/// Parse a string pool chunk whose header starts at `chunk_off` in
/// `data`. The whole chunk (per its size field) must lie in `data`.
pub fn parse_string_pool(data: &[u8], chunk_off: usize) -> Result<StringPool> {
    let r = Reader::new(data);
    let typ = r.u16_le_at(chunk_off)?;
    if typ != CHUNK_STRING_POOL {
        return Err(RvError::invalid_data(format!(
            "expected string pool chunk type 0x0001 at {chunk_off}, found 0x{typ:04x}"
        )));
    }
    let header_size = r.u16_le_at(chunk_off + 2)? as usize;
    let size = r.u32_le_at(chunk_off + 4)? as usize;
    if header_size < 28 {
        return Err(RvError::invalid_data(format!(
            "string pool headerSize {header_size} < 28"
        )));
    }
    let chunk_end = chunk_off
        .checked_add(size)
        .ok_or_else(|| RvError::invalid_data("string pool size overflow"))?;
    if chunk_end > data.len() {
        return Err(RvError::truncated(
            chunk_off,
            size,
            data.len(),
            "string pool chunk",
        ));
    }
    let string_count = r.u32_le_at(chunk_off + 8)? as usize;
    let _style_count = r.u32_le_at(chunk_off + 12)?;
    let flags = r.u32_le_at(chunk_off + 16)?;
    let strings_start = r.u32_le_at(chunk_off + 20)? as usize;
    if string_count > 1_000_000 {
        return Err(RvError::invalid_data(format!(
            "string pool count {string_count} implausible"
        )));
    }
    let utf8 = flags & FLAG_UTF8 != 0;
    let offsets_base = chunk_off + header_size;
    let data_base = chunk_off + strings_start;
    let mut strings = Vec::with_capacity(string_count.min(65536));
    for i in 0..string_count {
        let off = r.u32_le_at(offsets_base + i * 4)? as usize;
        let base = data_base + off;
        if base >= chunk_end && !(string_count == 0) {
            // An offset at the very end is only valid for empty pools.
            if base != chunk_end {
                return Err(RvError::truncated(base, 1, chunk_end, "string pool entry"));
            }
        }
        let s = if utf8 {
            decode_utf8_pool_string(data, base)?
        } else {
            let mut pos = base;
            let utf16_len = read_len16(data, &mut pos)? as usize;
            let byte_len = utf16_len
                .checked_mul(2)
                .ok_or_else(|| RvError::invalid_data("string pool length overflow"))?;
            let end = pos + byte_len;
            if end > chunk_end {
                return Err(RvError::truncated(
                    pos,
                    byte_len,
                    chunk_end,
                    "string pool UTF-16 string",
                ));
            }
            let units: Vec<u16> = data[pos..end]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            String::from_utf16_lossy(&units)
        };
        strings.push(s);
    }
    Ok(StringPool { strings, utf8 })
}

fn write_len16(w: &mut Writer, len: u32) {
    if len >= 0x8000 {
        w.u16_le(((len >> 16) as u16) | 0x8000);
        w.u16_le((len & 0xFFFF) as u16);
    } else {
        w.u16_le(len as u16);
    }
}

fn write_len8(w: &mut Writer, len: u32) {
    if len >= 0x80 {
        w.u8(((len >> 8) as u8) | 0x80);
        w.u8((len & 0xFF) as u8);
    } else {
        w.u8(len as u8);
    }
}

/// Encode a string pool chunk (type 0x0001). `utf8` selects the
/// UTF8_FLAG encoding; otherwise UTF-16LE is used.
///
/// UTF-8 pool lengths are limited to 0x7FFF bytes by the two-byte
/// length encoding; longer strings are an error in UTF-8 mode.
pub fn encode_string_pool(strings: &[String], utf8: bool) -> Result<Vec<u8>> {
    let mut data = Writer::new();
    let mut offsets: Vec<u32> = Vec::with_capacity(strings.len());
    for s in strings {
        offsets.push(data.len() as u32);
        if utf8 {
            let encoded = encode_mutf8(s);
            if encoded.len() > 0x7FFF {
                return Err(RvError::invalid_data(format!(
                    "UTF-8 string pool entry is {} bytes (max 0x7FFF)",
                    encoded.len()
                )));
            }
            let utf16_len = s.encode_utf16().count() as u32;
            write_len8(&mut data, utf16_len);
            write_len8(&mut data, encoded.len() as u32);
            data.bytes(&encoded);
            data.u8(0);
        } else {
            let units: Vec<u16> = s.encode_utf16().collect();
            write_len16(&mut data, units.len() as u32);
            for u in &units {
                data.u16_le(*u);
            }
            data.u16_le(0);
        }
    }
    let header_size = 28u32;
    let strings_start = header_size + 4 * strings.len() as u32;
    let mut total = strings_start + data.len() as u32;
    // Pad chunk to a 4-byte boundary (padding included in size).
    let pad = (4 - (total % 4)) % 4;
    total += pad;
    let mut w = Writer::new();
    w.u16_le(CHUNK_STRING_POOL);
    w.u16_le(header_size as u16);
    w.u32_le(total);
    w.u32_le(strings.len() as u32);
    w.u32_le(0); // style count
    w.u32_le(if utf8 { FLAG_UTF8 } else { 0 });
    w.u32_le(strings_start);
    w.u32_le(0); // styles start
    for off in &offsets {
        w.u32_le(*off);
    }
    debug_assert_eq!(w.len() as u32, strings_start);
    w.bytes(data.as_slice());
    w.repeat(0, pad as usize);
    Ok(w.into_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_roundtrip() {
        let strings: Vec<String> = ["", "hello", "Ljava/lang/String;", "héllo\u{1F600}", "a\0b"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        for utf8 in [false, true] {
            let bytes = encode_string_pool(&strings, utf8).unwrap();
            let pool = parse_string_pool(&bytes, 0).unwrap();
            assert_eq!(pool.strings, strings, "utf8={utf8}");
            assert_eq!(pool.utf8, utf8);
        }
    }

    #[test]
    fn long_string_lengths() {
        // UTF-16 pools support the two-u16 length form beyond 0x7FFF.
        let strings = vec!["x".repeat(0x9000), "y".repeat(200)];
        let bytes = encode_string_pool(&strings, false).unwrap();
        let pool = parse_string_pool(&bytes, 0).unwrap();
        assert_eq!(pool.strings, strings);
        // UTF-8 pools cap entries at 0x7FFF bytes: the long string must
        // be rejected, the 200-char one encodes fine.
        assert!(encode_string_pool(&strings, true).is_err());
        let ok = vec!["y".repeat(200)];
        let bytes = encode_string_pool(&ok, true).unwrap();
        assert_eq!(parse_string_pool(&bytes, 0).unwrap().strings, ok);
    }

    #[test]
    fn malformed_pools_error() {
        let good = encode_string_pool(&["one".to_string(), "two".to_string()], false).unwrap();
        for cut in 0..good.len() {
            let _ = parse_string_pool(&good[..cut], 0);
        }
        assert!(parse_string_pool(&good, 0).is_ok());
        assert!(parse_string_pool(&[], 0).is_err());
        let mut bad = good.clone();
        bad[0] = 0x09;
        assert!(parse_string_pool(&bad, 0).is_err());
        assert!(parse_string_pool(&good, 9999).is_err());
    }
}
