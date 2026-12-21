use flate2::read::DeflateDecoder;
use std::fmt::Write as _;
use std::io::Read;

const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_TABLE_TYPE: u16 = 0x0002;
const RES_TABLE_PACKAGE_TYPE: u16 = 0x0200;
const RES_TABLE_TYPE_SPEC_TYPE: u16 = 0x0202;
const RES_TABLE_TYPE_TYPE: u16 = 0x0201;

#[inline]
fn u16_le(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn u32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Reads a null-terminated UTF-16LE fixed-size string from an ARSC package header (up to 128 u16 chars).
fn read_utf16_fixed(b: &[u8], off: usize, max_chars: usize) -> String {
    let mut units = Vec::with_capacity(max_chars.min(64));
    for i in 0..max_chars {
        let Some(u) = u16_le(b, off + i * 2) else { break };
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units)
}

fn read_arsc_chunk_summary(arsc: &[u8]) -> Result<String, String> {
    if arsc.len() < 12 {
        return Err("ARSC buffer too small".to_string());
    }
    let table_type = u16_le(arsc, 0).unwrap_or(0);
    if table_type != RES_TABLE_TYPE {
        return Err(format!("Not a ResTable chunk (type=0x{table_type:04x})"));
    }
    let header_size = u16_le(arsc, 2).unwrap_or(12) as usize;
    let total_size = (u32_le(arsc, 4).unwrap_or(0) as usize).min(arsc.len());
    let package_count = u32_le(arsc, 8).unwrap_or(0);

    let mut global_strings: u32 = 0;
    let mut pkg_id: u32 = 0;
    let mut pkg_name = String::new();
    let mut type_specs: usize = 0;
    let mut type_configs: usize = 0;
    let mut type_names_count: u32 = 0;
    let mut key_names_count: u32 = 0;

    let mut off = header_size;
    while off + 8 <= total_size {
        let chunk_type = u16_le(arsc, off).unwrap_or(0);
        let chunk_hdr = u16_le(arsc, off + 2).unwrap_or(0) as usize;
        let chunk_size = u32_le(arsc, off + 4).unwrap_or(0) as usize;
        if chunk_size < 8 || off.saturating_add(chunk_size) > total_size {
            break;
        }
        match chunk_type {
            RES_STRING_POOL_TYPE => {
                if off + 12 <= total_size {
                    global_strings = u32_le(arsc, off + 8).unwrap_or(0);
                }
            }
            RES_TABLE_PACKAGE_TYPE => {
                if off + 284 <= total_size {
                    pkg_id = u32_le(arsc, off + 8).unwrap_or(0);
                    pkg_name = read_utf16_fixed(arsc, off + 12, 128);
                    // Walk child chunks inside this package
                    let pkg_end = off + chunk_size;
                    let mut sub = off + chunk_hdr;
                    while sub + 8 <= pkg_end {
                        let st = u16_le(arsc, sub).unwrap_or(0);
                        let ss = u32_le(arsc, sub + 4).unwrap_or(0) as usize;
                        if ss < 8 || sub.saturating_add(ss) > pkg_end {
                            break;
                        }
                        match st {
                            RES_STRING_POOL_TYPE => {
                                let sc = u32_le(arsc, sub + 8).unwrap_or(0);
                                if type_names_count == 0 {
                                    type_names_count = sc;
                                } else if key_names_count == 0 {
                                    key_names_count = sc;
                                }
                            }
                            RES_TABLE_TYPE_SPEC_TYPE => type_specs += 1,
                            RES_TABLE_TYPE_TYPE => type_configs += 1,
                            _ => {}
                        }
                        sub += ss;
                    }
                }
            }
            _ => {}
        }
        off += chunk_size;
    }

    let mut out = String::with_capacity(192);
    let _ = writeln!(out, "PACKAGE={pkg_name}");
    let _ = writeln!(out, "PACKAGE_ID=0x{pkg_id:02x}");
    let _ = writeln!(out, "PACKAGES={package_count}");
    let _ = writeln!(out, "GLOBAL_STRINGS={global_strings}");
    let _ = writeln!(out, "TYPE_NAMES={type_names_count}");
    let _ = writeln!(out, "KEY_NAMES={key_names_count}");
    let _ = writeln!(out, "TYPE_SPECS={type_specs}");
    let _ = writeln!(out, "TYPE_CONFIGS={type_configs}");
    Ok(out)
}

/// Parses a `resources.arsc` file directly OR extracts it from an APK mmap.
pub fn read_arsc_summary(data: &[u8]) -> Result<String, String> {
    if data.len() >= 2 && u16_le(data, 0) == Some(RES_TABLE_TYPE) {
        return read_arsc_chunk_summary(data);
    }
    // Otherwise treat input as an APK/ZIP and locate `resources.arsc`
    let (cd_off, cd_end) = crate::dex::find_zip_cd_range_pub(data)?;
    let mut p = cd_off;
    while p + 46 <= cd_end && data[p..p + 4] == [0x50, 0x4B, 0x01, 0x02] {
        let method = u16_le(data, p + 10).unwrap_or(0);
        let comp_size = u32_le(data, p + 20).unwrap_or(0) as usize;
        let name_len = u16_le(data, p + 28).unwrap_or(0) as usize;
        let extra_len = u16_le(data, p + 30).unwrap_or(0) as usize;
        let comment_len = u16_le(data, p + 32).unwrap_or(0) as usize;
        let lfh_off = u32_le(data, p + 42).unwrap_or(0) as usize;
        let end = p + 46 + name_len + extra_len + comment_len;
        if end > cd_end {
            break;
        }
        let is_arsc = name_len == 14 && &data[p + 46..p + 60] == b"resources.arsc";
        p = end;
        if !is_arsc {
            continue;
        }
        if lfh_off + 30 > data.len() || data[lfh_off..lfh_off + 4] != [0x50, 0x4B, 0x03, 0x04] {
            return Err("Corrupt Local File Header for resources.arsc".to_string());
        }
        let lfh_name_len = u16_le(data, lfh_off + 26).unwrap_or(0) as usize;
        let lfh_extra_len = u16_le(data, lfh_off + 28).unwrap_or(0) as usize;
        let start = lfh_off + 30 + lfh_name_len + lfh_extra_len;
        let Some(payload_end) = start.checked_add(comp_size) else {
            return Err("resources.arsc payload overflow".to_string());
        };
        let Some(payload) = data.get(start..payload_end) else {
            return Err("resources.arsc out of bounds".to_string());
        };
        if method == 0 {
            return read_arsc_chunk_summary(payload);
        } else if method == 8 {
            let mut buf = Vec::with_capacity(256 * 1024);
            let dec = DeflateDecoder::new(payload);
            dec.take(64 * 1024 * 1024)
                .read_to_end(&mut buf)
                .map_err(|e| e.to_string())?;
            return read_arsc_chunk_summary(&buf);
        } else {
            return Err(format!("Unsupported compression method for resources.arsc: {method}"));
        }
    }
    Err("resources.arsc not found in APK".to_string())
}
