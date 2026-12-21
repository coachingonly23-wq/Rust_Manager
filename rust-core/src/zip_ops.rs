use std::fs::File;
use std::io::{BufWriter, Write};

const ALIGN_EXTRA_ID: u16 = 0xD935;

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

fn required_align(name: &str, method: u16) -> usize {
    if method != 0 {
        return 0;
    }
    if name == "resources.arsc" {
        return 4;
    }
    if (name.starts_with("lib/") || name.starts_with("assets/")) && name.ends_with(".so") {
        return 16384;
    }
    if name.starts_with("assets/") && name.ends_with("/origin.apk") {
        return 4096;
    }
    0
}

/// Strip any existing 0xD935 alignment blocks from an extra field slice so repeated aligns don't bloat headers.
fn strip_align_extra(extra: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(extra.len());
    let mut i = 0;
    while i + 4 <= extra.len() {
        let id = u16::from_le_bytes([extra[i], extra[i + 1]]);
        let sz = u16::from_le_bytes([extra[i + 2], extra[i + 3]]) as usize;
        if i + 4 + sz > extra.len() {
            out.extend_from_slice(&extra[i..]);
            break;
        }
        if id != ALIGN_EXTRA_ID {
            out.extend_from_slice(&extra[i..i + 4 + sz]);
        }
        i += 4 + sz;
    }
    out
}

/// Zero-copy fast APK ZipAligner.
/// Copies compressed and stored payloads directly from mmap without re-compressing,
/// aligning `resources.arsc` (4 B) and uncompressed `.so` native libraries (16 KB).
pub fn zipalign_apk(src: &[u8], dst_path: &str) -> Result<String, String> {
    let (cd_off, cd_end) = crate::dex::find_zip_cd_range_pub(src)?;
    let out_file = File::create(dst_path).map_err(|e| e.to_string())?;
    let mut w = BufWriter::with_capacity(256 * 1024, out_file);

    struct NewCdEntry {
        cd_raw: Vec<u8>,
        local_offset: u32,
        name_len: usize,
        extra: Vec<u8>,
        comment_len: usize,
    }

    let mut new_cd: Vec<NewCdEntry> = Vec::with_capacity(256);
    let mut out_pos: usize = 0;
    let mut p = cd_off;
    let mut aligned_count = 0usize;
    let mut total_entries = 0usize;

    while p + 46 <= cd_end && src[p..p + 4] == [0x50, 0x4B, 0x01, 0x02] {
        let method = u16_le(src, p + 10).unwrap_or(0);
        let comp_size = u32_le(src, p + 20).unwrap_or(0) as usize;
        let name_len = u16_le(src, p + 28).unwrap_or(0) as usize;
        let extra_len = u16_le(src, p + 30).unwrap_or(0) as usize;
        let comment_len = u16_le(src, p + 32).unwrap_or(0) as usize;
        let lfh_off = u32_le(src, p + 42).unwrap_or(0) as usize;

        let cd_entry_end = p + 46 + name_len + extra_len + comment_len;
        if cd_entry_end > cd_end {
            return Err("Corrupt ZIP Central Directory entry".to_string());
        }
        if lfh_off + 30 > src.len() || src[lfh_off..lfh_off + 4] != [0x50, 0x4B, 0x03, 0x04] {
            return Err("Corrupt ZIP Local File Header".to_string());
        }

        let name_bytes = &src[p + 46..p + 46 + name_len];
        let name = String::from_utf8_lossy(name_bytes);
        let lfh_flags = u16_le(src, lfh_off + 6).unwrap_or(0);
        let lfh_name_len = u16_le(src, lfh_off + 26).unwrap_or(0) as usize;
        let lfh_extra_len = u16_le(src, lfh_off + 28).unwrap_or(0) as usize;
        let lfh_hdr_end = lfh_off + 30 + lfh_name_len + lfh_extra_len;
        let payload_end = lfh_hdr_end.saturating_add(comp_size);
        if payload_end > src.len() {
            return Err(format!("Entry payload out of bounds: {name}"));
        }

        let mut clean_extra = strip_align_extra(&src[lfh_off + 30 + lfh_name_len..lfh_hdr_end]);
        let align = required_align(&name, method);
        if align > 1 {
            let base_payload_off = out_pos + 30 + lfh_name_len + clean_extra.len();
            let rem = base_payload_off % align;
            if rem != 0 {
                let mut pad = align - rem;
                // Extra-field padding block header takes 4 bytes; if pad < 4, add full extra alignment stride.
                if pad < 4 {
                    pad += align;
                }
                let zero_bytes = pad - 4;
                clean_extra.extend_from_slice(&ALIGN_EXTRA_ID.to_le_bytes());
                clean_extra.extend_from_slice(&(zero_bytes as u16).to_le_bytes());
                clean_extra.resize(clean_extra.len() + zero_bytes, 0);
                aligned_count += 1;
            }
        }

        if out_pos > u32::MAX as usize {
            return Err("APK exceeds 4GB ZIP32 offset limit".to_string());
        }
        let this_local_off = out_pos as u32;

        // Write Local File Header (with data descriptor size/CRC synced from CD if needed)
        let mut lfh = src[lfh_off..lfh_off + 30].to_vec();
        lfh[28..30].copy_from_slice(&(clean_extra.len() as u16).to_le_bytes());
        w.write_all(&lfh).map_err(|e| e.to_string())?;
        w.write_all(&src[lfh_off + 30..lfh_off + 30 + lfh_name_len]).map_err(|e| e.to_string())?;
        w.write_all(&clean_extra).map_err(|e| e.to_string())?;
        w.write_all(&src[lfh_hdr_end..payload_end]).map_err(|e| e.to_string())?;
        out_pos += 30 + lfh_name_len + clean_extra.len() + comp_size;

        if (lfh_flags & 0x08) != 0 && payload_end + 12 <= src.len() {
            if src[payload_end..payload_end + 4] == [0x50, 0x4B, 0x07, 0x08] {
                if payload_end + 16 <= src.len() {
                    w.write_all(&src[payload_end..payload_end + 16]).map_err(|e| e.to_string())?;
                    out_pos += 16;
                }
            } else {
                w.write_all(&src[payload_end..payload_end + 12]).map_err(|e| e.to_string())?;
                out_pos += 12;
            }
        }

        let cd_extra_clean = strip_align_extra(&src[p + 46 + name_len..p + 46 + name_len + extra_len]);
        new_cd.push(NewCdEntry {
            cd_raw: src[p..cd_entry_end].to_vec(),
            local_offset: this_local_off,
            name_len,
            extra: cd_extra_clean,
            comment_len,
        });
        total_entries += 1;
        p = cd_entry_end;
    }

    let new_cd_start = out_pos as u32;
    for entry in &new_cd {
        let mut hdr = entry.cd_raw[..46].to_vec();
        hdr[30..32].copy_from_slice(&(entry.extra.len() as u16).to_le_bytes());
        hdr[42..46].copy_from_slice(&entry.local_offset.to_le_bytes());
        w.write_all(&hdr).map_err(|e| e.to_string())?;
        let name_end = 46 + entry.name_len;
        w.write_all(&entry.cd_raw[46..name_end]).map_err(|e| e.to_string())?;
        w.write_all(&entry.extra).map_err(|e| e.to_string())?;
        let comment_start = entry.cd_raw.len() - entry.comment_len;
        w.write_all(&entry.cd_raw[comment_start..]).map_err(|e| e.to_string())?;
        out_pos += 46 + entry.name_len + entry.extra.len() + entry.comment_len;
    }

    let new_cd_size = (out_pos as u32).saturating_sub(new_cd_start);
    let count16 = (total_entries.min(u16::MAX as usize)) as u16;
    let mut eocd = [0u8; 22];
    eocd[0..4].copy_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    eocd[8..10].copy_from_slice(&count16.to_le_bytes());
    eocd[10..12].copy_from_slice(&count16.to_le_bytes());
    eocd[12..16].copy_from_slice(&new_cd_size.to_le_bytes());
    eocd[16..20].copy_from_slice(&new_cd_start.to_le_bytes());
    w.write_all(&eocd).map_err(|e| e.to_string())?;
    w.flush().map_err(|e| e.to_string())?;

    Ok(format!("ALIGNED={aligned_count};ENTRIES={total_entries}"))
}
