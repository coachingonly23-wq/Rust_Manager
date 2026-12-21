use flate2::read::DeflateDecoder;
use memmap2::Mmap;
use std::collections::HashSet;
use std::fs::File;
use std::io::{BufWriter, Read, Write};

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

#[inline]
fn is_signature_entry(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if !upper.starts_with("META-INF/") {
        return false;
    }
    upper == "META-INF/MANIFEST.MF"
        || upper.ends_with(".SF")
        || upper.ends_with(".RSA")
        || upper.ends_with(".DSA")
        || upper.ends_with(".EC")
        || upper.starts_with("META-INF/STAMP-")
        || upper == "META-INF/BNDLTOOL.SF"
        || upper == "META-INF/BNDLTOOL.RSA"
}

#[inline]
fn is_dex_entry(name: &str) -> bool {
    if name == "classes.dex" {
        return true;
    }
    if let Some(rest) = name.strip_prefix("classes") {
        if let Some(num) = rest.strip_suffix(".dex") {
            return !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit());
        }
    }
    false
}

#[inline]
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
    0
}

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

fn inflate_entry(payload: &[u8], method: u16, uncomp_hint: usize) -> Result<Vec<u8>, String> {
    if method == 0 {
        return Ok(payload.to_vec());
    }
    if method == 8 {
        let mut out = Vec::with_capacity(uncomp_hint.min(64 * 1024 * 1024));
        let mut dec = DeflateDecoder::new(payload);
        dec.read_to_end(&mut out).map_err(|e| format!("Deflate failed: {e}"))?;
        return Ok(out);
    }
    Err(format!("Unsupported compression method: {method}"))
}

fn extract_entry_bytes(src: &[u8], target_name: &str) -> Option<Result<Vec<u8>, String>> {
    let (cd_off, cd_end) = crate::dex::find_zip_cd_range_pub(src).ok()?;
    let mut p = cd_off;
    while p + 46 <= cd_end && src[p..p + 4] == [0x50, 0x4B, 0x01, 0x02] {
        let method = u16_le(src, p + 10).unwrap_or(0);
        let comp_size = u32_le(src, p + 20).unwrap_or(0) as usize;
        let uncomp_size = u32_le(src, p + 24).unwrap_or(0) as usize;
        let name_len = u16_le(src, p + 28).unwrap_or(0) as usize;
        let extra_len = u16_le(src, p + 30).unwrap_or(0) as usize;
        let comment_len = u16_le(src, p + 32).unwrap_or(0) as usize;
        let lfh_off = u32_le(src, p + 42).unwrap_or(0) as usize;
        let end = p + 46 + name_len + extra_len + comment_len;
        if end > cd_end {
            break;
        }
        let name_slice = &src[p + 46..p + 46 + name_len];
        p = end;
        if name_slice != target_name.as_bytes() {
            continue;
        }
        if lfh_off + 30 > src.len() || src[lfh_off..lfh_off + 4] != [0x50, 0x4B, 0x03, 0x04] {
            return Some(Err("Corrupt LFH".to_string()));
        }
        let lfh_name_len = u16_le(src, lfh_off + 26).unwrap_or(0) as usize;
        let lfh_extra_len = u16_le(src, lfh_off + 28).unwrap_or(0) as usize;
        let payload_start = lfh_off + 30 + lfh_name_len + lfh_extra_len;
        let Some(payload_end) = payload_start.checked_add(comp_size) else {
            return Some(Err("Payload overflow".to_string()));
        };
        if payload_end > src.len() {
            return Some(Err("Payload OOB".to_string()));
        }
        return Some(inflate_entry(&src[payload_start..payload_end], method, uncomp_size));
    }
    None
}

fn write_stored_entry<W: Write>(
    w: &mut W,
    out_pos: &mut usize,
    name: &str,
    data: &[u8],
    align: usize,
) -> Result<(u32, u32, u32), String> {
    let name_bytes = name.as_bytes();
    let mut extra = Vec::new();
    if align > 1 {
        let base_payload_off = *out_pos + 30 + name_bytes.len();
        let rem = base_payload_off % align;
        if rem != 0 {
            let mut pad = align - rem;
            if pad < 4 {
                pad += align;
            }
            let zero_bytes = pad - 4;
            extra.extend_from_slice(&ALIGN_EXTRA_ID.to_le_bytes());
            extra.extend_from_slice(&(zero_bytes as u16).to_le_bytes());
            extra.resize(extra.len() + zero_bytes, 0);
        }
    }
    if *out_pos > u32::MAX as usize {
        return Err("Merged APK exceeds 4GB ZIP32 limit".to_string());
    }
    let crc = crc32fast::hash(data);
    let size = data.len() as u32;
    let local_off = *out_pos as u32;

    let mut lfh = [0u8; 30];
    lfh[0..4].copy_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
    lfh[4..6].copy_from_slice(&20u16.to_le_bytes()); // version needed
    lfh[14..18].copy_from_slice(&crc.to_le_bytes());
    lfh[18..22].copy_from_slice(&size.to_le_bytes());
    lfh[22..26].copy_from_slice(&size.to_le_bytes());
    lfh[26..28].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    lfh[28..30].copy_from_slice(&(extra.len() as u16).to_le_bytes());

    w.write_all(&lfh).map_err(|e| e.to_string())?;
    w.write_all(name_bytes).map_err(|e| e.to_string())?;
    w.write_all(&extra).map_err(|e| e.to_string())?;
    w.write_all(data).map_err(|e| e.to_string())?;
    *out_pos += 30 + name_bytes.len() + extra.len() + data.len();

    Ok((local_off, crc, size))
}

fn build_stored_cd_hdr(crc: u32, size: u32, name_len: usize, local_off: u32) -> [u8; 46] {
    let mut hdr = [0u8; 46];
    hdr[0..4].copy_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
    hdr[4..6].copy_from_slice(&20u16.to_le_bytes()); // version made by
    hdr[6..8].copy_from_slice(&20u16.to_le_bytes()); // version needed
    hdr[16..20].copy_from_slice(&crc.to_le_bytes());
    hdr[20..24].copy_from_slice(&size.to_le_bytes());
    hdr[24..28].copy_from_slice(&size.to_le_bytes());
    hdr[28..30].copy_from_slice(&(name_len as u16).to_le_bytes());
    hdr[42..46].copy_from_slice(&local_off.to_le_bytes());
    hdr
}

/// High-speed Rust split-APK merger.
/// - `split_paths[0]` is treated as `base.apk`.
/// - Sanitizes `AndroidManifest.xml` split flags in-place (exact same-length replacement).
/// - Merges secondary `resources.arsc` tables in pure Rust (`arsc_merge`). If an obfuscated/corrupt
///   ARSC fails to merge, returns `FALLBACK_ARSC` so Java REAndroid handles it safely.
/// - Strips conflicting `META-INF/*` signature files and auto-renumbers colliding `classes*.dex`.
/// - 16 KB page-aligns uncompressed `.so` native libs and 4-byte aligns `resources.arsc`.
pub fn merge_split_apks_raw(split_paths: &[String], dst_path: &str) -> Result<String, String> {
    if split_paths.is_empty() {
        return Err("No split APK paths provided".to_string());
    }

    // Open and mmap all split APKs once.
    let mut mmaps: Vec<Mmap> = Vec::with_capacity(split_paths.len());
    for path in split_paths {
        let file = File::open(path).map_err(|e| format!("Open failed ({path}): {e}"))?;
        let meta = file.metadata().map_err(|e| e.to_string())?;
        if meta.len() < 22 || meta.len() > crate::MAX_ENGINE_MMAP_BYTES {
            return Err(format!("Split APK size out of mmap range: {path}"));
        }
        // SAFETY: Read-only mmap bounded by MAX_ENGINE_MMAP_BYTES.
        let mmap = unsafe { Mmap::map(&file) }.map_err(|e| e.to_string())?;
        mmaps.push(mmap);
    }

    // Check if any secondary split carries its own resources.arsc and merge in pure Rust.
    let mut secondary_arscs: Vec<Vec<u8>> = Vec::new();
    for mmap in mmaps.iter().skip(1) {
        if let Some(res) = extract_entry_bytes(&mmap[..], "resources.arsc") {
            match res {
                Ok(bytes) => secondary_arscs.push(bytes),
                Err(_) => return Ok("FALLBACK_ARSC".to_string()),
            }
        }
    }

    let mut arsc_warn = false;
    let merged_arsc: Option<Vec<u8>> = if !secondary_arscs.is_empty() {
        match extract_entry_bytes(&mmaps[0][..], "resources.arsc") {
            Some(Ok(base_arsc)) => match crate::arsc_merge::merge_arsc(&base_arsc, &secondary_arscs) {
                Ok(bytes) => Some(bytes),
                Err(_) => {
                    arsc_warn = true;
                    None
                }
            },
            _ => {
                arsc_warn = true;
                None
            }
        }
    } else {
        None
    };

    let out_file = File::create(dst_path).map_err(|e| e.to_string())?;
    let mut w = BufWriter::with_capacity(512 * 1024, out_file);

    struct NewCdEntry {
        cd_hdr: [u8; 46],
        name: Vec<u8>,
        extra: Vec<u8>,
        comment: Vec<u8>,
        local_offset: u32,
    }

    let mut seen: HashSet<String> = HashSet::with_capacity(512);
    let mut new_cd: Vec<NewCdEntry> = Vec::with_capacity(512);
    let mut next_dex_idx: usize = 2;
    let mut dex_count: usize = 0;
    let mut aligned_count: usize = 0;
    let mut arsc_merged_flag: bool = false;
    let mut sanitized_count: usize = 0;
    let mut pairip_detected: bool = false;
    let mut out_pos: usize = 0;

    for (split_idx, mmap) in mmaps.iter().enumerate() {
        let src = &mmap[..];
        let (cd_off, cd_end) = crate::dex::find_zip_cd_range_pub(src)?;
        let mut p = cd_off;

        while p + 46 <= cd_end && src[p..p + 4] == [0x50, 0x4B, 0x01, 0x02] {
            let method = u16_le(src, p + 10).unwrap_or(0);
            let comp_size = u32_le(src, p + 20).unwrap_or(0) as usize;
            let uncomp_size = u32_le(src, p + 24).unwrap_or(0) as usize;
            let name_len = u16_le(src, p + 28).unwrap_or(0) as usize;
            let extra_len = u16_le(src, p + 30).unwrap_or(0) as usize;
            let comment_len = u16_le(src, p + 32).unwrap_or(0) as usize;
            let lfh_off = u32_le(src, p + 42).unwrap_or(0) as usize;

            let cd_entry_end = p + 46 + name_len + extra_len + comment_len;
            if cd_entry_end > cd_end {
                return Err("Corrupt ZIP Central Directory entry".to_string());
            }

            let raw_name = &src[p + 46..p + 46 + name_len];
            let orig_name = String::from_utf8_lossy(raw_name).into_owned();
            let cd_extra_start = p + 46 + name_len;
            let cd_comment_start = cd_extra_start + extra_len;
            let cd_raw_hdr = &src[p..p + 46];
            let cd_extra_slice = &src[cd_extra_start..cd_comment_start];
            let cd_comment_slice = &src[cd_comment_start..cd_entry_end];
            p = cd_entry_end;

            if orig_name.ends_with('/') || is_signature_entry(&orig_name) || orig_name == "stamp-cert-sha256" {
                continue;
            }
            if orig_name.to_ascii_lowercase().contains("pairip") {
                pairip_detected = true;
            }
            if split_idx >= 1
                && (orig_name == "AndroidManifest.xml"
                    || orig_name == "resources.arsc")
            {
                continue;
            }

            // Replace base AndroidManifest.xml with split-flag-sanitized version
            if split_idx == 0 && orig_name == "AndroidManifest.xml" {
                let lfh_name_len = u16_le(src, lfh_off + 26).unwrap_or(0) as usize;
                let lfh_extra_len = u16_le(src, lfh_off + 28).unwrap_or(0) as usize;
                let payload_start = lfh_off + 30 + lfh_name_len + lfh_extra_len;
                let payload_end = payload_start.saturating_add(comp_size);
                if payload_end <= src.len() {
                    if let Ok(raw_xml) = inflate_entry(&src[payload_start..payload_end], method, uncomp_size) {
                        let (sanitized, rep_cnt) = crate::manifest_sanitize::sanitize_axml_with_report(&raw_xml);
                        sanitized_count += rep_cnt;
                        let (loc, crc, sz) = write_stored_entry(&mut w, &mut out_pos, "AndroidManifest.xml", &sanitized, 0)?;
                        let cd_hdr = build_stored_cd_hdr(crc, sz, orig_name.len(), loc);
                        new_cd.push(NewCdEntry {
                            cd_hdr,
                            name: orig_name.into_bytes(),
                            extra: Vec::new(),
                            comment: Vec::new(),
                            local_offset: loc,
                        });
                        seen.insert("AndroidManifest.xml".to_string());
                        continue;
                    }
                }
            }

            // Replace base resources.arsc with pure-Rust merged resources.arsc when available
            if split_idx == 0 && orig_name == "resources.arsc" {
                if let Some(ref merged) = merged_arsc {
                    let (loc, crc, sz) = write_stored_entry(&mut w, &mut out_pos, "resources.arsc", merged, 4)?;
                    let cd_hdr = build_stored_cd_hdr(crc, sz, orig_name.len(), loc);
                    new_cd.push(NewCdEntry {
                        cd_hdr,
                        name: orig_name.into_bytes(),
                        extra: Vec::new(),
                        comment: Vec::new(),
                        local_offset: loc,
                    });
                    seen.insert("resources.arsc".to_string());
                    aligned_count += 1;
                    arsc_merged_flag = true;
                    continue;
                }
            }

            let final_name = if is_dex_entry(&orig_name) {
                dex_count += 1;
                if split_idx == 0 || !seen.contains(&orig_name) {
                    seen.insert(orig_name.clone());
                    orig_name
                } else {
                    while seen.contains(&format!("classes{next_dex_idx}.dex")) {
                        next_dex_idx += 1;
                    }
                    let renamed = format!("classes{next_dex_idx}.dex");
                    next_dex_idx += 1;
                    seen.insert(renamed.clone());
                    renamed
                }
            } else if !seen.insert(orig_name.clone()) {
                continue;
            } else {
                orig_name
            };

            if lfh_off + 30 > src.len() || src[lfh_off..lfh_off + 4] != [0x50, 0x4B, 0x03, 0x04] {
                return Err(format!("Corrupt Local File Header for {final_name}"));
            }
            let lfh_flags = u16_le(src, lfh_off + 6).unwrap_or(0);
            let lfh_name_len = u16_le(src, lfh_off + 26).unwrap_or(0) as usize;
            let lfh_extra_len = u16_le(src, lfh_off + 28).unwrap_or(0) as usize;
            let payload_start = lfh_off + 30 + lfh_name_len + lfh_extra_len;
            let Some(payload_end) = payload_start.checked_add(comp_size) else {
                return Err(format!("Payload overflow for {final_name}"));
            };
            if payload_end > src.len() {
                return Err(format!("Payload out of bounds for {final_name}"));
            }

            let final_name_bytes = final_name.as_bytes();
            let mut clean_extra = strip_align_extra(&src[lfh_off + 30 + lfh_name_len..payload_start]);
            let align = required_align(&final_name, method);
            if align > 1 {
                let base_payload_off = out_pos + 30 + final_name_bytes.len() + clean_extra.len();
                let rem = base_payload_off % align;
                if rem != 0 {
                    let mut pad = align - rem;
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
                return Err("Merged APK exceeds 4GB ZIP32 limit".to_string());
            }
            let this_local_off = out_pos as u32;

            let mut lfh = [0u8; 30];
            lfh.copy_from_slice(&src[lfh_off..lfh_off + 30]);
            lfh[26..28].copy_from_slice(&(final_name_bytes.len() as u16).to_le_bytes());
            lfh[28..30].copy_from_slice(&(clean_extra.len() as u16).to_le_bytes());

            w.write_all(&lfh).map_err(|e| e.to_string())?;
            w.write_all(final_name_bytes).map_err(|e| e.to_string())?;
            w.write_all(&clean_extra).map_err(|e| e.to_string())?;
            w.write_all(&src[payload_start..payload_end]).map_err(|e| e.to_string())?;
            out_pos += 30 + final_name_bytes.len() + clean_extra.len() + comp_size;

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

            let mut cd_hdr = [0u8; 46];
            cd_hdr.copy_from_slice(cd_raw_hdr);
            new_cd.push(NewCdEntry {
                cd_hdr,
                name: final_name_bytes.to_vec(),
                extra: strip_align_extra(cd_extra_slice),
                comment: cd_comment_slice.to_vec(),
                local_offset: this_local_off,
            });
        }
    }

    let new_cd_start = out_pos as u32;
    let total_entries = new_cd.len();
    for entry in &new_cd {
        let mut hdr = entry.cd_hdr;
        hdr[28..30].copy_from_slice(&(entry.name.len() as u16).to_le_bytes());
        hdr[30..32].copy_from_slice(&(entry.extra.len() as u16).to_le_bytes());
        hdr[42..46].copy_from_slice(&entry.local_offset.to_le_bytes());
        w.write_all(&hdr).map_err(|e| e.to_string())?;
        w.write_all(&entry.name).map_err(|e| e.to_string())?;
        w.write_all(&entry.extra).map_err(|e| e.to_string())?;
        w.write_all(&entry.comment).map_err(|e| e.to_string())?;
        out_pos += 46 + entry.name.len() + entry.extra.len() + entry.comment.len();
    }

    let new_cd_size = (out_pos as u32).saturating_sub(new_cd_start);
    let count16 = total_entries.min(u16::MAX as usize) as u16;
    let mut eocd = [0u8; 22];
    eocd[0..4].copy_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    eocd[8..10].copy_from_slice(&count16.to_le_bytes());
    eocd[10..12].copy_from_slice(&count16.to_le_bytes());
    eocd[12..16].copy_from_slice(&new_cd_size.to_le_bytes());
    eocd[16..20].copy_from_slice(&new_cd_start.to_le_bytes());
    w.write_all(&eocd).map_err(|e| e.to_string())?;
    w.flush().map_err(|e| e.to_string())?;

    let mode = if arsc_merged_flag {
        "ARSC_MERGED"
    } else if arsc_warn {
        "BASE_ARSC_KEPT"
    } else {
        "RAW"
    };
    let warn_tag = if arsc_warn { ";WARN=ARSC_MERGE_SKIPPED" } else { "" };
    Ok(format!("OK;MODE={mode};ENTRIES={total_entries};DEX={dex_count};ALIGNED={aligned_count};SANITIZED={sanitized_count};PAIRIP={pairip_detected}{warn_tag}"))
}
