use flate2::read::DeflateDecoder;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Read;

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

fn read_uleb128(b: &[u8], pos: &mut usize) -> usize {
    let mut result = 0usize;
    let mut shift = 0u32;
    for _ in 0..5 {
        let Some(&byte) = b.get(*pos) else { break };
        *pos += 1;
        result |= ((byte & 0x7F) as usize) << shift;
        if (byte & 0x80) == 0 {
            break;
        }
        shift += 7;
    }
    result
}

pub struct DexStats {
    pub dex_count: usize,
    pub total_classes: usize,
    pub total_methods: usize,
    pub total_strings: usize,
    pub billing_hits: BTreeSet<String>,
    pub drm_integrity_hits: BTreeSet<String>,
    pub ssl_hits: BTreeSet<String>,
    pub ad_hits: BTreeSet<String>,
    pub tamper_hits: BTreeSet<String>,
}

fn scan_dex_bytes(dex: &[u8], stats: &mut DexStats, max_per_kind: usize) {
    if dex.len() < 0x70 || &dex[0..4] != b"dex\n" {
        return;
    }
    stats.dex_count += 1;
    let str_ids_size = u32_le(dex, 0x38).unwrap_or(0) as usize;
    let str_ids_off = u32_le(dex, 0x3C).unwrap_or(0) as usize;
    let method_ids_size = u32_le(dex, 0x58).unwrap_or(0) as usize;
    let class_defs_size = u32_le(dex, 0x60).unwrap_or(0) as usize;

    stats.total_strings += str_ids_size;
    stats.total_methods += method_ids_size;
    stats.total_classes += class_defs_size;

    let limit = str_ids_size.min(250_000);
    for i in 0..limit {
        let Some(entry_off) = i.checked_mul(4).and_then(|x| str_ids_off.checked_add(x)) else { break };
        let Some(data_off) = u32_le(dex, entry_off).map(|x| x as usize) else { break };
        if data_off >= dex.len() { continue; }
        let mut p = data_off;
        let utf16_len = read_uleb128(dex, &mut p);
        if utf16_len < 4 || utf16_len > 220 || p >= dex.len() { continue; }
        let rest = &dex[p..];
        let nul = memchr::memchr(0, &rest[..rest.len().min(320)]).unwrap_or(0);
        if nul < 4 { continue; }
        let Ok(s) = std::str::from_utf8(&rest[..nul]) else { continue };
        classify_string(s, stats, max_per_kind);
    }
}

fn classify_string(s: &str, stats: &mut DexStats, cap: usize) {
    let lower = s.to_ascii_lowercase();
    if stats.billing_hits.len() < cap
        && (lower.contains("billingclient")
            || lower.contains("com/revenuecat/")
            || lower.contains("com/adapty/")
            || lower.contains("qonversion")
            || lower.contains("com/huawei/hms/iap")
            || lower.contains("querypurchasesasync")
            || lower.contains("launchbillingflow"))
    {
        stats.billing_hits.insert(s.to_string());
    } else if stats.drm_integrity_hits.len() < cap
        && (lower.contains("mediadrm")
            || lower.contains("integritymanager")
            || lower.contains("edef8ba9-79d6-4ace-a3c8-27dcd51d21ed")
            || lower.contains("com/pairip")
            || lower.contains("safetynet"))
    {
        stats.drm_integrity_hits.insert(s.to_string());
    } else if stats.ssl_hits.len() < cap
        && (lower.contains("certificatepinner")
            || lower.contains("x509trustmanager")
            || lower.contains("checkservertrusted")
            || lower.starts_with("sha256/"))
    {
        stats.ssl_hits.insert(s.to_string());
    } else if stats.ad_hits.len() < cap
        && (lower.contains("com/google/android/gms/ads")
            || lower.contains("com/applovin/")
            || lower.contains("com/ironsource/")
            || lower.contains("com/unity3d/ads"))
    {
        stats.ad_hits.insert(s.to_string());
    } else if stats.tamper_hits.len() < cap
        && (lower == "/system/bin/su"
            || lower == "frida"
            || lower.contains("frida-server")
            || lower == "xposed"
            || lower == "magisk"
            || lower.contains("isdebuggerconnected"))
    {
        stats.tamper_hits.insert(s.to_string());
    }
}

pub(crate) fn find_zip_cd_range_pub(data: &[u8]) -> Result<(usize, usize), String> {
    find_zip_cd_range(data)
}

fn dex_string_at<'a>(dex: &'a [u8], str_ids_size: usize, str_ids_off: usize, idx: usize) -> Option<&'a str> {
    if idx >= str_ids_size { return None; }
    let entry_off = idx.checked_mul(4).and_then(|x| str_ids_off.checked_add(x))?;
    let data_off = u32_le(dex, entry_off)? as usize;
    if data_off >= dex.len() { return None; }
    let mut p = data_off;
    let _utf16_len = read_uleb128(dex, &mut p);
    if p >= dex.len() { return None; }
    let rest = &dex[p..];
    let nul = memchr::memchr(0, &rest[..rest.len().min(512)]).unwrap_or(0);
    if nul == 0 { return None; }
    std::str::from_utf8(&rest[..nul]).ok()
}

fn dex_type_at<'a>(dex: &'a [u8], str_ids_size: usize, str_ids_off: usize, type_ids_size: usize, type_ids_off: usize, type_idx: usize) -> Option<&'a str> {
    if type_idx >= type_ids_size { return None; }
    let off = type_idx.checked_mul(4).and_then(|x| type_ids_off.checked_add(x))?;
    let s_idx = u32_le(dex, off)? as usize;
    dex_string_at(dex, str_ids_size, str_ids_off, s_idx)
}

fn for_each_dex_in_data<F: FnMut(&str, &[u8])>(data: &[u8], mut f: F) -> Result<(), String> {
    if data.len() >= 4 && &data[0..4] == b"dex\n" {
        f("classes.dex", data);
        return Ok(());
    }
    let (cd_off, cd_end) = find_zip_cd_range(data)?;
    let mut p = cd_off;
    let mut dex_buf = Vec::new();
    while p + 46 <= cd_end && data[p..p + 4] == [0x50, 0x4B, 0x01, 0x02] {
        let method = u16_le(data, p + 10).unwrap_or(0);
        let comp_size = u32_le(data, p + 20).unwrap_or(0) as usize;
        let uncomp_size = u32_le(data, p + 24).unwrap_or(0) as usize;
        let name_len = u16_le(data, p + 28).unwrap_or(0) as usize;
        let extra_len = u16_le(data, p + 30).unwrap_or(0) as usize;
        let comment_len = u16_le(data, p + 32).unwrap_or(0) as usize;
        let lfh_off = u32_le(data, p + 42).unwrap_or(0) as usize;

        let name_start = p + 46;
        let next_p = name_start + name_len + extra_len + comment_len;
        if next_p > cd_end { break; }

        let name = String::from_utf8_lossy(&data[name_start..name_start + name_len]);
        if name.starts_with("classes") && name.ends_with(".dex") && !name.contains('/')
            && uncomp_size <= 64 * 1024 * 1024
            && lfh_off + 30 <= data.len()
            && data[lfh_off..lfh_off + 4] == [0x50, 0x4B, 0x03, 0x04]
        {
            let lfh_name_len = u16_le(data, lfh_off + 26).unwrap_or(0) as usize;
            let lfh_extra_len = u16_le(data, lfh_off + 28).unwrap_or(0) as usize;
            let payload_start = lfh_off + 30 + lfh_name_len + lfh_extra_len;
            let payload_end = payload_start.saturating_add(comp_size);
            if let Some(payload) = data.get(payload_start..payload_end) {
                if method == 0 {
                    f(&name, payload);
                } else if method == 8 {
                    dex_buf.clear();
                    dex_buf.reserve(uncomp_size.min(16 * 1024 * 1024));
                    let dec = DeflateDecoder::new(payload);
                    if dec.take(64 * 1024 * 1024).read_to_end(&mut dex_buf).is_ok() {
                        f(&name, &dex_buf);
                    }
                }
            }
        }
        p = next_p;
    }
    Ok(())
}

/// Zero-copy Rust multi-DEX search across strings (mode 0), classes (mode 1), methods (mode 2), or fields (mode 3).
pub fn search_dex_or_apk_fast(data: &[u8], query: &str, mode: u8, match_case: bool, max_hits: usize) -> Result<String, String> {
    if query.is_empty() || max_hits == 0 {
        return Ok(String::new());
    }
    let q_cmp = if match_case { query.to_string() } else { query.to_ascii_lowercase() };
    let finder = memchr::memmem::Finder::new(q_cmp.as_bytes());
    let mut out = String::with_capacity(4096);
    let mut hits = 0usize;

    for_each_dex_in_data(data, |dex_name, dex| {
        if hits >= max_hits || dex.len() < 0x70 || &dex[0..4] != b"dex\n" { return; }
        let str_size = u32_le(dex, 0x38).unwrap_or(0) as usize;
        let str_off = u32_le(dex, 0x3C).unwrap_or(0) as usize;
        let type_size = u32_le(dex, 0x40).unwrap_or(0) as usize;
        let type_off = u32_le(dex, 0x44).unwrap_or(0) as usize;
        let field_size = u32_le(dex, 0x50).unwrap_or(0) as usize;
        let field_off = u32_le(dex, 0x54).unwrap_or(0) as usize;
        let method_size = u32_le(dex, 0x58).unwrap_or(0) as usize;
        let method_off = u32_le(dex, 0x5C).unwrap_or(0) as usize;
        let class_size = u32_le(dex, 0x60).unwrap_or(0) as usize;
        let class_off = u32_le(dex, 0x64).unwrap_or(0) as usize;

        let matches_query = |hay: &str| -> bool {
            if match_case {
                finder.find(hay.as_bytes()).is_some()
            } else {
                hay.to_ascii_lowercase().contains(&q_cmp)
            }
        };

        match mode {
            0 => {
                for i in 0..str_size.min(400_000) {
                    if hits >= max_hits { break; }
                    if let Some(s) = dex_string_at(dex, str_size, str_off, i) {
                        if matches_query(s) {
                            let clean = s.replace(['\n', '\r', '\t'], " ");
                            let _ = writeln!(out, "{dex_name}\tSTRING\t{clean}");
                            hits += 1;
                        }
                    }
                }
            }
            1 => {
                for i in 0..class_size.min(200_000) {
                    if hits >= max_hits { break; }
                    let Some(co) = i.checked_mul(32).and_then(|x| class_off.checked_add(x)) else { break };
                    let Some(t_idx) = u32_le(dex, co).map(|x| x as usize) else { break };
                    if let Some(cls) = dex_type_at(dex, str_size, str_off, type_size, type_off, t_idx) {
                        if matches_query(cls) {
                            let _ = writeln!(out, "{dex_name}\tCLASS\t{cls}");
                            hits += 1;
                        }
                    }
                }
            }
            2 => {
                for i in 0..method_size.min(350_000) {
                    if hits >= max_hits { break; }
                    let Some(mo) = i.checked_mul(8).and_then(|x| method_off.checked_add(x)) else { break };
                    let Some(cls_idx) = u16_le(dex, mo).map(|x| x as usize) else { break };
                    let Some(name_idx) = u32_le(dex, mo + 4).map(|x| x as usize) else { break };
                    let Some(mname) = dex_string_at(dex, str_size, str_off, name_idx) else { continue };
                    let cls = dex_type_at(dex, str_size, str_off, type_size, type_off, cls_idx).unwrap_or("");
                    if matches_query(mname) || matches_query(cls) {
                        let _ = writeln!(out, "{dex_name}\tMETHOD\t{cls}->{mname}()");
                        hits += 1;
                    }
                }
            }
            _ => {
                for i in 0..field_size.min(350_000) {
                    if hits >= max_hits { break; }
                    let Some(fo) = i.checked_mul(8).and_then(|x| field_off.checked_add(x)) else { break };
                    let Some(cls_idx) = u16_le(dex, fo).map(|x| x as usize) else { break };
                    let Some(type_idx) = u16_le(dex, fo + 2).map(|x| x as usize) else { break };
                    let Some(name_idx) = u32_le(dex, fo + 4).map(|x| x as usize) else { break };
                    let Some(fname) = dex_string_at(dex, str_size, str_off, name_idx) else { continue };
                    let cls = dex_type_at(dex, str_size, str_off, type_size, type_off, cls_idx).unwrap_or("");
                    let ftype = dex_type_at(dex, str_size, str_off, type_size, type_off, type_idx).unwrap_or("");
                    if matches_query(fname) || matches_query(cls) {
                        let _ = writeln!(out, "{dex_name}\tFIELD\t{cls}->{fname}:{ftype}");
                        hits += 1;
                    }
                }
            }
        }
    })?;

    Ok(out)
}

fn find_zip_cd_range(data: &[u8]) -> Result<(usize, usize), String> {
    if data.len() < 22 {
        return Err("File too small to be APK/ZIP".to_string());
    }
    let search_start = data.len().saturating_sub(65558);
    let mut eocd_off = None;
    for i in (search_start..=data.len() - 22).rev() {
        if data[i..i + 4] == [0x50, 0x4B, 0x05, 0x06] {
            eocd_off = Some(i);
            break;
        }
    }
    let eocd = eocd_off.ok_or("ZIP End-of-Central-Directory not found")?;
    let cd_size = u32_le(data, eocd + 12).unwrap_or(0) as usize;
    let cd_off = u32_le(data, eocd + 16).unwrap_or(0) as usize;
    let cd_end = cd_off.saturating_add(cd_size).min(data.len());
    Ok((cd_off, cd_end))
}

/// Scans an APK (via ZIP Central Directory) or single .dex file via zero-copy mmap.
pub fn scan_apk_or_dex(data: &[u8], max_per_kind: usize) -> Result<String, String> {
    let mut stats = DexStats {
        dex_count: 0,
        total_classes: 0,
        total_methods: 0,
        total_strings: 0,
        billing_hits: BTreeSet::new(),
        drm_integrity_hits: BTreeSet::new(),
        ssl_hits: BTreeSet::new(),
        ad_hits: BTreeSet::new(),
        tamper_hits: BTreeSet::new(),
    };

    for_each_dex_in_data(data, |_name, dex| scan_dex_bytes(dex, &mut stats, max_per_kind))?;

    let mut out = String::with_capacity(2048);
    let _ = writeln!(out, "DEX_COUNT={}", stats.dex_count);
    let _ = writeln!(out, "CLASSES={}", stats.total_classes);
    let _ = writeln!(out, "METHODS={}", stats.total_methods);
    let _ = writeln!(out, "STRINGS={}", stats.total_strings);
    append_set(&mut out, "BILLING", &stats.billing_hits);
    append_set(&mut out, "DRM_INT", &stats.drm_integrity_hits);
    append_set(&mut out, "SSL", &stats.ssl_hits);
    append_set(&mut out, "ADS", &stats.ad_hits);
    append_set(&mut out, "TAMPER", &stats.tamper_hits);
    Ok(out)
}

fn append_set(out: &mut String, tag: &str, set: &BTreeSet<String>) {
    for item in set {
        let _ = writeln!(out, "{tag}\t{item}");
    }
}

/// Checks Android 15/16 16 KB ELF PT_LOAD alignment for all 64-bit `.so` libraries directly from mmap'd APK.
/// Decompresses only the first <= 64 KiB header of each `.so` into RAM, avoiding temporary flash writes.
pub fn audit_apk_16kb_elf(data: &[u8]) -> Result<String, String> {
    let (cd_off, cd_end) = find_zip_cd_range(data)?;
    let mut out = String::with_capacity(1024);
    let mut hdr_buf = Vec::with_capacity(65536);
    let mut p = cd_off;
    while p + 46 <= cd_end && data[p..p + 4] == [0x50, 0x4B, 0x01, 0x02] {
        let method = u16_le(data, p + 10).unwrap_or(0);
        let comp_size = u32_le(data, p + 20).unwrap_or(0) as usize;
        let name_len = u16_le(data, p + 28).unwrap_or(0) as usize;
        let extra_len = u16_le(data, p + 30).unwrap_or(0) as usize;
        let comment_len = u16_le(data, p + 32).unwrap_or(0) as usize;
        let lfh_off = u32_le(data, p + 42).unwrap_or(0) as usize;

        let name_start = p + 46;
        let next_p = name_start + name_len + extra_len + comment_len;
        if next_p > cd_end { break; }

        let name = String::from_utf8_lossy(&data[name_start..name_start + name_len]);
        let is_64_so = name.ends_with(".so")
            && (name.starts_with("lib/arm64-v8a/") || name.starts_with("lib/x86_64/"));
        if is_64_so
            && lfh_off + 30 <= data.len()
            && data[lfh_off..lfh_off + 4] == [0x50, 0x4B, 0x03, 0x04]
        {
            let lfh_name_len = u16_le(data, lfh_off + 26).unwrap_or(0) as usize;
            let lfh_extra_len = u16_le(data, lfh_off + 28).unwrap_or(0) as usize;
            let payload_start = lfh_off + 30 + lfh_name_len + lfh_extra_len;
            let payload_end = payload_start.saturating_add(comp_size);
            if let Some(payload) = data.get(payload_start..payload_end) {
                let header_slice: Option<&[u8]> = if method == 0 {
                    Some(&payload[..payload.len().min(65536)])
                } else if method == 8 {
                    hdr_buf.clear();
                    let dec = DeflateDecoder::new(payload);
                    if dec.take(65536).read_to_end(&mut hdr_buf).is_ok() {
                        Some(&hdr_buf)
                    } else {
                        None
                    }
                } else {
                    None
                };
                match header_slice.map(crate::elf::min_pt_load_align) {
                    Some(Ok(Some(align))) if align >= 16384 => {
                        let _ = writeln!(out, "PASS\t{name} (p_align={align} B)");
                    }
                    Some(Ok(Some(align))) => {
                        let _ = writeln!(out, "FAIL\t{name} (p_align={align} B, needs >= 16384 B)");
                    }
                    Some(Ok(None)) => {
                        let _ = writeln!(out, "FAIL\t{name} (no PT_LOAD alignment)");
                    }
                    Some(Err(e)) => {
                        let _ = writeln!(out, "FAIL\t{name} (ELF parse error: {e})");
                    }
                    None => {
                        let _ = writeln!(out, "FAIL\t{name} (unsupported zip method {method})");
                    }
                }
            }
        }
        p = next_p;
    }
    Ok(out)
}

fn read_type_descriptor<'a>(
    dex: &'a [u8],
    str_ids_size: usize,
    str_ids_off: usize,
    type_ids_size: usize,
    type_ids_off: usize,
    type_idx: u32,
) -> Option<&'a str> {
    if type_idx == 0xFFFF_FFFF {
        return None;
    }
    let idx = type_idx as usize;
    if idx >= type_ids_size {
        return None;
    }
    let entry_off = idx.checked_mul(4).and_then(|x| type_ids_off.checked_add(x))?;
    let str_idx = u32_le(dex, entry_off)? as usize;
    dex_string_at(dex, str_ids_size, str_ids_off, str_idx)
}

/// Fast zero-allocation DEX class indexer across all `classes*.dex` entries in an APK.
/// Output format per line: `dex_name\tclass_descriptor\tsuper_descriptor\taccess_flags_hex`
fn append_dex_classes(dex_slice: &[u8], dex_label: &str, max_classes: usize, count: &mut usize, out: &mut String) {
    if dex_slice.len() < 0x70 || &dex_slice[0..4] != b"dex\n" {
        return;
    }
    let str_ids_size = u32_le(dex_slice, 0x38).unwrap_or(0) as usize;
    let str_ids_off = u32_le(dex_slice, 0x3C).unwrap_or(0) as usize;
    let type_ids_size = u32_le(dex_slice, 0x40).unwrap_or(0) as usize;
    let type_ids_off = u32_le(dex_slice, 0x44).unwrap_or(0) as usize;
    let class_defs_size = u32_le(dex_slice, 0x60).unwrap_or(0) as usize;
    let class_defs_off = u32_le(dex_slice, 0x64).unwrap_or(0) as usize;

    for i in 0..class_defs_size {
        if *count >= max_classes {
            break;
        }
        let Some(def_off) = i.checked_mul(32).and_then(|x| class_defs_off.checked_add(x)) else {
            break;
        };
        if def_off + 32 > dex_slice.len() {
            break;
        }
        let class_idx = u32_le(dex_slice, def_off).unwrap_or(0xFFFF_FFFF);
        let access_flags = u32_le(dex_slice, def_off + 4).unwrap_or(0);
        let super_idx = u32_le(dex_slice, def_off + 8).unwrap_or(0xFFFF_FFFF);

        let Some(cls_desc) = read_type_descriptor(
            dex_slice, str_ids_size, str_ids_off, type_ids_size, type_ids_off, class_idx,
        ) else {
            continue;
        };
        let super_desc = read_type_descriptor(
            dex_slice, str_ids_size, str_ids_off, type_ids_size, type_ids_off, super_idx,
        )
        .unwrap_or("");
        let _ = writeln!(out, "{dex_label}\t{cls_desc}\t{super_desc}\t{access_flags:x}");
        *count += 1;
    }
}

pub fn index_apk_dex_classes(data: &[u8], max_classes: usize) -> Result<String, String> {
    if max_classes == 0 {
        return Ok(String::new());
    }
    let mut out = String::with_capacity(64 * 1024);
    let mut count = 0usize;

    // Support standalone raw .dex files directly!
    if data.len() >= 0x70 && &data[0..4] == b"dex\n" {
        append_dex_classes(data, "classes.dex", max_classes, &mut count, &mut out);
        return Ok(out);
    }

    let (cd_off, cd_end) = find_zip_cd_range(data)?;
    let mut dex_buf: Vec<u8> = Vec::with_capacity(2 * 1024 * 1024);
    let mut p = cd_off;

    while p + 46 <= cd_end && data[p..p + 4] == [0x50, 0x4B, 0x01, 0x02] && count < max_classes {
        let method = u16_le(data, p + 10).unwrap_or(0);
        let comp_size = u32_le(data, p + 20).unwrap_or(0) as usize;
        let name_len = u16_le(data, p + 28).unwrap_or(0) as usize;
        let extra_len = u16_le(data, p + 30).unwrap_or(0) as usize;
        let comment_len = u16_le(data, p + 32).unwrap_or(0) as usize;
        let lfh_off = u32_le(data, p + 42).unwrap_or(0) as usize;

        let name_start = p + 46;
        let next_p = name_start + name_len + extra_len + comment_len;
        if next_p > cd_end {
            break;
        }
        let name = String::from_utf8_lossy(&data[name_start..name_start + name_len]);
        let is_dex = name.starts_with("classes") && name.ends_with(".dex") && !name.contains('/');
        p = next_p;
        if !is_dex {
            continue;
        }
        if lfh_off + 30 > data.len() || data[lfh_off..lfh_off + 4] != [0x50, 0x4B, 0x03, 0x04] {
            continue;
        }
        let lfh_name_len = u16_le(data, lfh_off + 26).unwrap_or(0) as usize;
        let lfh_extra_len = u16_le(data, lfh_off + 28).unwrap_or(0) as usize;
        let payload_start = lfh_off + 30 + lfh_name_len + lfh_extra_len;
        let Some(payload_end) = payload_start.checked_add(comp_size) else { continue };
        let Some(payload) = data.get(payload_start..payload_end) else { continue };

        let dex_slice: &[u8] = if method == 0 {
            payload
        } else if method == 8 {
            dex_buf.clear();
            let dec = DeflateDecoder::new(payload);
            if dec.take(64 * 1024 * 1024).read_to_end(&mut dex_buf).is_err() {
                continue;
            }
            &dex_buf
        } else {
            continue;
        };

        append_dex_classes(dex_slice, &name, max_classes, &mut count, &mut out);
    }
    Ok(out)
}
