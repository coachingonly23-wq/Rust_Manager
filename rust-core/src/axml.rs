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

fn read_str_pool(chunk: &[u8]) -> Vec<String> {
    if chunk.len() < 28 {
        return Vec::new();
    }
    let str_count = u32_le(chunk, 8).unwrap_or(0) as usize;
    let flags = u32_le(chunk, 16).unwrap_or(0);
    let strings_start = u32_le(chunk, 20).unwrap_or(0) as usize;
    let is_utf8 = (flags & 0x100) != 0;
    let offsets_base = 28usize;

    let mut pool = Vec::with_capacity(str_count.min(4096));
    for i in 0..str_count.min(16384) {
        let Some(rel) = u32_le(chunk, offsets_base + i * 4) else {
            pool.push(String::new());
            continue;
        };
        let pos = strings_start + rel as usize;
        if pos >= chunk.len() {
            pool.push(String::new());
            continue;
        }
        if is_utf8 {
            let mut p = pos;
            // Skip char_len + byte_len varints (1 or 2 bytes each)
            for _ in 0..2 {
                if let Some(&b0) = chunk.get(p) {
                    p += if (b0 & 0x80) != 0 { 2 } else { 1 };
                }
            }
            let end = chunk.get(p..).and_then(|s| memchr::memchr(0, s)).map(|k| p + k).unwrap_or(chunk.len());
            pool.push(String::from_utf8_lossy(&chunk[p.min(chunk.len())..end]).into_owned());
        } else {
            let mut p = pos;
            let len16 = u16_le(chunk, p).unwrap_or(0) as usize;
            let char_len = if (len16 & 0x8000) != 0 {
                let lo = u16_le(chunk, p + 2).unwrap_or(0) as usize;
                p += 4;
                ((len16 & 0x7FFF) << 16) | lo
            } else {
                p += 2;
                len16
            };
            let byte_end = (p + char_len * 2).min(chunk.len());
            let mut u16s = Vec::with_capacity(char_len.min(512));
            let mut q = p;
            while q + 1 < byte_end && u16s.len() < 512 {
                u16s.push(u16::from_le_bytes([chunk[q], chunk[q + 1]]));
                q += 2;
            }
            pool.push(String::from_utf16_lossy(&u16s));
        }
    }
    pool
}

/// Fast zero-allocation read-only AXML AndroidManifest parser.
/// Accepts either raw `AndroidManifest.xml` bytes or an APK buffer (extracts AndroidManifest.xml in RAM).
pub fn read_manifest_quick(input: &[u8]) -> Result<String, String> {
    let mut xml_buf = Vec::new();
    let axml: &[u8] = if input.len() >= 8 && u16_le(input, 0) == Some(0x0003) {
        input
    } else if input.len() >= 4 && &input[0..4] == b"PK\x03\x04" {
        let (cd_off, cd_end) = crate::dex::find_zip_cd_range_pub(input)?;
        let mut found = None;
        let mut p = cd_off;
        while p + 46 <= cd_end && input[p..p + 4] == [0x50, 0x4B, 0x01, 0x02] {
            let method = u16_le(input, p + 10).unwrap_or(0);
            let comp_size = u32_le(input, p + 20).unwrap_or(0) as usize;
            let name_len = u16_le(input, p + 28).unwrap_or(0) as usize;
            let extra_len = u16_le(input, p + 30).unwrap_or(0) as usize;
            let comment_len = u16_le(input, p + 32).unwrap_or(0) as usize;
            let lfh_off = u32_le(input, p + 42).unwrap_or(0) as usize;
            let next_p = p + 46 + name_len + extra_len + comment_len;
            if next_p > cd_end { break; }
            if &input[p + 46..p + 46 + name_len] == b"AndroidManifest.xml"
                && lfh_off + 30 <= input.len()
                && input[lfh_off..lfh_off + 4] == [0x50, 0x4B, 0x03, 0x04]
            {
                let ln = u16_le(input, lfh_off + 26).unwrap_or(0) as usize;
                let le = u16_le(input, lfh_off + 28).unwrap_or(0) as usize;
                let ps = lfh_off + 30 + ln + le;
                if let Some(payload) = input.get(ps..ps.saturating_add(comp_size)) {
                    if method == 0 {
                        xml_buf.extend_from_slice(payload);
                        found = Some(());
                    } else if method == 8 {
                        let dec = DeflateDecoder::new(payload);
                        if dec.take(8 * 1024 * 1024).read_to_end(&mut xml_buf).is_ok() {
                            found = Some(());
                        }
                    }
                }
                break;
            }
            p = next_p;
        }
        if found.is_none() {
            return Err("AndroidManifest.xml not found in APK".to_string());
        }
        &xml_buf
    } else {
        return Err("Not a valid APK or binary AXML".to_string());
    };

    if axml.len() < 8 || u16_le(axml, 0) != Some(0x0003) {
        return Err("Invalid AXML header".to_string());
    }

    let mut pos = u16_le(axml, 2).unwrap_or(8) as usize;
    let mut pool: Vec<String> = Vec::new();
    let mut pkg = String::new();
    let mut ver_name = String::new();
    let mut ver_code = String::new();
    let mut min_sdk = String::new();
    let mut target_sdk = String::new();
    let mut app_class = String::new();
    let mut launcher = String::new();
    let mut debuggable = String::new();
    let mut extract_native = String::new();
    let mut cur_comp_tag = String::new();
    let mut cur_comp_name = String::new();
    let mut cur_comp_exported = false;
    let mut cur_comp_has_filter = false;
    let mut cur_comp_is_main = false;
    let mut act_count: usize = 0;
    let mut svc_count: usize = 0;
    let mut rcv_count: usize = 0;
    let mut prov_count: usize = 0;
    let mut missing_exported: usize = 0;
    let mut perms: BTreeSet<String> = BTreeSet::new();

    while pos + 8 <= axml.len() {
        let c_type = u16_le(axml, pos).unwrap_or(0);
        let c_hdr = u16_le(axml, pos + 2).unwrap_or(8) as usize;
        let c_size = u32_le(axml, pos + 4).unwrap_or(0) as usize;
        if c_size < 8 || pos + c_size > axml.len() {
            break;
        }
        if c_type == 0x0001 && pool.is_empty() {
            pool = read_str_pool(&axml[pos..pos + c_size]);
        } else if c_type == 0x0102 && pos + c_hdr + 20 <= axml.len() {
            let name_idx = u32_le(axml, pos + 20).unwrap_or(u32::MAX) as usize;
            let tag = pool.get(name_idx).map(String::as_str).unwrap_or("");
            let attr_start = u16_le(axml, pos + 24).unwrap_or(20) as usize;
            let attr_size = u16_le(axml, pos + 26).unwrap_or(20) as usize;
            let attr_count = u16_le(axml, pos + 28).unwrap_or(0) as usize;
            let base = pos + 16 + attr_start;
            for i in 0..attr_count.min(32) {
                let ao = base + i * attr_size;
                if ao + 20 > pos + c_size { break; }
                let aname_idx = u32_le(axml, ao + 4).unwrap_or(u32::MAX) as usize;
                let aval_str_idx = u32_le(axml, ao + 8).unwrap_or(u32::MAX) as usize;
                let val_type = axml.get(ao + 15).copied().unwrap_or(0);
                let val_data = u32_le(axml, ao + 16).unwrap_or(0);
                let aname = pool.get(aname_idx).map(String::as_str).unwrap_or("");
                let val_str = if aval_str_idx != u32::MAX as usize {
                    pool.get(aval_str_idx).cloned().unwrap_or_default()
                } else if val_type == 0x10 || val_type == 0x11 {
                    (val_data as i32).to_string()
                } else if val_type == 0x12 {
                    if val_data != 0 { "true".to_string() } else { "false".to_string() }
                } else {
                    String::new()
                };
                match (tag, aname) {
                    ("manifest", "package") => pkg = val_str,
                    ("manifest", "versionCode") => ver_code = val_str,
                    ("manifest", "versionName") => ver_name = val_str,
                    ("uses-sdk", "minSdkVersion") => min_sdk = val_str,
                    ("uses-sdk", "targetSdkVersion") => target_sdk = val_str,
                    ("application", "name") if !val_str.is_empty() => app_class = val_str,
                    ("application", "debuggable") => debuggable = val_str,
                    ("application", "extractNativeLibs") => extract_native = val_str,
                    ("activity" | "activity-alias" | "service" | "receiver" | "provider", "name") => {
                        if !cur_comp_tag.is_empty() {
                            if cur_comp_has_filter && !cur_comp_exported {
                                missing_exported += 1;
                            }
                            if cur_comp_is_main
                                && launcher.is_empty()
                                && (cur_comp_tag == "activity" || cur_comp_tag == "activity-alias")
                            {
                                launcher = cur_comp_name.clone();
                            }
                        }
                        match tag {
                            "activity" | "activity-alias" => act_count += 1,
                            "service" => svc_count += 1,
                            "receiver" => rcv_count += 1,
                            "provider" => prov_count += 1,
                            _ => {}
                        }
                        cur_comp_tag.clear();
                        cur_comp_tag.push_str(tag);
                        cur_comp_name = val_str;
                        cur_comp_exported = false;
                        cur_comp_has_filter = false;
                        cur_comp_is_main = false;
                    }
                    ("activity" | "activity-alias" | "service" | "receiver" | "provider", "exported")
                        if cur_comp_tag == tag =>
                    {
                        cur_comp_exported = true;
                    }
                    ("action", "name") if !cur_comp_tag.is_empty() => {
                        cur_comp_has_filter = true;
                        if val_str == "android.intent.action.MAIN" {
                            cur_comp_is_main = true;
                        }
                    }
                    ("category", "name")
                        if val_str == "android.intent.category.LAUNCHER"
                            && !cur_comp_tag.is_empty()
                            && (cur_comp_tag == "activity" || cur_comp_tag == "activity-alias") =>
                    {
                        if launcher.is_empty() {
                            launcher = cur_comp_name.clone();
                        }
                    }
                    ("uses-permission", "name") if !val_str.is_empty() => {
                        perms.insert(val_str);
                    }
                    _ => {}
                }
            }
        }
        pos += c_size;
    }

    if !cur_comp_tag.is_empty() {
        if cur_comp_has_filter && !cur_comp_exported {
            missing_exported += 1;
        }
        if cur_comp_is_main
            && launcher.is_empty()
            && (cur_comp_tag == "activity" || cur_comp_tag == "activity-alias")
        {
            launcher = cur_comp_name;
        }
    }
    let mut out = String::with_capacity(768);
    let _ = writeln!(out, "PKG={pkg}");
    let _ = writeln!(out, "VER_CODE={ver_code}");
    let _ = writeln!(out, "VER_NAME={ver_name}");
    let _ = writeln!(out, "MIN_SDK={min_sdk}");
    let _ = writeln!(out, "TARGET_SDK={target_sdk}");
    let _ = writeln!(out, "APP_CLASS={app_class}");
    let _ = writeln!(out, "LAUNCHER={launcher}");
    let _ = writeln!(out, "DEBUGGABLE={debuggable}");
    let _ = writeln!(out, "EXTRACT_NATIVE={extract_native}");
    let _ = writeln!(
        out,
        "COMPONENTS=activities={act_count},services={svc_count},receivers={rcv_count},providers={prov_count}"
    );
    let _ = writeln!(out, "MISSING_EXPORTED={missing_exported}");
    for pm in perms {
        let _ = writeln!(out, "PERM\t{pm}");
    }
    Ok(out)
}
