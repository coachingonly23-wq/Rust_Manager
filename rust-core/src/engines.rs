use flate2::read::DeflateDecoder;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

const MAX_ENTRY_BYTES: u64 = 48 * 1024 * 1024;
const MAX_TOTAL_DUMP_BYTES: u64 = 64 * 1024 * 1024;
const MAX_DUMP_FILES: usize = 160;
const MAX_STRINGS: usize = 2500;

#[derive(Clone)]
struct ZipEntryMeta {
    name: String,
    method: u16,
    comp_size: usize,
    uncomp_size: usize,
    lfh_offset: usize,
}

fn u16_le(b: &[u8], o: usize) -> Option<u16> {
    let s = b.get(o..o + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn u32_le(b: &[u8], o: usize) -> Option<u32> {
    let s = b.get(o..o + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64_le(b: &[u8], o: usize) -> Option<u64> {
    let s = b.get(o..o + 8)?;
    Some(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let max_back = data.len().min(65557);
    let start = data.len() - max_back;
    let mut i = data.len() - 22;
    loop {
        if data[i..i + 4] == [0x50, 0x4b, 0x05, 0x06] {
            return Some(i);
        }
        if i == start {
            break;
        }
        i -= 1;
    }
    None
}

fn list_zip_entries(data: &[u8]) -> Result<Vec<ZipEntryMeta>, String> {
    let eocd = find_eocd(data).ok_or_else(|| "Invalid ZIP/APK (missing EOCD)".to_string())?;
    let total_entries = u16_le(data, eocd + 10).unwrap_or(0) as usize;
    let cd_offset = u32_le(data, eocd + 16).ok_or_else(|| "Bad CD offset".to_string())? as usize;
    let cd_size = u32_le(data, eocd + 12).ok_or_else(|| "Bad CD size".to_string())? as usize;
    let cd_end = cd_offset.saturating_add(cd_size).min(data.len());
    let mut out = Vec::with_capacity(total_entries.min(4096));
    let mut p = cd_offset;
    while p + 46 <= cd_end {
        if data.get(p..p + 4) != Some(&[0x50, 0x4b, 0x01, 0x02]) {
            break;
        }
        let method = u16_le(data, p + 10).unwrap_or(0);
        let comp_size = u32_le(data, p + 20).unwrap_or(0) as usize;
        let uncomp_size = u32_le(data, p + 24).unwrap_or(0) as usize;
        let name_len = u16_le(data, p + 28).unwrap_or(0) as usize;
        let extra_len = u16_le(data, p + 30).unwrap_or(0) as usize;
        let comment_len = u16_le(data, p + 32).unwrap_or(0) as usize;
        let lfh_offset = u32_le(data, p + 42).unwrap_or(0) as usize;
        let next_p = p
            .saturating_add(46)
            .saturating_add(name_len)
            .saturating_add(extra_len)
            .saturating_add(comment_len);
        if next_p > data.len() {
            break;
        }
        if let Some(nb) = data.get(p + 46..p + 46 + name_len) {
            let name = String::from_utf8_lossy(nb).into_owned();
            if !name.ends_with('/') {
                out.push(ZipEntryMeta {
                    name,
                    method,
                    comp_size,
                    uncomp_size,
                    lfh_offset,
                });
            }
        }
        p = next_p;
    }
    Ok(out)
}

fn read_zip_entry(data: &[u8], e: &ZipEntryMeta, limit_bytes: u64) -> Option<Vec<u8>> {
    if e.lfh_offset + 30 > data.len() {
        return None;
    }
    if data.get(e.lfh_offset..e.lfh_offset + 4) != Some(&[0x50, 0x4b, 0x03, 0x04]) {
        return None;
    }
    let ln = u16_le(data, e.lfh_offset + 26)? as usize;
    let le = u16_le(data, e.lfh_offset + 28)? as usize;
    let start = e.lfh_offset.checked_add(30)?.checked_add(ln)?.checked_add(le)?;
    let end = start.checked_add(e.comp_size)?;
    let payload = data.get(start..end)?;
    if e.method == 0 {
        let cap = (payload.len() as u64).min(limit_bytes) as usize;
        Some(payload[..cap].to_vec())
    } else if e.method == 8 {
        let mut buf = Vec::with_capacity((e.uncomp_size as u64).min(limit_bytes).min(4 * 1024 * 1024) as usize);
        let dec = DeflateDecoder::new(payload);
        if dec.take(limit_bytes).read_to_end(&mut buf).is_ok() {
            Some(buf)
        } else {
            None
        }
    } else {
        None
    }
}

fn safe_rel_path(raw: &str) -> Option<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                let sanitized: String = s
                    .chars()
                    .map(|c| match c {
                        '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0' => '_',
                        _ => c,
                    })
                    .collect();
                if !sanitized.is_empty() && sanitized != "." && sanitized != ".." {
                    clean.push(sanitized);
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if clean.as_os_str().is_empty() {
        None
    } else {
        Some(clean)
    }
}

fn write_safe_file(root: &Path, rel: &str, bytes: &[u8]) -> Option<PathBuf> {
    let safe = safe_rel_path(rel)?;
    let dst = root.join(safe);
    if let Some(parent) = dst.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(&dst, bytes).ok()?;
    Some(dst)
}

fn extract_ascii_strings(bytes: &[u8], min_len: usize, max_count: usize) -> String {
    let mut out = String::new();
    let mut cur = Vec::with_capacity(128);
    let mut count = 0usize;
    for &b in bytes {
        if (0x20..=0x7e).contains(&b) {
            if cur.len() < 180 {
                cur.push(b);
            }
        } else {
            if cur.len() >= min_len {
                if let Ok(s) = std::str::from_utf8(&cur) {
                    let trimmed = s.trim();
                    if trimmed.len() >= min_len {
                        let _ = writeln!(out, "{trimmed}");
                        count += 1;
                        if count >= max_count {
                            break;
                        }
                    }
                }
            }
            cur.clear();
        }
    }
    if count < max_count && cur.len() >= min_len {
        if let Ok(s) = std::str::from_utf8(&cur) {
            let trimmed = s.trim();
            if trimmed.len() >= min_len {
                let _ = writeln!(out, "{trimmed}");
            }
        }
    }
    out
}

fn parse_il2cpp_metadata_summary(bytes: &[u8]) -> String {
    let Some(magic) = u32_le(bytes, 0) else {
        return "Invalid metadata (truncated)".to_string();
    };
    if magic != 0xFAB1_1BAF {
        return format!("Encrypted/obfuscated metadata header (magic=0x{magic:08X})");
    }
    let version = u32_le(bytes, 4).unwrap_or(0);
    let str_lit_count = u32_le(bytes, 12).unwrap_or(0) / 8;
    let str_lit_data_size = u32_le(bytes, 20).unwrap_or(0);
    let str_size = u32_le(bytes, 28).unwrap_or(0);
    format!(
        "magic=0xFAB11BAF, metadata_v={version}, string_literals~{str_lit_count}, literal_bytes={str_lit_data_size}, strings_bytes={str_size}"
    )
}

struct GodotPckInfo {
    pack_ver: u32,
    major: u32,
    minor: u32,
    patch: u32,
    file_base: u64,
    encrypted_dir: bool,
    file_count: usize,
    entries: Vec<(String, u64, u64, bool)>,
}

fn parse_godot_pck_header(bytes: &[u8]) -> Option<GodotPckInfo> {
    if bytes.len() < 24 || &bytes[0..4] != b"GDPC" {
        return None;
    }
    let pack_ver = u32_le(bytes, 4)?;
    let major = u32_le(bytes, 8)?;
    let minor = u32_le(bytes, 12)?;
    let patch = u32_le(bytes, 16)?;
    let mut off = 20usize;
    let mut file_base: u64 = 0;
    let mut encrypted_dir = false;
    if pack_ver >= 2 {
        // Godot 4 format: flags (u32) + file_base (u64) + 16 reserved u32 (64 bytes)
        let flags = u32_le(bytes, off).unwrap_or(0);
        encrypted_dir = (flags & 1) != 0;
        file_base = u64_le(bytes, off + 4).unwrap_or(0);
        off += 4 + 8 + 64;
    } else {
        // Godot 3 format: 16 reserved u32 (64 bytes)
        off += 64;
    }
    if encrypted_dir {
        return Some(GodotPckInfo {
            pack_ver,
            major,
            minor,
            patch,
            file_base,
            encrypted_dir: true,
            file_count: 0,
            entries: Vec::new(),
        });
    }
    let file_count = u32_le(bytes, off)? as usize;
    off += 4;
    let mut entries = Vec::with_capacity(file_count.min(4096));
    let cap = file_count.min(8000);
    for _ in 0..cap {
        let Some(path_len) = u32_le(bytes, off) else { break };
        off += 4;
        let path_len = path_len as usize;
        if path_len == 0 || path_len > 1024 || off + path_len + 32 > bytes.len() {
            break;
        }
        let raw_path = String::from_utf8_lossy(&bytes[off..off + path_len])
            .trim_end_matches('\0')
            .to_string();
        off += path_len;
        let file_off = u64_le(bytes, off).unwrap_or(0);
        let file_size = u64_le(bytes, off + 8).unwrap_or(0);
        off += 16 + 16; // offset(8) + size(8) + md5(16)
        let mut entry_encrypted = false;
        if pack_ver >= 2 {
            if off + 4 > bytes.len() {
                break;
            }
            let eflags = u32_le(bytes, off).unwrap_or(0);
            entry_encrypted = (eflags & 1) != 0;
            off += 4;
        }
        entries.push((raw_path, file_off, file_size, entry_encrypted));
    }
    Some(GodotPckInfo {
        pack_ver,
        major,
        minor,
        patch,
        file_base,
        encrypted_dir: false,
        file_count,
        entries,
    })
}

fn parse_hermes_header(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 40 {
        return None;
    }
    let magic = u64_le(bytes, 0)?;
    if magic != 0x1F19_03C1_03BC_1FC6 {
        return None;
    }
    let version = u32_le(bytes, 8).unwrap_or(0);
    let file_len = u32_le(bytes, 32).unwrap_or(0);
    let func_count = if bytes.len() >= 48 { u32_le(bytes, 44).unwrap_or(0) } else { 0 };
    let str_count = if bytes.len() >= 60 { u32_le(bytes, 56).unwrap_or(0) } else { 0 };
    Some(format!(
        "Hermes HBC v{version}, declared_len={file_len}, funcs={func_count}, strings={str_count}"
    ))
}

fn read_cstr_at(data: &[u8], off: usize, max_len: usize) -> Option<&str> {
    if off >= data.len() {
        return None;
    }
    let slice = &data[off..data.len().min(off.saturating_add(max_len))];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    std::str::from_utf8(&slice[..end]).ok()
}

/// Generates a readable offline C#-style dump (`il2cpp_offline_dump.cs`) directly from
/// `global-metadata.dat` (+ detected `libil2cpp.so` list) without needing to reinstall the game.
fn build_il2cpp_offline_dump_cs(bytes: &[u8], il2cpp_libs: &[String]) -> String {
    let mut out = String::with_capacity(64 * 1024);
    let _ = writeln!(out, "// AP Manager — Offline IL2CPP Metadata Dump");
    let _ = writeln!(out, "// Native libraries detected:");
    if il2cpp_libs.is_empty() {
        let _ = writeln!(out, "//   (none found inside this APK split)");
    } else {
        for lib in il2cpp_libs {
            let _ = writeln!(out, "//   {lib}");
        }
    }
    let _ = writeln!(out, "// Note: For exact runtime RVAs & script.json, use 'Inject Self-Dumper'.\n");

    let Some(magic) = u32_le(bytes, 0) else {
        let _ = writeln!(out, "// ERROR: global-metadata.dat truncated");
        return out;
    };
    if magic != 0xFAB1_1BAF {
        let _ = writeln!(out, "// WARNING: Header magic=0x{magic:08X} (encrypted or custom metadata).");
        let _ = writeln!(out, "// Fallback printable strings:\n");
        out.push_str(&extract_ascii_strings(bytes, 5, 2000));
        return out;
    }

    let version = u32_le(bytes, 4).unwrap_or(0);
    let lit_off = u32_le(bytes, 8).unwrap_or(0) as usize;
    let lit_size = u32_le(bytes, 12).unwrap_or(0) as usize;
    let lit_data_off = u32_le(bytes, 16).unwrap_or(0) as usize;
    let lit_data_size = u32_le(bytes, 20).unwrap_or(0) as usize;
    let str_off = u32_le(bytes, 24).unwrap_or(0) as usize;
    let str_size = u32_le(bytes, 28).unwrap_or(0) as usize;
    let type_def_size = u32_le(bytes, 164).unwrap_or(0) as usize;
    let img_off = u32_le(bytes, 168).unwrap_or(0) as usize;
    let img_size = u32_le(bytes, 172).unwrap_or(0) as usize;

    let _ = writeln!(out, "// Metadata Version: {version}");
    let _ = writeln!(
        out,
        "// StringLiterals: ~{} | StringPool: {} bytes | TypeDefBytes: {} | ImagesBytes: {}\n",
        lit_size / 8,
        str_size,
        type_def_size,
        img_size
    );

    // 1. Parse Image / Assembly names (standard Il2CppImageDefinition starts with nameIndex: u32)
    let img_stride = if version >= 29 { 40 } else if version >= 27 { 40 } else { 36 };
    if img_off > 0 && img_size >= img_stride && img_off.saturating_add(img_size) <= bytes.len() {
        let count = (img_size / img_stride).min(512);
        let _ = writeln!(out, "// === Assemblies / Images ({count}) ===");
        for i in 0..count {
            let entry_off = img_off + i * img_stride;
            if let Some(name_idx) = u32_le(bytes, entry_off) {
                if let Some(name) = read_cstr_at(bytes, str_off.saturating_add(name_idx as usize), 160) {
                    if !name.is_empty() && name.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
                        let _ = writeln!(out, "// Image {i}: {name}");
                    }
                }
            }
        }
        let _ = writeln!(out);
    }

    // 2. Identifiers (namespaces, classes, methods, fields) from string pool
    if str_off > 0 && str_size > 0 && str_off.saturating_add(str_size) <= bytes.len() {
        let pool = &bytes[str_off..str_off + str_size];
        let _ = writeln!(out, "// === Symbols / Namespaces / Classes / Methods (sample up to 4000) ===");
        let mut emitted = 0usize;
        for seg in pool.split(|&b| b == 0) {
            if seg.len() < 3 || seg.len() > 140 {
                continue;
            }
            if !seg.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
                continue;
            }
            if let Ok(s) = std::str::from_utf8(seg) {
                // Skip compiler noise, prioritize readable C# identifiers/namespaces
                if s.starts_with('<') || s.starts_with("__") {
                    continue;
                }
                let _ = writeln!(out, "{s}");
                emitted += 1;
                if emitted >= 4000 {
                    break;
                }
            }
        }
        let _ = writeln!(out);
    }

    // 3. String Literals (URLs, keys, messages)
    if lit_off > 0 && lit_size >= 8 && lit_data_off > 0
        && lit_off.saturating_add(lit_size) <= bytes.len()
        && lit_data_off.saturating_add(lit_data_size) <= bytes.len()
    {
        let lit_count = (lit_size / 8).min(2000);
        let _ = writeln!(out, "// === String Literals (sample up to {lit_count}) ===");
        for i in 0..lit_count {
            let e_off = lit_off + i * 8;
            let len = u32_le(bytes, e_off).unwrap_or(0) as usize;
            let d_idx = u32_le(bytes, e_off + 4).unwrap_or(0) as usize;
            if len == 0 || len > 180 {
                continue;
            }
            let start = lit_data_off.saturating_add(d_idx);
            let end = start.saturating_add(len);
            if let Some(slice) = bytes.get(start..end) {
                if slice.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
                    if let Ok(s) = std::str::from_utf8(slice) {
                        let _ = writeln!(out, "\"{}\"", s.replace('"', "\\\""));
                    }
                }
            }
        }
    }
    out
}

/// Parses GameMaker Studio `game.droid` IFF `FORM` container chunks & readable `STRG` strings.
fn build_gamemaker_readable_dump(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(16 * 1024);
    let _ = writeln!(out, "=== GameMaker Studio (game.droid) Readable Dump ===");
    if bytes.len() < 16 || &bytes[0..4] != b"FORM" {
        let _ = writeln!(out, "Non-standard header (expected IFF 'FORM'). Extracting strings:");
        out.push_str(&extract_ascii_strings(bytes, 5, 2000));
        return out;
    }
    let form_size = u32_le(bytes, 4).unwrap_or(0);
    let _ = writeln!(out, "Container: FORM ({form_size} bytes)\n\n[IFF Chunks]");
    let mut off = 8usize;
    let mut strg_slice: Option<&[u8]> = None;
    while off + 8 <= bytes.len() {
        let tag = String::from_utf8_lossy(&bytes[off..off + 4]);
        let size = u32_le(bytes, off + 4).unwrap_or(0) as usize;
        let _ = writeln!(out, "  {tag} @ 0x{off:X} ({size} bytes)");
        let data_start = off + 8;
        let data_end = data_start.saturating_add(size).min(bytes.len());
        if tag == "STRG" {
            strg_slice = Some(&bytes[data_start..data_end]);
        }
        if size == 0 && data_start >= bytes.len() {
            break;
        }
        off = data_end;
    }
    if let Some(strg) = strg_slice {
        let count = u32_le(strg, 0).unwrap_or(0);
        let _ = writeln!(out, "\n[STRG String Table — {count} entries (sample up to 2000)]");
        out.push_str(&extract_ascii_strings(strg, 4, 2000));
    }
    out
}

/// Categorized string extractor for Flutter (`libapp.so`), Hermes (`.hbc`), Unreal (`.pak`), & .NET DLLs.
fn build_categorized_readable_dump(title: &str, bytes: &[u8], tag_prefix: &str) -> String {
    let mut out = String::with_capacity(32 * 1024);
    let _ = writeln!(out, "=== {title} ===\n");
    let mut urls: BTreeSet<String> = BTreeSet::new();
    let mut paths: BTreeSet<String> = BTreeSet::new();
    let mut syms: Vec<String> = Vec::new();
    let mut cur = Vec::with_capacity(128);

    for &b in bytes {
        if (0x20..=0x7e).contains(&b) {
            if cur.len() < 180 {
                cur.push(b);
            }
        } else {
            if cur.len() >= 5 {
                if let Ok(raw) = std::str::from_utf8(&cur) {
                    let s = raw.trim();
                    if (s.starts_with("http://") || s.starts_with("https://") || s.starts_with("wss://"))
                        && urls.len() < 400
                    {
                        urls.insert(s.to_string());
                    } else if !tag_prefix.is_empty() && s.contains(tag_prefix) && paths.len() < 600 {
                        paths.insert(s.to_string());
                    } else if syms.len() < 2000 && s.len() >= 6 && s.len() <= 100 {
                        syms.push(s.to_string());
                    }
                }
            }
            cur.clear();
        }
    }
    if !urls.is_empty() {
        let _ = writeln!(out, "[URLs / Endpoints ({})]", urls.len());
        for u in &urls {
            let _ = writeln!(out, "  {u}");
        }
        let _ = writeln!(out);
    }
    if !paths.is_empty() {
        let _ = writeln!(out, "[Source / Asset Paths ({})]", paths.len());
        for p in &paths {
            let _ = writeln!(out, "  {p}");
        }
        let _ = writeln!(out);
    }
    if !syms.is_empty() {
        let _ = writeln!(out, "[Identifiers / Symbols Sample ({})]", syms.len());
        for s in &syms {
            let _ = writeln!(out, "  {s}");
        }
    }
    out
}

fn parse_unreal_pak_footer(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 44 {
        return None;
    }
    let scan_from = bytes.len().saturating_sub(256);
    for i in (scan_from..=bytes.len() - 4).rev() {
        if u32_le(bytes, i) == Some(0x5A6F_12E1) {
            let ver = u32_le(bytes, i + 4).unwrap_or(0);
            return Some(format!("Unreal .pak magic=0x5A6F12E1, version={ver}"));
        }
    }
    None
}

pub fn scan_apk_engines(data: &[u8]) -> Result<String, String> {
    let entries = list_zip_entries(data)?;

    let mut abis: BTreeSet<String> = BTreeSet::new();
    let mut dex_count = 0usize;
    let mut so_count = 0usize;

    let mut has_il2cpp_so = false;
    let mut metadata_entry: Option<&ZipEntryMeta> = None;
    let mut unity_mono_dlls = 0usize;
    let mut has_unity_mono_so = false;

    let mut has_godot_so = false;
    let mut godot_pcks: Vec<&ZipEntryMeta> = Vec::new();

    let mut has_flutter_so = false;
    let mut has_libapp_so = false;
    let mut flutter_assets = 0usize;

    let mut has_ue_so = false;
    let mut ue_paks = 0usize;
    let mut ue_utocs = 0usize;

    let mut has_hermes_so = false;
    let mut hermes_bundle: Option<&ZipEntryMeta> = None;

    let mut has_cocos_so = false;
    let mut cocos_scripts = 0usize;

    let mut has_xamarin_so = false;
    let mut xamarin_dlls = 0usize;

    let mut has_gamemaker = false;
    let mut has_defold = false;
    let mut has_renpy = false;
    let mut has_web_hybrid = false;
    let mut has_rpgmaker = false;

    for e in &entries {
        let n = e.name.as_str();
        let nl = n.to_ascii_lowercase();
        if nl.starts_with("classes") && nl.ends_with(".dex") && !nl.contains('/') {
            dex_count += 1;
        }
        if nl.starts_with("lib/") && nl.ends_with(".so") {
            so_count += 1;
            let mut parts = n.split('/');
            let _ = parts.next();
            if let Some(abi) = parts.next() {
                abis.insert(abi.to_string());
            }
            if nl.ends_with("/libil2cpp.so") {
                has_il2cpp_so = true;
            } else if nl.contains("/libmono") && (nl.contains("monodroid") || nl.contains("monosgen")) {
                has_xamarin_so = true;
            } else if nl.contains("/libmono") {
                has_unity_mono_so = true;
            } else if nl.ends_with("/libgodot_android.so") {
                has_godot_so = true;
            } else if nl.ends_with("/libflutter.so") {
                has_flutter_so = true;
            } else if nl.ends_with("/libapp.so") {
                has_libapp_so = true;
            } else if nl.ends_with("/libue4.so") || nl.ends_with("/libunreal.so") {
                has_ue_so = true;
            } else if nl.ends_with("/libhermes.so") || nl.ends_with("/libhermes_executor.so") {
                has_hermes_so = true;
            } else if nl.contains("/libcocos") {
                has_cocos_so = true;
            } else if nl.ends_with("/libyoyo.so") {
                has_gamemaker = true;
            } else if nl.ends_with("/librenpython.so") {
                has_renpy = true;
            }
        }
        if nl.ends_with("global-metadata.dat") {
            metadata_entry = Some(e);
        } else if nl.contains("assets/bin/data/managed/") && nl.ends_with(".dll") {
            unity_mono_dlls += 1;
        } else if nl.ends_with(".pck") {
            godot_pcks.push(e);
        } else if nl.starts_with("assets/flutter_assets/") {
            flutter_assets += 1;
        } else if nl.ends_with(".pak") {
            ue_paks += 1;
        } else if nl.ends_with(".utoc") || nl.ends_with(".ucas") {
            ue_utocs += 1;
        } else if nl == "assets/index.android.bundle" {
            hermes_bundle = Some(e);
        } else if nl.starts_with("assets/src/") && (nl.ends_with(".js") || nl.ends_with(".jsc") || nl.ends_with(".lua") || nl.ends_with(".luac")) {
            cocos_scripts += 1;
        } else if nl.starts_with("assemblies/") && nl.ends_with(".dll") {
            xamarin_dlls += 1;
        } else if nl == "assets/game.droid" {
            has_gamemaker = true;
        } else if nl == "assets/game.dmanifest" || nl == "assets/game.arcd" {
            has_defold = true;
        } else if nl.starts_with("assets/renpy/") || nl.ends_with(".rpa") {
            has_renpy = true;
        } else if nl == "assets/www/index.html" || nl == "assets/public/index.html" {
            has_web_hybrid = true;
        } else if nl.contains("rpg_core.js") || nl.contains("rmmz_core.js") {
            has_rpgmaker = true;
        }
    }

    let abi_str = if abis.is_empty() {
        "none".to_string()
    } else {
        abis.into_iter().collect::<Vec<_>>().join(",")
    };

    let mut out = String::with_capacity(1024);
    let _ = writeln!(out, "META\tentries={}\tdex={dex_count}\tso={so_count}\tabis={abi_str}", entries.len());

    if has_il2cpp_so || metadata_entry.is_some() {
        let detail = if let Some(me) = metadata_entry {
            let hdr = read_zip_entry(data, me, 256)
                .map(|b| parse_il2cpp_metadata_summary(&b))
                .unwrap_or_else(|| "metadata unreadable".to_string());
            format!("libil2cpp={has_il2cpp_so}, {hdr}")
        } else {
            "libil2cpp.so present (metadata missing/external/embedded)".to_string()
        };
        let _ = writeln!(out, "ENGINE\tunity_il2cpp\tUnity IL2CPP\tHIGH\t{detail}");
    }
    if unity_mono_dlls > 0 || has_unity_mono_so {
        let _ = writeln!(
            out,
            "ENGINE\tunity_mono\tUnity Mono (.NET DLLs)\tHIGH\tmanaged_dlls={unity_mono_dlls}, mono_so={has_unity_mono_so}"
        );
    }
    if has_godot_so || !godot_pcks.is_empty() {
        let detail = if let Some(pck) = godot_pcks.first() {
            if let Some(b) = read_zip_entry(data, pck, 64 * 1024) {
                if let Some(info) = parse_godot_pck_header(&b) {
                    if info.encrypted_dir {
                        format!("pck={}, fmt=v{}, godot={}.{}.{} (encrypted dir)", pck.name, info.pack_ver, info.major, info.minor, info.patch)
                    } else {
                        format!("pck={}, fmt=v{}, godot={}.{}.{}, files={}", pck.name, info.pack_ver, info.major, info.minor, info.patch, info.file_count)
                    }
                } else {
                    format!("pck={} ({} bytes, encrypted/custom)", pck.name, pck.uncomp_size)
                }
            } else {
                format!("pck={} ({} bytes)", pck.name, pck.uncomp_size)
            }
        } else {
            "libgodot_android.so found (assets packed inside APK/assets)".to_string()
        };
        let _ = writeln!(out, "ENGINE\tgodot\tGodot Engine (.pck)\tHIGH\t{detail}");
    }
    if has_flutter_so || has_libapp_so || flutter_assets > 0 {
        let _ = writeln!(
            out,
            "ENGINE\tflutter\tFlutter (Dart AOT)\tHIGH\tlibflutter={has_flutter_so}, libapp={has_libapp_so}, assets={flutter_assets}"
        );
    }
    if has_ue_so || ue_paks > 0 || ue_utocs > 0 {
        let _ = writeln!(
            out,
            "ENGINE\tunreal\tUnreal Engine (.pak/.utoc)\tHIGH\tue_so={has_ue_so}, pak={ue_paks}, utoc_ucas={ue_utocs}"
        );
    }
    if has_hermes_so || hermes_bundle.is_some() {
        let detail = hermes_bundle
            .and_then(|be| read_zip_entry(data, be, 128))
            .and_then(|b| parse_hermes_header(&b))
            .unwrap_or_else(|| format!("libhermes={has_hermes_so}, bundle={}", hermes_bundle.is_some()));
        let _ = writeln!(out, "ENGINE\thermes\tReact Native / Hermes\tHIGH\t{detail}");
    }
    if has_cocos_so || cocos_scripts > 0 {
        let _ = writeln!(
            out,
            "ENGINE\tcocos\tCocos2d-x / Creator\tHIGH\tcocos_so={has_cocos_so}, scripts={cocos_scripts}"
        );
    }
    if has_xamarin_so || xamarin_dlls > 0 {
        let _ = writeln!(
            out,
            "ENGINE\txamarin_mono\tXamarin / .NET MAUI\tHIGH\tdlls={xamarin_dlls}, mono_so={has_xamarin_so}"
        );
    }
    if has_gamemaker {
        let _ = writeln!(out, "ENGINE\tgamemaker\tGameMaker (game.droid)\tHIGH\tgame.droid / libyoyo.so detected");
    }
    if has_defold {
        let _ = writeln!(out, "ENGINE\tdefold\tDefold Engine\tHIGH\tgame.dmanifest / game.arcd detected");
    }
    if has_renpy {
        let _ = writeln!(out, "ENGINE\trenpy\tRen'Py Visual Novel\tHIGH\trenpy assets / librenpython.so detected");
    }
    if has_web_hybrid || has_rpgmaker {
        let label = if has_rpgmaker { "RPG Maker / Web Hybrid" } else { "Cordova / Capacitor / WebView" };
        let _ = writeln!(out, "ENGINE\tweb_hybrid\t{label}\tMEDIUM\twww/public index.html detected");
    }
    let _ = writeln!(
        out,
        "ENGINE\tandroid_dex\tAndroid DEX & Native ELF\tBASE\tdex={dex_count}, so={so_count}, abis={abi_str}"
    );
    Ok(out)
}

pub fn dump_engine_to_dir(data: &[u8], engine_id: &str, out_dir: &str) -> Result<String, String> {
    let entries = list_zip_entries(data)?;
    let root = Path::new(out_dir);
    fs::create_dir_all(root).map_err(|e| e.to_string())?;

    let mut report = String::with_capacity(4096);
    let _ = writeln!(report, "=== AP Manager Rust Multi-Engine Dump ===");
    let _ = writeln!(report, "Engine: {engine_id}");
    let _ = writeln!(report, "Output Dir: {out_dir}");
    let _ = writeln!(report, "APK Entries: {}\n", entries.len());

    let mut dumped_files = 0usize;
    let mut dumped_bytes = 0u64;

    match engine_id {
        "unity_il2cpp" => {
            let mut il2cpp_libs: Vec<String> = Vec::new();
            for e in &entries {
                let nl = e.name.to_ascii_lowercase();
                if nl.ends_with("/libil2cpp.so") {
                    il2cpp_libs.push(format!("{} ({} bytes)", e.name, e.uncomp_size));
                    let _ = writeln!(report, "Native Library: {} ({} bytes)", e.name, e.uncomp_size);
                }
            }
            for e in &entries {
                let nl = e.name.to_ascii_lowercase();
                if nl.ends_with("global-metadata.dat") {
                    if let Some(bytes) = read_zip_entry(data, e, MAX_ENTRY_BYTES) {
                        let summary = parse_il2cpp_metadata_summary(&bytes);
                        let _ = writeln!(report, "Metadata Entry: {} ({} bytes)", e.name, bytes.len());
                        let _ = writeln!(report, "Header: {summary}");
                        if write_safe_file(root, "global-metadata.dat", &bytes).is_some() {
                            dumped_files += 1;
                            dumped_bytes += bytes.len() as u64;
                        }
                        let offline_cs = build_il2cpp_offline_dump_cs(&bytes, &il2cpp_libs);
                        if write_safe_file(root, "il2cpp_offline_dump.cs", offline_cs.as_bytes()).is_some() {
                            dumped_files += 1;
                            dumped_bytes += offline_cs.len() as u64;
                            let _ = writeln!(report, "Generated readable dump: il2cpp_offline_dump.cs");
                        }
                        let strings = extract_ascii_strings(&bytes, 5, MAX_STRINGS);
                        if write_safe_file(root, "il2cpp_metadata_strings.txt", strings.as_bytes()).is_some() {
                            dumped_files += 1;
                            dumped_bytes += strings.len() as u64;
                        }
                    }
                }
            }
            let _ = writeln!(report, "\nTip: Tap 'Read Dump' to open il2cpp_offline_dump.cs, or 'Inject Self-Dumper' for full runtime dump.cs + RVAs.");
        }
        "godot" => {
            let mut pck_found = false;
            for e in &entries {
                let nl = e.name.to_ascii_lowercase();
                if nl.ends_with(".pck") {
                    pck_found = true;
                    if let Some(bytes) = read_zip_entry(data, e, MAX_ENTRY_BYTES) {
                        let _ = writeln!(report, "PCK Entry: {} ({} bytes)", e.name, bytes.len());
                        if let Some(info) = parse_godot_pck_header(&bytes) {
                            if info.encrypted_dir {
                                let _ = writeln!(report, "Godot PCK Format v{} | Engine {}.{}.{} | Encrypted Directory", info.pack_ver, info.major, info.minor, info.patch);
                            } else {
                                let _ = writeln!(report, "Godot PCK Format v{} | Engine {}.{}.{} | Files: {} | file_base=0x{:X}", info.pack_ver, info.major, info.minor, info.patch, info.file_count, info.file_base);
                                let mut manifest = String::with_capacity(info.entries.len() * 48);
                                let mut unpacked_pck = 0usize;
                                for (fp, fo, fs, enc) in &info.entries {
                                    let flag_tag = if *enc { "\t[ENC]" } else { "" };
                                    let _ = writeln!(manifest, "{fp}\t@{fo}\t{fs}B{flag_tag}");
                                    if !*enc && unpacked_pck < 80 && *fs <= 2 * 1024 * 1024 && dumped_bytes < MAX_TOTAL_DUMP_BYTES {
                                        let abs_off = info.file_base.saturating_add(*fo) as usize;
                                        let abs_end = abs_off.saturating_add(*fs as usize);
                                        if let Some(slice) = bytes.get(abs_off..abs_end) {
                                            let stripped = fp.strip_prefix("res://").unwrap_or(fp.as_str());
                                            let rel_dst = format!("pck_unpacked/{stripped}");
                                            if write_safe_file(root, &rel_dst, slice).is_some() {
                                                unpacked_pck += 1;
                                                dumped_files += 1;
                                                dumped_bytes += slice.len() as u64;
                                            }
                                        }
                                    }
                                }
                                if unpacked_pck > 0 {
                                    let _ = writeln!(report, "Unpacked {unpacked_pck} unencrypted file(s) from .pck into pck_unpacked/");
                                }
                                if write_safe_file(root, "godot_pck_manifest.txt", manifest.as_bytes()).is_some() {
                                    dumped_files += 1;
                                    dumped_bytes += manifest.len() as u64;
                                }
                            }
                            let _ = write_safe_file(root, &format!("raw/{}", Path::new(&e.name).file_name().unwrap_or_default().to_string_lossy()), &bytes);
                            dumped_files += 1;
                            dumped_bytes += bytes.len() as u64;
                        } else {
                            let _ = writeln!(report, "Custom/encrypted PCK header (saved raw copy if <=48MB).");
                            if write_safe_file(root, &e.name, &bytes).is_some() {
                                dumped_files += 1;
                                dumped_bytes += bytes.len() as u64;
                            }
                        }
                    }
                } else if nl.ends_with(".gd") || nl.ends_with(".gdc") || nl.ends_with(".tscn") || nl.ends_with(".tres") || nl.ends_with("project.binary") || nl.ends_with("override.cfg") {
                    if dumped_files < MAX_DUMP_FILES && dumped_bytes < MAX_TOTAL_DUMP_BYTES {
                        if let Some(bytes) = read_zip_entry(data, e, 4 * 1024 * 1024) {
                            if write_safe_file(root, &e.name, &bytes).is_some() {
                                dumped_files += 1;
                                dumped_bytes += bytes.len() as u64;
                                let _ = writeln!(report, "Extracted: {} ({} bytes)", e.name, bytes.len());
                            }
                        }
                    }
                }
            }
            if !pck_found {
                let _ = writeln!(report, "Note: Standalone .pck not found; Godot 3/4 APK exported resources directly into assets/.");
            }
        }
        "flutter" => {
            let mut assets_list = String::new();
            for e in &entries {
                let nl = e.name.to_ascii_lowercase();
                if nl.starts_with("assets/flutter_assets/") {
                    let _ = writeln!(assets_list, "{}\t{}B", e.name, e.uncomp_size);
                    if (nl.ends_with("assetmanifest.json") || nl.ends_with("fontmanifest.json") || nl.ends_with("pubspec.yaml"))
                        && dumped_files < MAX_DUMP_FILES
                    {
                        if let Some(bytes) = read_zip_entry(data, e, 4 * 1024 * 1024) {
                            if write_safe_file(root, &e.name, &bytes).is_some() {
                                dumped_files += 1;
                                dumped_bytes += bytes.len() as u64;
                            }
                        }
                    }
                } else if nl.ends_with("/libapp.so") && dumped_bytes < MAX_TOTAL_DUMP_BYTES {
                    let _ = writeln!(report, "Dart AOT Snapshot: {} ({} bytes)", e.name, e.uncomp_size);
                    if let Some(bytes) = read_zip_entry(data, e, 24 * 1024 * 1024) {
                        let dart_dump = build_categorized_readable_dump(
                            &format!("Flutter Dart AOT Dump ({})", e.name),
                            &bytes,
                            "package:",
                        );
                        if write_safe_file(root, "flutter_dart_dump.txt", dart_dump.as_bytes()).is_some() {
                            dumped_files += 1;
                            dumped_bytes += dart_dump.len() as u64;
                            let _ = writeln!(report, "Generated readable dump: flutter_dart_dump.txt");
                        }
                    }
                } else if nl.ends_with("/libflutter.so") {
                    let _ = writeln!(report, "Flutter Engine: {} ({} bytes)", e.name, e.uncomp_size);
                }
            }
            if !assets_list.is_empty() && write_safe_file(root, "flutter_assets_index.txt", assets_list.as_bytes()).is_some() {
                dumped_files += 1;
                dumped_bytes += assets_list.len() as u64;
            }
        }
        "hermes" => {
            for e in &entries {
                let nl = e.name.to_ascii_lowercase();
                if nl == "assets/index.android.bundle" || nl.ends_with(".hbc") {
                    if let Some(bytes) = read_zip_entry(data, e, MAX_ENTRY_BYTES) {
                        let _ = writeln!(report, "JS/Hermes Bundle: {} ({} bytes)", e.name, bytes.len());
                        if let Some(hdr) = parse_hermes_header(&bytes) {
                            let _ = writeln!(report, "Header: {hdr}");
                        } else {
                            let _ = writeln!(report, "Plaintext JS bundle (not Hermes bytecode).");
                        }
                        if write_safe_file(root, &e.name, &bytes).is_some() {
                            dumped_files += 1;
                            dumped_bytes += bytes.len() as u64;
                        }
                        let readable = build_categorized_readable_dump(
                            &format!("React Native / Hermes Dump ({})", e.name),
                            &bytes,
                            "/",
                        );
                        if write_safe_file(root, "hermes_readable_dump.txt", readable.as_bytes()).is_some() {
                            dumped_files += 1;
                            dumped_bytes += readable.len() as u64;
                            let _ = writeln!(report, "Generated readable dump: hermes_readable_dump.txt");
                        }
                    }
                }
            }
        }
        "unreal" => {
            let mut ue_dump = String::from("=== Unreal Engine Readable Dump ===\n\n");
            for e in &entries {
                let nl = e.name.to_ascii_lowercase();
                if nl.ends_with(".pak") || nl.ends_with(".utoc") || nl.ends_with(".ucas") || nl.ends_with(".obb") || nl.ends_with("/libue4.so") || nl.ends_with("/libunreal.so") {
                    let _ = writeln!(report, "UE File: {} ({} bytes)", e.name, e.uncomp_size);
                    let _ = writeln!(ue_dump, "UE File: {} ({} bytes)", e.name, e.uncomp_size);
                    if nl.ends_with(".pak") && e.uncomp_size as u64 <= MAX_ENTRY_BYTES {
                        if let Some(bytes) = read_zip_entry(data, e, MAX_ENTRY_BYTES) {
                            if let Some(info) = parse_unreal_pak_footer(&bytes) {
                                let _ = writeln!(report, "  -> {info}");
                                let _ = writeln!(ue_dump, "  -> {info}");
                            }
                            ue_dump.push_str(&build_categorized_readable_dump(&e.name, &bytes, "/Game/"));
                            ue_dump.push('\n');
                        }
                    }
                }
            }
            if write_safe_file(root, "unreal_readable_dump.txt", ue_dump.as_bytes()).is_some() {
                dumped_files += 1;
                dumped_bytes += ue_dump.len() as u64;
            }
        }
        "gamemaker" => {
            for e in &entries {
                let nl = e.name.to_ascii_lowercase();
                if nl == "assets/game.droid" || nl.ends_with(".droid") {
                    if let Some(bytes) = read_zip_entry(data, e, MAX_ENTRY_BYTES) {
                        let gm_dump = build_gamemaker_readable_dump(&bytes);
                        if write_safe_file(root, "gamemaker_readable_dump.txt", gm_dump.as_bytes()).is_some() {
                            dumped_files += 1;
                            dumped_bytes += gm_dump.len() as u64;
                            let _ = writeln!(report, "Generated readable dump: gamemaker_readable_dump.txt");
                        }
                    }
                }
            }
        }
        "unity_mono" | "xamarin_mono" => {
            for e in &entries {
                let nl = e.name.to_ascii_lowercase();
                if nl.ends_with(".dll") || nl.ends_with(".pdb") || nl.ends_with(".exe") {
                    let _ = writeln!(report, "Assembly: {} ({} bytes)", e.name, e.uncomp_size);
                    if dumped_files < MAX_DUMP_FILES && dumped_bytes < MAX_TOTAL_DUMP_BYTES {
                        if let Some(bytes) = read_zip_entry(data, e, 16 * 1024 * 1024) {
                            if write_safe_file(root, &e.name, &bytes).is_some() {
                                dumped_files += 1;
                                dumped_bytes += bytes.len() as u64;
                            }
                        }
                    }
                }
            }
        }
        "cocos" => {
            for e in &entries {
                let nl = e.name.to_ascii_lowercase();
                if nl.ends_with(".js") || nl.ends_with(".jsc") || nl.ends_with(".lua") || nl.ends_with(".luac") || nl.ends_with(".manifest") || nl.contains("/project.json") {
                    let _ = writeln!(report, "Script: {} ({} bytes)", e.name, e.uncomp_size);
                    if dumped_files < MAX_DUMP_FILES && dumped_bytes < MAX_TOTAL_DUMP_BYTES && e.uncomp_size <= 4 * 1024 * 1024 {
                        if let Some(bytes) = read_zip_entry(data, e, 4 * 1024 * 1024) {
                            if write_safe_file(root, &e.name, &bytes).is_some() {
                                dumped_files += 1;
                                dumped_bytes += bytes.len() as u64;
                            }
                        }
                    }
                }
            }
        }
        "web_hybrid" => {
            for e in &entries {
                let nl = e.name.to_ascii_lowercase();
                if nl.starts_with("assets/www/") || nl.starts_with("assets/public/") {
                    let _ = writeln!(report, "Web Asset: {} ({} bytes)", e.name, e.uncomp_size);
                    if dumped_files < MAX_DUMP_FILES && dumped_bytes < MAX_TOTAL_DUMP_BYTES
                        && (nl.ends_with(".html") || nl.ends_with(".js") || nl.ends_with(".css") || nl.ends_with(".json"))
                    {
                        if let Some(bytes) = read_zip_entry(data, e, 4 * 1024 * 1024) {
                            if write_safe_file(root, &e.name, &bytes).is_some() {
                                dumped_files += 1;
                                dumped_bytes += bytes.len() as u64;
                            }
                        }
                    }
                }
            }
        }
        _ => {
            // gamemaker / defold / renpy / android_dex
            let mut inv = String::new();
            for e in &entries {
                let nl = e.name.to_ascii_lowercase();
                if nl.ends_with(".dex") || nl.ends_with(".so") || nl.ends_with(".droid")
                    || nl.ends_with(".dmanifest") || nl.ends_with(".arcd") || nl.ends_with(".rpa")
                    || nl.ends_with(".rpy") || nl.ends_with(".rpyc")
                {
                    let _ = writeln!(inv, "{}\t{}B", e.name, e.uncomp_size);
                    if dumped_files < MAX_DUMP_FILES && dumped_bytes < MAX_TOTAL_DUMP_BYTES
                        && (nl.ends_with(".dmanifest") || nl.ends_with(".rpy") || nl.ends_with(".json"))
                    {
                        if let Some(bytes) = read_zip_entry(data, e, 4 * 1024 * 1024) {
                            if write_safe_file(root, &e.name, &bytes).is_some() {
                                dumped_files += 1;
                                dumped_bytes += bytes.len() as u64;
                            }
                        }
                    }
                }
            }
            if write_safe_file(root, "engine_inventory.txt", inv.as_bytes()).is_some() {
                dumped_files += 1;
                dumped_bytes += inv.len() as u64;
            }
        }
    }

    let _ = writeln!(report, "\nSummary: extracted {dumped_files} file(s), {} KB total.", dumped_bytes / 1024);
    let report_name = format!("{engine_id}_report.txt");
    let _ = write_safe_file(root, &report_name, report.as_bytes());
    Ok(report)
}
