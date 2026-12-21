mod antisplit_core;
mod archive_extra;
mod archive_search;
mod arm64_disasm;
mod batch_ops;
mod arsc;
mod arsc_merge;
mod axml;
mod dex;
mod diff;
mod elf;
mod engines;
mod fs_ops;
mod hex_ops;
mod layout_inspector;
mod manifest_sanitize;
mod pairip_audit;
mod rv_bridge;
mod smali_cfg;
mod smali_transpile;
mod zip_ops;

use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jint, jstring};
use jni::JNIEnv;
use md5::Md5;
use memchr::memmem;
use memmap2::Mmap;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const MAX_MMAP_BYTES: u64 = 128 * 1024 * 1024; // Avoid exhausting 32-bit address space on armeabi-v7a
#[cfg(target_pointer_width = "64")]
const MAX_ENGINE_MMAP_BYTES: u64 = 768 * 1024 * 1024;
#[cfg(not(target_pointer_width = "64"))]
const MAX_ENGINE_MMAP_BYTES: u64 = 128 * 1024 * 1024;

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn hash_file_impl(path: &str) -> Result<String, String> {
    let file = File::open(path).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;

    let mut md5 = Md5::new();
    let mut sha1 = Sha1::new();
    let mut sha256 = Sha256::new();
    let mut sha512 = Sha512::new();
    let mut crc = crc32fast::Hasher::new();

    if meta.len() > 0 && meta.len() <= MAX_MMAP_BYTES {
        // SAFETY: File is opened read-only for single-pass hashing.
        if let Ok(mmap) = unsafe { Mmap::map(&file) } {
            let data = &mmap[..];
            md5.update(data);
            sha1.update(data);
            sha256.update(data);
            sha512.update(data);
            crc.update(data);
            return Ok(format!(
                "{:08x}|{}|{}|{}|{}",
                crc.finalize(),
                to_hex(&md5.finalize()),
                to_hex(&sha1.finalize()),
                to_hex(&sha256.finalize()),
                to_hex(&sha512.finalize())
            ));
        }
    }

    let mut reader = file;
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = reader.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 { break; }
        let chunk = &buf[..n];
        md5.update(chunk);
        sha1.update(chunk);
        sha256.update(chunk);
        sha512.update(chunk);
        crc.update(chunk);
    }

    Ok(format!(
        "{:08x}|{}|{}|{}|{}",
        crc.finalize(),
        to_hex(&md5.finalize()),
        to_hex(&sha1.finalize()),
        to_hex(&sha256.finalize()),
        to_hex(&sha512.finalize())
    ))
}

fn search_file_impl(path: &str, query: &str, match_case: bool, max_hits: usize) -> Result<String, String> {
    if query.is_empty() || max_hits == 0 {
        return Ok(String::new());
    }
    if !match_case && !query.is_ascii() {
        return Err("Non-ASCII case-insensitive search delegates to Java".to_string());
    }
    let file = File::open(path).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if meta.len() == 0 || meta.len() > 16 * 1024 * 1024 {
        return Err("File empty or exceeds search cap".to_string());
    }
    // SAFETY: Read-only mmap bounded to <= 16 MiB.
    let mmap = unsafe { Mmap::map(&file) }.map_err(|e| e.to_string())?;
    let data = &mmap[..];

    // Binary guard: abort on NUL byte inside first 4 KiB
    let head = &data[..data.len().min(4096)];
    if memchr::memchr(0, head).is_some() {
        return Ok(String::new());
    }

    let mut out = String::new();
    let mut hits = 0usize;

    if match_case {
        let finder = memmem::Finder::new(query.as_bytes());
        // Single-pass SIMD fast reject: skip 99% of non-matching files without splitting lines.
        if finder.find(data).is_none() {
            return Ok(String::new());
        }
        let mut line_no = 1usize;
        for line in data.split(|&b| b == b'\n') {
            if line_no > 20_000 { break; }
            if line.len() >= query.len() && finder.find(line).is_some() {
                let s = String::from_utf8_lossy(line).trim().to_string();
                let snippet = if s.chars().count() > 140 {
                    let truncated: String = s.chars().take(140).collect();
                    format!("{truncated}\u{2026}")
                } else {
                    s
                };
                let _ = writeln!(out, "{line_no}\t{snippet}");
                hits += 1;
                if hits >= max_hits { break; }
            }
            line_no += 1;
        }
    } else {
        let q_lower = query.to_ascii_lowercase();
        let q_bytes = q_lower.as_bytes();
        let q_len = q_bytes.len();
        let first_lo = q_bytes[0];
        let first_hi = first_lo.to_ascii_uppercase();
        // Whole-file SIMD fast reject before splitting lines.
        if first_lo == first_hi {
            if memchr::memchr(first_lo, data).is_none() {
                return Ok(String::new());
            }
        } else if memchr::memchr2(first_lo, first_hi, data).is_none() {
            return Ok(String::new());
        }
        let finder = memmem::Finder::new(q_bytes);
        let mut lower_buf = Vec::with_capacity(512);
        let mut line_no = 1usize;
        for line in data.split(|&b| b == b'\n') {
            if line_no > 20_000 { break; }
            if line.len() < q_len {
                line_no += 1;
                continue;
            }
            // Per-line SIMD skip: avoid lowercasing lines that lack the first byte.
            if first_lo == first_hi {
                if memchr::memchr(first_lo, line).is_none() {
                    line_no += 1;
                    continue;
                }
            } else if memchr::memchr2(first_lo, first_hi, line).is_none() {
                line_no += 1;
                continue;
            }
            lower_buf.clear();
            lower_buf.extend(line.iter().map(|b| b.to_ascii_lowercase()));
            if finder.find(&lower_buf).is_some() {
                let s = String::from_utf8_lossy(line).trim().to_string();
                let snippet = if s.chars().count() > 140 {
                    let truncated: String = s.chars().take(140).collect();
                    format!("{truncated}\u{2026}")
                } else {
                    s
                };
                let _ = writeln!(out, "{line_no}\t{snippet}");
                hits += 1;
                if hits >= max_hits { break; }
            }
            line_no += 1;
        }
    }

    Ok(out)
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeHashAll<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    path: JString<'local>,
) -> jstring {
    let Ok(p) = env.get_string(&path) else { return std::ptr::null_mut(); };
    let path_str = p.to_string_lossy();
    match hash_file_impl(&path_str) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeSearchFile<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    path: JString<'local>,
    query: JString<'local>,
    match_case: jboolean,
    max_hits: jint,
) -> jstring {
    let Ok(p) = env.get_string(&path) else { return std::ptr::null_mut(); };
    let Ok(q) = env.get_string(&query) else { return std::ptr::null_mut(); };
    let p_str = p.to_string_lossy();
    let q_str = q.to_string_lossy();
    let cap = max_hits.max(0) as usize;
    match search_file_impl(&p_str, &q_str, match_case != 0, cap) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeInspectElf<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    path: JString<'local>,
    max_syms: jint,
    max_strs: jint,
) -> jstring {
    let Ok(p) = env.get_string(&path) else { return std::ptr::null_mut(); };
    let p_str = p.to_string_lossy();
    let Ok(file) = File::open(p_str.as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() == 0 || meta.len() > MAX_MMAP_BYTES { return std::ptr::null_mut(); }
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    let name = Path::new(p_str.as_ref())
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "binary.so".to_string());
    match elf::inspect_elf(&mmap[..], &name, max_syms.max(1) as usize, max_strs.max(1) as usize) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeScanApkDexSummary<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    path: JString<'local>,
    max_per_kind: jint,
) -> jstring {
    let Ok(p) = env.get_string(&path) else { return std::ptr::null_mut(); };
    let p_str = p.to_string_lossy();
    let Ok(file) = File::open(p_str.as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() == 0 || meta.len() > MAX_MMAP_BYTES { return std::ptr::null_mut(); }
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match dex::scan_apk_or_dex(&mmap[..], max_per_kind.max(1) as usize) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeAuditApk16KbElf<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    path: JString<'local>,
) -> jstring {
    let Ok(p) = env.get_string(&path) else { return std::ptr::null_mut(); };
    let p_str = p.to_string_lossy();
    let Ok(file) = File::open(p_str.as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() == 0 || meta.len() > MAX_MMAP_BYTES { return std::ptr::null_mut(); };
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match dex::audit_apk_16kb_elf(&mmap[..]) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeBuildSmaliFlowDot<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    smali_path: JString<'local>,
    raw_smali: JString<'local>,
    method_name: JString<'local>,
) -> jstring {
    let Ok(mn) = env.get_string(&method_name) else { return std::ptr::null_mut(); };
    let method_str = mn.to_string_lossy();
    let res = if !raw_smali.is_null() {
        let Ok(raw) = env.get_string(&raw_smali) else { return std::ptr::null_mut(); };
        let s = raw.to_string_lossy();
        smali_cfg::build_smali_flow_dot(s.as_bytes(), &method_str)
    } else if !smali_path.is_null() {
        let Ok(sp) = env.get_string(&smali_path) else { return std::ptr::null_mut(); };
        let p_str = sp.to_string_lossy();
        let Ok(file) = File::open(p_str.as_ref()) else { return std::ptr::null_mut(); };
        let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
        if meta.len() == 0 || meta.len() > 32 * 1024 * 1024 { return std::ptr::null_mut(); }
        let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
        smali_cfg::build_smali_flow_dot(&mmap[..], &method_str)
    } else {
        return std::ptr::null_mut();
    };
    match res {
        Ok(dot) => env.new_string(&dot).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeSearchApkDexFast<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    path: JString<'local>,
    query: JString<'local>,
    mode: jint,
    match_case: jboolean,
    max_hits: jint,
) -> jstring {
    let Ok(p) = env.get_string(&path) else { return std::ptr::null_mut(); };
    let Ok(q) = env.get_string(&query) else { return std::ptr::null_mut(); };
    let p_str = p.to_string_lossy();
    let q_str = q.to_string_lossy();
    let Ok(file) = File::open(p_str.as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() == 0 || meta.len() > MAX_MMAP_BYTES { return std::ptr::null_mut(); }
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match dex::search_dex_or_apk_fast(&mmap[..], &q_str, mode.max(0) as u8, match_case != 0, max_hits.max(1) as usize) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeZipAlignApk<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    src_path: JString<'local>,
    dst_path: JString<'local>,
) -> jstring {
    let Ok(sp) = env.get_string(&src_path) else { return std::ptr::null_mut(); };
    let Ok(dp) = env.get_string(&dst_path) else { return std::ptr::null_mut(); };
    let src_str = sp.to_string_lossy();
    let dst_str = dp.to_string_lossy();
    let Ok(file) = File::open(src_str.as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() < 22 || meta.len() > MAX_MMAP_BYTES { return std::ptr::null_mut(); }
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match zip_ops::zipalign_apk(&mmap[..], &dst_str) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeDupFingerprint<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    path: JString<'local>,
    full_sha256: jboolean,
) -> jstring {
    let Ok(p) = env.get_string(&path) else { return std::ptr::null_mut(); };
    let p_str = p.to_string_lossy();
    let Ok(mut file) = File::open(p_str.as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    let len = meta.len();
    if full_sha256 != 0 {
        let mut sha256 = Sha256::new();
        if len > 0 && len <= MAX_MMAP_BYTES {
            if let Ok(mmap) = unsafe { Mmap::map(&file) } {
                sha256.update(&mmap[..]);
                return env.new_string(&to_hex(&sha256.finalize())).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut());
            }
        }
        let mut buf = [0u8; 65536];
        loop {
            let Ok(n) = file.read(&mut buf) else { return std::ptr::null_mut(); };
            if n == 0 { break; }
            sha256.update(&buf[..n]);
        }
        return env.new_string(&to_hex(&sha256.finalize())).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut());
    }
    // Fast 2-point partial fingerprint: first 8 KiB + last 8 KiB + size
    let mut sha = Sha256::new();
    let mut head = vec![0u8; (len.min(8192)) as usize];
    if file.read_exact(&mut head).is_err() { return std::ptr::null_mut(); }
    sha.update(&head);
    if len > 8192 {
        let tail_start = len.saturating_sub(8192);
        if file.seek(SeekFrom::Start(tail_start)).is_ok() {
            let mut tail = vec![0u8; (len - tail_start) as usize];
            if file.read_exact(&mut tail).is_ok() {
                sha.update(&tail);
            }
        }
    }
    sha.update(&len.to_le_bytes());
    env.new_string(&to_hex(&sha.finalize())).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeReadManifestQuick<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    path: JString<'local>,
) -> jstring {
    let Ok(p) = env.get_string(&path) else { return std::ptr::null_mut(); };
    let p_str = p.to_string_lossy();
    let Ok(file) = File::open(p_str.as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() < 8 || meta.len() > MAX_MMAP_BYTES { return std::ptr::null_mut(); }
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match axml::read_manifest_quick(&mmap[..]) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeDiffFiles<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    left_path: JString<'local>,
    right_path: JString<'local>,
    max_lines: jint,
) -> jstring {
    let Ok(lp) = env.get_string(&left_path) else { return std::ptr::null_mut(); };
    let Ok(rp) = env.get_string(&right_path) else { return std::ptr::null_mut(); };
    let Ok(lf) = File::open(lp.to_string_lossy().as_ref()) else { return std::ptr::null_mut(); };
    let Ok(rf) = File::open(rp.to_string_lossy().as_ref()) else { return std::ptr::null_mut(); };
    let (Ok(lm), Ok(rm)) = (lf.metadata(), rf.metadata()) else { return std::ptr::null_mut(); };
    if lm.len() > 32 * 1024 * 1024 || rm.len() > 32 * 1024 * 1024 { return std::ptr::null_mut(); }
    let Ok(lmap) = (unsafe { Mmap::map(&lf) }) else { return std::ptr::null_mut(); };
    let Ok(rmap) = (unsafe { Mmap::map(&rf) }) else { return std::ptr::null_mut(); };
    match diff::diff_byte_slices(&lmap[..], &rmap[..], max_lines.max(1000) as usize) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeScanApkEngines<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    apk_path: JString<'local>,
) -> jstring {
    let Ok(p) = env.get_string(&apk_path) else { return std::ptr::null_mut(); };
    let Ok(file) = File::open(p.to_string_lossy().as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() < 22 || meta.len() > MAX_ENGINE_MMAP_BYTES { return std::ptr::null_mut(); }
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match engines::scan_apk_engines(&mmap[..]) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeDumpEngineToDir<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    apk_path: JString<'local>,
    engine_id: JString<'local>,
    out_dir: JString<'local>,
) -> jstring {
    let Ok(ap) = env.get_string(&apk_path) else { return std::ptr::null_mut(); };
    let Ok(eid) = env.get_string(&engine_id) else { return std::ptr::null_mut(); };
    let Ok(od) = env.get_string(&out_dir) else { return std::ptr::null_mut(); };
    let Ok(file) = File::open(ap.to_string_lossy().as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() < 22 || meta.len() > MAX_ENGINE_MMAP_BYTES { return std::ptr::null_mut(); }
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match engines::dump_engine_to_dir(&mmap[..], eid.to_string_lossy().as_ref(), od.to_string_lossy().as_ref()) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(e) => env.new_string(&format!("ERROR: {e}")).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
    }
}

fn is_known_binary_ext_rs(name: &str) -> bool {
    let Some(dot) = name.rfind('.') else { return false; };
    let ext = &name[dot + 1..];
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "apk" | "apks" | "xapk" | "apkm" | "zip" | "jar" | "rar" | "7z" | "tar" | "gz" | "xz" | "bz2"
            | "zst" | "so" | "dex" | "odex" | "vdex" | "art" | "oat" | "arsc" | "png" | "jpg" | "jpeg"
            | "webp" | "gif" | "bmp" | "ico" | "avif" | "heic" | "mp4" | "mkv" | "webm" | "avi" | "mov"
            | "mp3" | "wav" | "ogg" | "flac" | "m4a" | "aac" | "pdf" | "ttf" | "otf" | "woff" | "woff2"
            | "class" | "pyc" | "bin" | "img" | "iso" | "db" | "sqlite" | "sqlite3" | "obb" | "dat"
    )
}

fn search_dir_recursive_rs(
    dir: &Path,
    query: &str,
    subfolders: bool,
    match_case: bool,
    max_hits: usize,
    hits: &mut usize,
    out: &mut String,
) {
    if *hits >= max_hits {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else { return; };
    for entry in entries.flatten() {
        if *hits >= max_hits {
            return;
        }
        let path = entry.path();
        let Ok(ft) = entry.file_type() else { continue; };
        if ft.is_dir() {
            if subfolders {
                search_dir_recursive_rs(&path, query, subfolders, match_case, max_hits, hits, out);
            }
        } else if ft.is_file() {
            let fname = entry.file_name();
            let fname_lossy = fname.to_string_lossy();
            if is_known_binary_ext_rs(&fname_lossy) {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue; };
            if meta.len() == 0 || meta.len() > 16 * 1024 * 1024 {
                continue;
            }
            let path_str = path.to_string_lossy();
            let remaining = max_hits.saturating_sub(*hits);
            if remaining == 0 {
                return;
            }
            if let Ok(file_out) = search_file_impl(&path_str, query, match_case, remaining) {
                for line in file_out.lines() {
                    if *hits >= max_hits {
                        return;
                    }
                    let _ = writeln!(out, "{path_str}\t{line}");
                    *hits += 1;
                }
            }
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeSearchDir<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    dir_path: JString<'local>,
    query: JString<'local>,
    subfolders: jboolean,
    match_case: jboolean,
    max_hits: jint,
) -> jstring {
    let Ok(dp) = env.get_string(&dir_path) else { return std::ptr::null_mut(); };
    let Ok(q) = env.get_string(&query) else { return std::ptr::null_mut(); };
    let q_str = q.to_string_lossy();
    let mcase = match_case != 0;
    if q_str.is_empty() || max_hits <= 0 || (!mcase && !q_str.is_ascii()) {
        return std::ptr::null_mut();
    }
    let dp_str = dp.to_string_lossy();
    let root = Path::new(dp_str.as_ref());
    if !root.is_dir() {
        return std::ptr::null_mut();
    }
    let mut out = String::new();
    let mut hits = 0usize;
    search_dir_recursive_rs(root, &q_str, subfolders != 0, mcase, max_hits as usize, &mut hits, &mut out);
    env.new_string(&out).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeSearchArchive<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    archive_path: JString<'local>,
    query: JString<'local>,
    subfolders: jboolean,
    match_case: jboolean,
    max_hits: jint,
) -> jstring {
    let Ok(ap) = env.get_string(&archive_path) else { return std::ptr::null_mut(); };
    let Ok(q) = env.get_string(&query) else { return std::ptr::null_mut(); };
    let q_str = q.to_string_lossy();
    let mcase = match_case != 0;
    if q_str.is_empty() || max_hits <= 0 || (!mcase && !q_str.is_ascii()) {
        return std::ptr::null_mut();
    }
    let Ok(file) = File::open(ap.to_string_lossy().as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() < 22 || meta.len() > MAX_ENGINE_MMAP_BYTES {
        return std::ptr::null_mut();
    }
    // SAFETY: Read-only mmap bounded by MAX_ENGINE_MMAP_BYTES (768 MB 64-bit / 128 MB 32-bit).
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match archive_search::search_archive_mmap(&mmap[..], &q_str, subfolders != 0, mcase, max_hits as usize) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeMergeSplitApksRaw<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    joined_paths: JString<'local>,
    dst_path: JString<'local>,
) -> jstring {
    let Ok(jp) = env.get_string(&joined_paths) else { return std::ptr::null_mut(); };
    let Ok(dp) = env.get_string(&dst_path) else { return std::ptr::null_mut(); };
    let paths: Vec<String> = jp
        .to_string_lossy()
        .split('\n')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if paths.is_empty() {
        return std::ptr::null_mut();
    }
    match antisplit_core::merge_split_apks_raw(&paths, dp.to_string_lossy().as_ref()) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(e) => env.new_string(&format!("ERROR: {e}")).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeIndexApkDexClasses<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    apk_path: JString<'local>,
    max_classes: jint,
) -> jstring {
    let Ok(ap) = env.get_string(&apk_path) else { return std::ptr::null_mut(); };
    let Ok(file) = File::open(ap.to_string_lossy().as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() < 22 || meta.len() > MAX_ENGINE_MMAP_BYTES || max_classes <= 0 {
        return std::ptr::null_mut();
    }
    // SAFETY: Read-only mmap bounded by MAX_ENGINE_MMAP_BYTES.
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match dex::index_apk_dex_classes(&mmap[..], max_classes as usize) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeExtractZipToDir<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    zip_path: JString<'local>,
    dst_dir: JString<'local>,
) -> jstring {
    let Ok(zp) = env.get_string(&zip_path) else { return std::ptr::null_mut(); };
    let Ok(dd) = env.get_string(&dst_dir) else { return std::ptr::null_mut(); };
    let Ok(file) = File::open(zp.to_string_lossy().as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() < 22 || meta.len() > MAX_ENGINE_MMAP_BYTES {
        return std::ptr::null_mut();
    }
    // SAFETY: Read-only mmap bounded by MAX_ENGINE_MMAP_BYTES.
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match fs_ops::extract_zip_to_dir(&mmap[..], dd.to_string_lossy().as_ref()) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(e) => env.new_string(&format!("ERROR: {e}")).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeDirSize<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    dir_path: JString<'local>,
) -> jni::sys::jlong {
    let Ok(dp) = env.get_string(&dir_path) else { return -1; };
    match fs_ops::dir_size_bytes(dp.to_string_lossy().as_ref()) {
        Ok(bytes) => bytes.min(i64::MAX as u64) as jni::sys::jlong,
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeReadArscSummary<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    apk_or_arsc_path: JString<'local>,
) -> jstring {
    let Ok(p) = env.get_string(&apk_or_arsc_path) else { return std::ptr::null_mut(); };
    let Ok(file) = File::open(p.to_string_lossy().as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() < 12 || meta.len() > MAX_ENGINE_MMAP_BYTES {
        return std::ptr::null_mut();
    }
    // SAFETY: Read-only mmap bounded by MAX_ENGINE_MMAP_BYTES.
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match arsc::read_arsc_summary(&mmap[..]) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeDisassembleClassSmali<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    dex_path: JString<'local>,
    class_desc: JString<'local>,
) -> jstring {
    let Ok(dp) = env.get_string(&dex_path) else { return std::ptr::null_mut(); };
    let Ok(cd) = env.get_string(&class_desc) else { return std::ptr::null_mut(); };
    let dp_str = dp.to_string_lossy();
    let cd_str = cd.to_string_lossy();
    let Ok(file) = File::open(dp_str.as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() < 0x70 || meta.len() > MAX_MMAP_BYTES {
        return std::ptr::null_mut();
    }
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match rv_bridge::disassemble_dex_class_smali(&mmap[..], cd_str.as_ref()) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeDecompileClassJava<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    dex_path: JString<'local>,
    class_desc: JString<'local>,
) -> jstring {
    let Ok(dp) = env.get_string(&dex_path) else { return std::ptr::null_mut(); };
    let Ok(cd) = env.get_string(&class_desc) else { return std::ptr::null_mut(); };
    let dp_str = dp.to_string_lossy();
    let cd_str = cd.to_string_lossy();
    let Ok(file) = File::open(dp_str.as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() < 0x70 || meta.len() > MAX_MMAP_BYTES {
        return std::ptr::null_mut();
    }
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match rv_bridge::decompile_dex_class_java(&mmap[..], cd_str.as_ref()) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeDecodeAxml<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    axml_path: JString<'local>,
) -> jstring {
    let Ok(ap) = env.get_string(&axml_path) else { return std::ptr::null_mut(); };
    let ap_str = ap.to_string_lossy();
    let Ok(file) = File::open(ap_str.as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() < 8 || meta.len() > 32 * 1024 * 1024 {
        return std::ptr::null_mut();
    }
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match rv_bridge::decode_axml_bytes(&mmap[..]) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeEncodeAxml<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    xml_text: JString<'local>,
    out_axml_path: JString<'local>,
) -> jstring {
    let Ok(xt) = env.get_string(&xml_text) else { return std::ptr::null_mut(); };
    let Ok(op) = env.get_string(&out_axml_path) else { return std::ptr::null_mut(); };
    let xt_str = xt.to_string_lossy();
    let op_str = op.to_string_lossy();
    match rv_bridge::encode_axml_to_file(xt_str.as_ref(), op_str.as_ref()) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(e) => env.new_string(&format!("ERROR: {e}")).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeVerifyApkSignature<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    apk_path: JString<'local>,
) -> jstring {
    let Ok(ap) = env.get_string(&apk_path) else { return std::ptr::null_mut(); };
    let ap_str = ap.to_string_lossy();
    let Ok(file) = File::open(ap_str.as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() < 22 || meta.len() > MAX_ENGINE_MMAP_BYTES {
        return std::ptr::null_mut();
    }
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match rv_bridge::verify_apk_signature_rust(&mmap[..]) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeReadArscDetails<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    arsc_path: JString<'local>,
) -> jstring {
    let Ok(ap) = env.get_string(&arsc_path) else { return std::ptr::null_mut(); };
    let ap_str = ap.to_string_lossy();
    let Ok(file) = File::open(ap_str.as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() < 12 || meta.len() > MAX_MMAP_BYTES {
        return std::ptr::null_mut();
    }
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match rv_bridge::read_arsc_details_rust(&mmap[..]) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeAssembleSmaliToDex<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    smali_text: JString<'local>,
    out_dex_path: JString<'local>,
) -> jstring {
    let Ok(st) = env.get_string(&smali_text) else { return std::ptr::null_mut(); };
    let Ok(op) = env.get_string(&out_dex_path) else { return std::ptr::null_mut(); };
    let st_str = st.to_string_lossy();
    let op_str = op.to_string_lossy();
    match rv_bridge::assemble_smali_to_dex_file(st_str.as_ref(), op_str.as_ref()) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(e) => env.new_string(&format!("ERROR: {e}")).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeBuildApkFromDir<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    src_dir: JString<'local>,
    out_apk_path: JString<'local>,
) -> jstring {
    let Ok(sd) = env.get_string(&src_dir) else { return std::ptr::null_mut(); };
    let Ok(op) = env.get_string(&out_apk_path) else { return std::ptr::null_mut(); };
    let sd_str = sd.to_string_lossy();
    let op_str = op.to_string_lossy();
    match rv_bridge::build_apk_from_dir_rust(sd_str.as_ref(), op_str.as_ref()) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(e) => env.new_string(&format!("ERROR: {e}")).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeSignApkV123<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    apk_path: JString<'local>,
    key_der_path: JString<'local>,
    cert_der_path: JString<'local>,
    out_apk_path: JString<'local>,
) -> jstring {
    let Ok(ap) = env.get_string(&apk_path) else { return std::ptr::null_mut(); };
    let Ok(kp) = env.get_string(&key_der_path) else { return std::ptr::null_mut(); };
    let Ok(cp) = env.get_string(&cert_der_path) else { return std::ptr::null_mut(); };
    let Ok(op) = env.get_string(&out_apk_path) else { return std::ptr::null_mut(); };
    let ap_s = ap.to_string_lossy();
    let kp_s = kp.to_string_lossy();
    let cp_s = cp.to_string_lossy();
    let op_s = op.to_string_lossy();
    let Ok(file) = File::open(ap_s.as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() < 22 || meta.len() > MAX_ENGINE_MMAP_BYTES {
        return std::ptr::null_mut();
    }
    let Ok(apk_mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    let Ok(key_bytes) = std::fs::read(kp_s.as_ref()) else { return std::ptr::null_mut(); };
    let Ok(cert_bytes) = std::fs::read(cp_s.as_ref()) else { return std::ptr::null_mut(); };
    match rv_bridge::sign_apk_v123_rust(&apk_mmap[..], &key_bytes, &cert_bytes, op_s.as_ref()) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(e) => env.new_string(&format!("ERROR: {e}")).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeSignApkAuto<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    apk_path: JString<'local>,
    out_apk_path: JString<'local>,
) -> jstring {
    let Ok(ap) = env.get_string(&apk_path) else { return std::ptr::null_mut(); };
    let Ok(op) = env.get_string(&out_apk_path) else { return std::ptr::null_mut(); };
    let (ap_s, op_s) = (ap.to_string_lossy(), op.to_string_lossy());
    let Ok(file) = File::open(ap_s.as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() < 22 || meta.len() > MAX_ENGINE_MMAP_BYTES {
        return std::ptr::null_mut();
    }
    let Ok(apk_mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match rv_bridge::sign_apk_auto_rust(&apk_mmap[..], op_s.as_ref()) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(e) => env.new_string(&format!("ERROR: {e}")).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeReplaceArscString<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    arsc_path: JString<'local>,
    find_str: JString<'local>,
    replace_str: JString<'local>,
    out_arsc_path: JString<'local>,
) -> jstring {
    let Ok(ap) = env.get_string(&arsc_path) else { return std::ptr::null_mut(); };
    let Ok(fs) = env.get_string(&find_str) else { return std::ptr::null_mut(); };
    let Ok(rs) = env.get_string(&replace_str) else { return std::ptr::null_mut(); };
    let Ok(op) = env.get_string(&out_arsc_path) else { return std::ptr::null_mut(); };
    let ap_s = ap.to_string_lossy();
    let fs_s = fs.to_string_lossy();
    let rs_s = rs.to_string_lossy();
    let op_s = op.to_string_lossy();
    let Ok(file) = File::open(ap_s.as_ref()) else { return std::ptr::null_mut(); };
    let Ok(meta) = file.metadata() else { return std::ptr::null_mut(); };
    if meta.len() < 12 || meta.len() > MAX_MMAP_BYTES {
        return std::ptr::null_mut();
    }
    let Ok(mmap) = (unsafe { Mmap::map(&file) }) else { return std::ptr::null_mut(); };
    match rv_bridge::replace_arsc_string_rust(&mmap[..], fs_s.as_ref(), rs_s.as_ref(), op_s.as_ref()) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(e) => env.new_string(&format!("ERROR: {e}")).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeBuildDexFromSmaliDir<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    smali_dir: JString<'local>,
    out_dex_path: JString<'local>,
) -> jstring {
    let Ok(sd) = env.get_string(&smali_dir) else { return std::ptr::null_mut(); };
    let Ok(op) = env.get_string(&out_dex_path) else { return std::ptr::null_mut(); };
    let sd_s = sd.to_string_lossy();
    let op_s = op.to_string_lossy();
    match rv_bridge::build_dex_from_smali_dir_rust(sd_s.as_ref(), op_s.as_ref()) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(e) => env.new_string(&format!("ERROR: {e}")).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeHexDump<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    file_path: JString<'local>,
    offset: jni::sys::jlong,
    max_bytes: jint,
) -> jstring {
    let Ok(fp) = env.get_string(&file_path) else { return std::ptr::null_mut(); };
    let fp_s = fp.to_string_lossy();
    let off = offset.max(0) as u64;
    let max_b = max_bytes.max(16) as usize;
    match hex_ops::hex_dump_file(fp_s.as_ref(), off, max_b) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(e) => env.new_string(&format!("ERROR: {e}")).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeFindDuplicates<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    dir_path: JString<'local>,
    max_groups: jint,
) -> jstring {
    let Ok(dp) = env.get_string(&dir_path) else { return std::ptr::null_mut(); };
    let dp_s = dp.to_string_lossy();
    match batch_ops::find_duplicates_in_dir(dp_s.as_ref(), max_groups.max(1) as usize) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(e) => env.new_string(&format!("ERROR: {e}")).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeBatchRename<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    dir_path: JString<'local>,
    find_str: JString<'local>,
    replace_str: JString<'local>,
    prefix: JString<'local>,
    suffix: JString<'local>,
) -> jstring {
    let Ok(dp) = env.get_string(&dir_path) else { return std::ptr::null_mut(); };
    let Ok(fs) = env.get_string(&find_str) else { return std::ptr::null_mut(); };
    let Ok(rs) = env.get_string(&replace_str) else { return std::ptr::null_mut(); };
    let Ok(pf) = env.get_string(&prefix) else { return std::ptr::null_mut(); };
    let Ok(sf) = env.get_string(&suffix) else { return std::ptr::null_mut(); };
    let (dp_s, fs_s, rs_s, pf_s, sf_s) = (
        dp.to_string_lossy(),
        fs.to_string_lossy(),
        rs.to_string_lossy(),
        pf.to_string_lossy(),
        sf.to_string_lossy(),
    );
    match batch_ops::batch_rename_dir(dp_s.as_ref(), fs_s.as_ref(), rs_s.as_ref(), pf_s.as_ref(), sf_s.as_ref()) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(e) => env.new_string(&format!("ERROR: {e}")).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeCreateZip<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    src_path: JString<'local>,
    dst_zip: JString<'local>,
) -> jstring {
    let Ok(sp) = env.get_string(&src_path) else { return std::ptr::null_mut(); };
    let Ok(dz) = env.get_string(&dst_zip) else { return std::ptr::null_mut(); };
    let sp_s = sp.to_string_lossy();
    let dz_s = dz.to_string_lossy();
    match batch_ops::create_zip_from_path(sp_s.as_ref(), dz_s.as_ref()) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(e) => env.new_string(&format!("ERROR: {e}")).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeExtractArchiveExtra<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    src_path: JString<'local>,
    dst_dir: JString<'local>,
) -> jstring {
    let Ok(sp) = env.get_string(&src_path) else { return std::ptr::null_mut(); };
    let Ok(dd) = env.get_string(&dst_dir) else { return std::ptr::null_mut(); };
    let sp_s = sp.to_string_lossy();
    let dd_s = dd.to_string_lossy();
    match archive_extra::extract_extra_archive(sp_s.as_ref(), dd_s.as_ref()) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(e) => env.new_string(&format!("ERROR: {e}")).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeDisasmArm64<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    file_path: JString<'local>,
    offset: jni::sys::jlong,
    max_insns: jint,
) -> jstring {
    let Ok(fp) = env.get_string(&file_path) else { return std::ptr::null_mut(); };
    let fp_s = fp.to_string_lossy();
    match arm64_disasm::disasm_arm64_file(fp_s.as_ref(), offset.max(0) as u64, max_insns.max(1) as usize) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(e) => env.new_string(&format!("ERROR: {e}")).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeDisasmArm32<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    file_path: JString<'local>,
    offset: jni::sys::jlong,
    max_insns: jint,
) -> jstring {
    let Ok(fp) = env.get_string(&file_path) else { return std::ptr::null_mut(); };
    let fp_s = fp.to_string_lossy();
    match arm64_disasm::disasm_arm32_file(fp_s.as_ref(), offset.max(0) as u64, max_insns.max(1) as usize) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(e) => env.new_string(&format!("ERROR: {e}")).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativePatchFileBytes<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    file_path: JString<'local>,
    offset: jni::sys::jlong,
    hex_bytes: JString<'local>,
) -> jstring {
    let Ok(fp) = env.get_string(&file_path) else { return std::ptr::null_mut(); };
    let Ok(hb) = env.get_string(&hex_bytes) else { return std::ptr::null_mut(); };
    let fp_s = fp.to_string_lossy();
    let hb_s = hb.to_string_lossy();
    match hex_ops::patch_file_bytes(fp_s.as_ref(), offset.max(0) as u64, hb_s.as_ref()) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(e) => env.new_string(&format!("ERROR: {e}")).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeTranspileSmali<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    smali_text: JString<'local>,
    target_lang: JString<'local>,
) -> jstring {
    let Ok(st) = env.get_string(&smali_text) else { return std::ptr::null_mut(); };
    let Ok(tl) = env.get_string(&target_lang) else { return std::ptr::null_mut(); };
    let st_s = st.to_string_lossy();
    let tl_s = tl.to_string_lossy();
    let out = smali_transpile::transpile_smali(st_s.as_ref(), tl_s.as_ref());
    env.new_string(&out).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeCheckRoot<'local>(
    env: JNIEnv<'local>,
    _cls: JClass<'local>,
) -> jstring {
    let su_paths = [
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/data/adb/magisk/magisk",
        "/data/adb/ksu/bin/ksud",
    ];
    let found = su_paths.iter().find(|p| Path::new(p).exists()).copied();
    let status = match found {
        Some(p) => format!("ROOT_AVAILABLE:{p}"),
        None => "NON_ROOT_MODE".to_string(),
    };
    env.new_string(&status).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeCloneApk<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    src_apk: JString<'local>,
    old_pkg: JString<'local>,
    new_pkg: JString<'local>,
    dst_apk: JString<'local>,
) -> jstring {
    let Ok(sa) = env.get_string(&src_apk) else { return std::ptr::null_mut(); };
    let Ok(op) = env.get_string(&old_pkg) else { return std::ptr::null_mut(); };
    let Ok(np) = env.get_string(&new_pkg) else { return std::ptr::null_mut(); };
    let Ok(da) = env.get_string(&dst_apk) else { return std::ptr::null_mut(); };
    let (sa_s, op_s, np_s, da_s) = (
        sa.to_string_lossy(),
        op.to_string_lossy(),
        np.to_string_lossy(),
        da.to_string_lossy(),
    );
    match rv_bridge::clone_apk_rust(sa_s.as_ref(), op_s.as_ref(), np_s.as_ref(), da_s.as_ref()) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(e) => env.new_string(&format!("ERROR: {e}")).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeAuditApkProtection<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    apk_path: JString<'local>,
) -> jstring {
    let Ok(ap) = env.get_string(&apk_path) else { return std::ptr::null_mut(); };
    let ap_s = ap.to_string_lossy();
    match pairip_audit::audit_apk_protection(ap_s.as_ref()) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(e) => env.new_string(&format!("ERROR: {e}")).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeCleanProtectedSplit<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    src_apk: JString<'local>,
    dst_apk: JString<'local>,
) -> jstring {
    let Ok(sp) = env.get_string(&src_apk) else { return std::ptr::null_mut(); };
    let Ok(dp) = env.get_string(&dst_apk) else { return std::ptr::null_mut(); };
    let (sp_s, dp_s) = (sp.to_string_lossy(), dp.to_string_lossy());
    match pairip_audit::clean_protected_split_apk(sp_s.as_ref(), dp_s.as_ref()) {
        Ok(res) => env.new_string(&res).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
        Err(e) => env.new_string(&format!("ERROR: {e}")).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut()),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeParseLayoutHierarchy<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    xml_text: JString<'local>,
) -> jstring {
    let Ok(xt) = env.get_string(&xml_text) else { return std::ptr::null_mut(); };
    let out = layout_inspector::parse_layout_hierarchy(xt.to_string_lossy().as_ref());
    env.new_string(&out).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeFindLayoutNodeAt<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    xml_text: JString<'local>,
    x: jint,
    y: jint,
) -> jstring {
    let Ok(xt) = env.get_string(&xml_text) else { return std::ptr::null_mut(); };
    let out = layout_inspector::find_layout_node_at(xt.to_string_lossy().as_ref(), x, y);
    env.new_string(&out).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_rustmanager_app_core_RustCore_nativeLayoutStats<'local>(
    mut env: JNIEnv<'local>,
    _cls: JClass<'local>,
    xml_text: JString<'local>,
) -> jstring {
    let Ok(xt) = env.get_string(&xml_text) else { return std::ptr::null_mut(); };
    let out = layout_inspector::export_layout_stats(xt.to_string_lossy().as_ref());
    env.new_string(&out).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}
