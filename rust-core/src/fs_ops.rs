use flate2::read::DeflateDecoder;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Component, Path, PathBuf};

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

/// Zip-Slip-safe path join: rejects absolute paths, Windows prefixes, and `..` traversal.
fn safe_join(root: &Path, entry_name: &str) -> Option<PathBuf> {
    let normalized = entry_name.replace('\\', "/");
    if normalized.is_empty() || normalized.starts_with('/') {
        return None;
    }
    let mut out = root.to_path_buf();
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(seg) => out.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

/// Fast Zip-Slip-safe mmap archive extractor in Rust.
/// Uses direct zero-copy writes for STORED entries and streaming `flate2` for DEFLATE entries.
/// Returns `"OK;FILES=N;SKIPPED=M"` on success.
pub fn extract_zip_to_dir(src: &[u8], dst_dir: &str) -> Result<String, String> {
    let root = Path::new(dst_dir);
    fs::create_dir_all(root).map_err(|e| e.to_string())?;

    let (cd_off, cd_end) = crate::dex::find_zip_cd_range_pub(src)?;
    let mut p = cd_off;
    let mut extracted = 0usize;
    let mut skipped = 0usize;

    while p + 46 <= cd_end && src[p..p + 4] == [0x50, 0x4B, 0x01, 0x02] {
        let gp_flags = u16_le(src, p + 8).unwrap_or(0);
        let method = u16_le(src, p + 10).unwrap_or(0);
        let comp_size = u32_le(src, p + 20).unwrap_or(0) as usize;
        let name_len = u16_le(src, p + 28).unwrap_or(0) as usize;
        let extra_len = u16_le(src, p + 30).unwrap_or(0) as usize;
        let comment_len = u16_le(src, p + 32).unwrap_or(0) as usize;
        let lfh_off = u32_le(src, p + 42).unwrap_or(0) as usize;

        let cd_entry_end = p + 46 + name_len + extra_len + comment_len;
        if cd_entry_end > cd_end {
            break;
        }
        let raw_name = &src[p + 46..p + 46 + name_len];
        let name = String::from_utf8_lossy(raw_name);
        p = cd_entry_end;

        // Skip encrypted entries or unsupported compression methods (let Java fallback handle if needed)
        if (gp_flags & 0x01) != 0 || (method != 0 && method != 8) {
            return Err(format!("Unsupported entry flags/method for {name}"));
        }

        let Some(target) = safe_join(root, &name) else {
            skipped += 1;
            continue;
        };

        if name.ends_with('/') || name.ends_with('\\') {
            let _ = fs::create_dir_all(&target);
            continue;
        }

        if lfh_off + 30 > src.len() || src[lfh_off..lfh_off + 4] != [0x50, 0x4B, 0x03, 0x04] {
            skipped += 1;
            continue;
        }
        let lfh_name_len = u16_le(src, lfh_off + 26).unwrap_or(0) as usize;
        let lfh_extra_len = u16_le(src, lfh_off + 28).unwrap_or(0) as usize;
        let payload_start = lfh_off + 30 + lfh_name_len + lfh_extra_len;
        let Some(payload_end) = payload_start.checked_add(comp_size) else {
            skipped += 1;
            continue;
        };
        if payload_end > src.len() {
            skipped += 1;
            continue;
        }
        let payload = &src[payload_start..payload_end];

        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let out_file = File::create(&target).map_err(|e| e.to_string())?;
        let mut w = BufWriter::with_capacity(256 * 1024, out_file);
        if method == 0 {
            w.write_all(payload).map_err(|e| e.to_string())?;
        } else {
            let mut dec = DeflateDecoder::new(payload);
            std::io::copy(&mut dec, &mut w).map_err(|e| e.to_string())?;
        }
        w.flush().map_err(|e| e.to_string())?;
        extracted += 1;
    }

    Ok(format!("OK;FILES={extracted};SKIPPED={skipped}"))
}

/// Fast iterative, symlink-safe recursive directory byte counter in Rust.
/// Eliminates JVM `File.listFiles()` object churn on huge folders.
/// Returns `Ok(total_bytes)` or `Err` if root cannot be read.
pub fn dir_size_bytes(root_path: &str) -> Result<u64, String> {
    let root = Path::new(root_path);
    if !root.is_dir() {
        return Err("Not a directory".to_string());
    }
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    let mut total: u64 = 0;

    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            if dir == root {
                return Err("Directory unreadable".to_string());
            }
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file() {
                if let Ok(meta) = entry.metadata() {
                    total = total.saturating_add(meta.len());
                }
            }
        }
    }
    Ok(total)
}
