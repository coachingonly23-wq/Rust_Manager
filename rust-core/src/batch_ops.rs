use flate2::write::DeflateEncoder;
use flate2::Compression;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::Path;

fn sha256_file(path: &str) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

/// Fast pure-Rust recursive duplicate finder (groups by exact file size, then SHA-256).
pub fn find_duplicates_in_dir(dir: &str, max_groups: usize) -> Result<String, String> {
    let root = Path::new(dir);
    if !root.is_dir() {
        return Err("Not a directory".to_string());
    }
    let mut by_size: HashMap<u64, Vec<String>> = HashMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else { continue; };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else { continue; };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file() && meta.len() > 0 {
                by_size.entry(meta.len()).or_default().push(p.to_string_lossy().into_owned());
            }
        }
    }

    let mut out = String::new();
    let mut groups = 0usize;
    for (size, paths) in by_size {
        if paths.len() < 2 {
            continue;
        }
        let mut by_hash: HashMap<String, Vec<String>> = HashMap::new();
        for p in paths {
            if let Ok(fp) = sha256_file(&p) {
                by_hash.entry(fp).or_default().push(p);
            }
        }
        for (hash, dups) in by_hash {
            if dups.len() < 2 {
                continue;
            }
            groups += 1;
            let _ = writeln!(out, "GROUP #{groups} ({size} B, SHA256={}...)", &hash[..hash.len().min(12)]);
            for d in dups {
                let _ = writeln!(out, "  {d}");
            }
            if groups >= max_groups {
                return Ok(out);
            }
        }
    }
    if groups == 0 {
        out.push_str("No duplicate files found.\n");
    }
    Ok(out)
}

/// Fast pure-Rust batch rename inside a directory (find/replace + prefix/suffix).
pub fn batch_rename_dir(
    dir: &str,
    find_str: &str,
    replace_str: &str,
    prefix: &str,
    suffix: &str,
) -> Result<String, String> {
    let root = Path::new(dir);
    let rd = fs::read_dir(root).map_err(|e| e.to_string())?;
    let mut renamed = 0usize;
    let mut errors = 0usize;
    for entry in rd.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(orig_name) = path.file_name().and_then(|s| s.to_str()) else { continue; };
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or(orig_name);
        let ext = path.extension().and_then(|s| s.to_str()).map(|e| format!(".{e}")).unwrap_or_default();
        let replaced = if !find_str.is_empty() {
            stem.replace(find_str, replace_str)
        } else {
            stem.to_string()
        };
        let new_name = format!("{prefix}{replaced}{suffix}{ext}");
        if new_name == orig_name || new_name.is_empty() {
            continue;
        }
        let target = root.join(&new_name);
        if target.exists() {
            errors += 1;
            continue;
        }
        if fs::rename(&path, &target).is_ok() {
            renamed += 1;
        } else {
            errors += 1;
        }
    }
    Ok(format!("OK;RENAMED={renamed};SKIPPED={errors}"))
}

/// Pure-Rust streaming ZIP packer (`flate2` + CRC32) for any file or directory.
pub fn create_zip_from_path(src_path: &str, dst_zip: &str) -> Result<String, String> {
    let src = Path::new(src_path);
    if !src.exists() {
        return Err("Source path does not exist".to_string());
    }
    let out_file = File::create(dst_zip).map_err(|e| e.to_string())?;
    let mut w = BufWriter::with_capacity(256 * 1024, out_file);

    struct CdEntry {
        name: Vec<u8>,
        crc: u32,
        comp_size: u32,
        uncomp_size: u32,
        local_off: u32,
    }

    let mut entries: Vec<CdEntry> = Vec::new();
    let mut out_pos: u64 = 0;

    let mut files: Vec<(std::path::PathBuf, String)> = Vec::new();
    if src.is_file() {
        let name = src.file_name().and_then(|s| s.to_str()).unwrap_or("file").to_string();
        files.push((src.to_path_buf(), name));
    } else {
        let mut stack = vec![src.to_path_buf()];
        while let Some(cur) = stack.pop() {
            let Ok(rd) = fs::read_dir(&cur) else { continue; };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.is_file() {
                    let rel = p.strip_prefix(src).unwrap_or(&p).to_string_lossy().replace('\\', "/");
                    files.push((p, rel));
                }
            }
        }
    }

    let mut raw_buf = Vec::new();
    for (fpath, entry_name) in files {
        raw_buf.clear();
        File::open(&fpath).and_then(|mut f| f.read_to_end(&mut raw_buf)).map_err(|e| e.to_string())?;
        let crc = crc32fast::hash(&raw_buf);
        let uncomp_size = raw_buf.len() as u32;
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&raw_buf).map_err(|e| e.to_string())?;
        let comp = enc.finish().map_err(|e| e.to_string())?;
        let comp_size = comp.len() as u32;
        let name_bytes = entry_name.into_bytes();
        let local_off = out_pos as u32;

        if out_pos + 30 + name_bytes.len() as u64 + comp.len() as u64 > u32::MAX as u64 {
            return Err("ZIP32 4GB limit exceeded".to_string());
        }

        let mut lfh = [0u8; 30];
        lfh[0..4].copy_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        lfh[4..6].copy_from_slice(&20u16.to_le_bytes());
        lfh[8..10].copy_from_slice(&8u16.to_le_bytes()); // DEFLATE
        lfh[14..18].copy_from_slice(&crc.to_le_bytes());
        lfh[18..22].copy_from_slice(&comp_size.to_le_bytes());
        lfh[22..26].copy_from_slice(&uncomp_size.to_le_bytes());
        lfh[26..28].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());

        w.write_all(&lfh).map_err(|e| e.to_string())?;
        w.write_all(&name_bytes).map_err(|e| e.to_string())?;
        w.write_all(&comp).map_err(|e| e.to_string())?;
        out_pos += 30 + name_bytes.len() as u64 + comp.len() as u64;

        entries.push(CdEntry {
            name: name_bytes,
            crc,
            comp_size,
            uncomp_size,
            local_off,
        });
    }

    let cd_start = out_pos as u32;
    let mut cd_size: u32 = 0;
    for e in &entries {
        let mut hdr = [0u8; 46];
        hdr[0..4].copy_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
        hdr[4..6].copy_from_slice(&20u16.to_le_bytes());
        hdr[6..8].copy_from_slice(&20u16.to_le_bytes());
        hdr[10..12].copy_from_slice(&8u16.to_le_bytes());
        hdr[16..20].copy_from_slice(&e.crc.to_le_bytes());
        hdr[20..24].copy_from_slice(&e.comp_size.to_le_bytes());
        hdr[24..28].copy_from_slice(&e.uncomp_size.to_le_bytes());
        hdr[28..30].copy_from_slice(&(e.name.len() as u16).to_le_bytes());
        hdr[42..46].copy_from_slice(&e.local_off.to_le_bytes());
        w.write_all(&hdr).map_err(|e| e.to_string())?;
        w.write_all(&e.name).map_err(|e| e.to_string())?;
        cd_size += 46 + e.name.len() as u32;
    }

    let count16 = entries.len().min(u16::MAX as usize) as u16;
    let mut eocd = [0u8; 22];
    eocd[0..4].copy_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    eocd[8..10].copy_from_slice(&count16.to_le_bytes());
    eocd[10..12].copy_from_slice(&count16.to_le_bytes());
    eocd[12..16].copy_from_slice(&cd_size.to_le_bytes());
    eocd[16..20].copy_from_slice(&cd_start.to_le_bytes());
    w.write_all(&eocd).map_err(|e| e.to_string())?;
    w.flush().map_err(|e| e.to_string())?;

    Ok(format!("OK;FILES={};BYTES={}", entries.len(), out_pos + cd_size as u64 + 22))
}
