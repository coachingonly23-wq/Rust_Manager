use memmap2::Mmap;
use std::fmt::Write as _;
use std::fs::File;

/// Fast zero-copy mmap Hex + ASCII inspector in pure Rust.
/// Returns formatted lines: `OFFSET  XX XX XX ...  |ASCII|`
pub fn hex_dump_file(path: &str, offset: u64, max_bytes: usize) -> Result<String, String> {
    let file = File::open(path).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    let total = meta.len();
    if total == 0 || offset >= total {
        return Ok(String::new());
    }
    let count = ((total - offset) as usize).min(max_bytes.min(64 * 1024));
    let slice_bytes: Vec<u8> = if total <= crate::MAX_ENGINE_MMAP_BYTES {
        // SAFETY: Read-only mmap bounded by MAX_ENGINE_MMAP_BYTES.
        let mmap = unsafe { Mmap::map(&file) }.map_err(|e| e.to_string())?;
        let start = offset as usize;
        let end = (start + count).min(mmap.len());
        mmap[start..end].to_vec()
    } else {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = file;
        f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; count];
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        buf.truncate(n);
        buf
    };

    let mut out = String::with_capacity(slice_bytes.len() * 5);
    let _ = writeln!(out, "FILE_SIZE={total}  OFFSET=0x{offset:08X}  SHOWN={}", slice_bytes.len());
    for (row_idx, chunk) in slice_bytes.chunks(16).enumerate() {
        let addr = offset + (row_idx * 16) as u64;
        let _ = write!(out, "{addr:08X}  ");
        for i in 0..16 {
            if let Some(&b) = chunk.get(i) {
                let _ = write!(out, "{b:02X} ");
            } else {
                out.push_str("   ");
            }
            if i == 7 {
                out.push(' ');
            }
        }
        out.push_str(" |");
        for &b in chunk {
            let ch = if (0x20..=0x7E).contains(&b) { b as char } else { '.' };
            out.push(ch);
        }
        out.push_str("|\n");
    }
    Ok(out)
}

/// Pure-Rust in-place binary byte patcher (for `.so`, `.dex`, `.bin`, etc.).
/// Accepts hex bytes such as `"20 00 80 52 C0 03 5F D6"` (spaces optional).
pub fn patch_file_bytes(path: &str, offset: u64, hex_str: &str) -> Result<String, String> {
    use std::io::{Seek, SeekFrom, Write};
    let clean: String = hex_str.chars().filter(|c| !c.is_whitespace() && *c != ':' && *c != '-').collect();
    if clean.is_empty() || clean.len() % 2 != 0 {
        return Err("Hex bytes must be a non-empty even-length hex string".to_string());
    }
    let mut patch = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        let b = u8::from_str_radix(&clean[i..i + 2], 16)
            .map_err(|_| format!("Invalid hex byte: {}", &clean[i..i + 2]))?;
        patch.push(b);
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    let end = offset.checked_add(patch.len() as u64).ok_or("Offset overflow")?;
    if end > meta.len() {
        return Err(format!("Patch exceeds file size ({} > {})", end, meta.len()));
    }
    file.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
    file.write_all(&patch).map_err(|e| e.to_string())?;
    file.flush().map_err(|e| e.to_string())?;
    Ok(format!("OK;PATCHED={};OFFSET=0x{offset:08X}", patch.len()))
}
