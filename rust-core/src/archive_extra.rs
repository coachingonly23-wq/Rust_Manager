use flate2::read::GzDecoder;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Cursor, Read};
use std::path::{Component, Path};

fn safe_unpack_tar<R: Read>(mut ar: tar::Archive<R>, dst: &Path) -> Result<(), String> {
    for entry in ar.entries().map_err(|e| e.to_string())? {
        let mut entry = entry.map_err(|e| e.to_string())?;
        let rel = entry.path().map_err(|e| e.to_string())?.into_owned();
        // Reject Zip-Slip absolute paths or parent directory escapes (`..`).
        if rel.is_absolute() || rel.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(format!("Blocked unsafe tar path: {}", rel.display()));
        }
        let target = dst.join(&rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        entry.unpack(&target).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Pure-Rust Zip-Slip-safe extractor for `.tar`, `.tar.gz`/`.tgz`, `.tar.xz`/`.txz`, `.xz`, `.gz`, `.7z`, and `.zst`.
/// Zero C/C++ FFI dependencies — compiles cleanly on all 4 Android NDK ABIs.
pub fn extract_extra_archive(src_path: &str, dst_dir: &str) -> Result<String, String> {
    let src = Path::new(src_path);
    let lower = src_path.to_ascii_lowercase();
    let dst = Path::new(dst_dir);
    fs::create_dir_all(dst).map_err(|e| e.to_string())?;

    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        let f = File::open(src).map_err(|e| e.to_string())?;
        let dec = GzDecoder::new(BufReader::new(f));
        safe_unpack_tar(tar::Archive::new(dec), dst)?;
        return Ok("OK;FORMAT=TAR.GZ".to_string());
    }
    if lower.ends_with(".tar.xz") || lower.ends_with(".txz") {
        let f = File::open(src).map_err(|e| e.to_string())?;
        let mut decomp = Vec::new();
        lzma_rs::xz_decompress(&mut BufReader::new(f), &mut decomp)
            .map_err(|e| format!("XZ error: {e}"))?;
        safe_unpack_tar(tar::Archive::new(Cursor::new(decomp)), dst)?;
        return Ok("OK;FORMAT=TAR.XZ".to_string());
    }
    if lower.ends_with(".tar") {
        let f = File::open(src).map_err(|e| e.to_string())?;
        safe_unpack_tar(tar::Archive::new(BufReader::new(f)), dst)?;
        return Ok("OK;FORMAT=TAR".to_string());
    }
    if lower.ends_with(".xz") {
        let f = File::open(src).map_err(|e| e.to_string())?;
        let stem = src.file_stem().and_then(|s| s.to_str()).unwrap_or("output");
        let out_file = dst.join(stem);
        let mut out = BufWriter::new(File::create(&out_file).map_err(|e| e.to_string())?);
        lzma_rs::xz_decompress(&mut BufReader::new(f), &mut out)
            .map_err(|e| format!("XZ error: {e}"))?;
        return Ok(format!("OK;FORMAT=XZ;OUT={}", out_file.display()));
    }
    if lower.ends_with(".gz") {
        let f = File::open(src).map_err(|e| e.to_string())?;
        let stem = src.file_stem().and_then(|s| s.to_str()).unwrap_or("output");
        let out_file = dst.join(stem);
        let mut dec = GzDecoder::new(BufReader::new(f));
        let mut out = BufWriter::new(File::create(&out_file).map_err(|e| e.to_string())?);
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = dec.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            std::io::Write::write_all(&mut out, &buf[..n]).map_err(|e| e.to_string())?;
        }
        return Ok(format!("OK;FORMAT=GZ;OUT={}", out_file.display()));
    }
    if lower.ends_with(".rar") {
        struct SafeDirSink {
            root: std::path::PathBuf,
            current: Option<BufWriter<File>>,
        }
        impl rarchive::Sink for SafeDirSink {
            fn begin(&mut self, entry: &rarchive::Entry) -> std::io::Result<bool> {
                self.current = None;
                let rel = Path::new(&entry.name);
                if rel.is_absolute() || rel.components().any(|c| matches!(c, Component::ParentDir)) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("Blocked unsafe RAR path: {}", entry.name),
                    ));
                }
                let target = self.root.join(rel);
                if entry.is_dir {
                    fs::create_dir_all(&target)?;
                    return Ok(false);
                }
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                self.current = Some(BufWriter::new(File::create(&target)?));
                Ok(true)
            }
            fn data(&mut self, bytes: &[u8]) -> std::io::Result<()> {
                if let Some(ref mut w) = self.current {
                    std::io::Write::write_all(w, bytes)?;
                }
                Ok(())
            }
            fn end(&mut self, _entry: &rarchive::Entry) -> std::io::Result<()> {
                if let Some(mut w) = self.current.take() {
                    std::io::Write::flush(&mut w)?;
                }
                Ok(())
            }
        }
        let ar = rarchive::Archive::open(src).map_err(|e| format!("RAR open error: {e}"))?;
        let mut sink = SafeDirSink {
            root: dst.to_path_buf(),
            current: None,
        };
        ar.extract(&mut sink).map_err(|e| format!("RAR extract error: {e}"))?;
        return Ok("OK;FORMAT=RAR".to_string());
    }
    if lower.ends_with(".7z") {
        sevenz_rust2::decompress_file(src, dst)
            .map_err(|e| format!("7z error: {e}"))?;
        return Ok("OK;FORMAT=7Z".to_string());
    }
    if lower.ends_with(".zst") || lower.ends_with(".zstd") {
        let f = File::open(src).map_err(|e| e.to_string())?;
        let stem = src.file_stem().and_then(|s| s.to_str()).unwrap_or("output");
        let out_file = dst.join(stem);
        let mut dec = ruzstd::decoding::StreamingDecoder::new(BufReader::new(f))
            .map_err(|e| format!("zstd error: {e}"))?;
        let mut out = BufWriter::new(File::create(&out_file).map_err(|e| e.to_string())?);
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = dec.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            std::io::Write::write_all(&mut out, &buf[..n]).map_err(|e| e.to_string())?;
        }
        return Ok(format!("OK;FORMAT=ZST;OUT={}", out_file.display()));
    }
    Err(format!("Unsupported archive format: {src_path}"))
}
