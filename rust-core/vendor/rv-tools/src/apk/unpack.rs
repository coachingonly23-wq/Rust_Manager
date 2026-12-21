use crate::apk::archive::ZipArchive;
use crate::axml::decoder::decode;
use crate::dex::DexFile;
use crate::error::{Result, RvError};
use crate::smali::disassembler::format_class_smali;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnpackReport {
    pub entries: usize,
    pub dex_files: usize,
    pub smali_files: usize,
    pub raw_dex_fallbacks: usize,
    pub manifest_decoded: bool,
    pub total_bytes: u64,
}

/// Validate a ZIP entry path and map it under `out_dir` safely.
fn safe_target(out_dir: &Path, entry_name: &str) -> Result<PathBuf> {
    if entry_name.is_empty() || entry_name.starts_with('/') || entry_name.contains('\\') {
        return Err(RvError::invalid_data(format!(
            "unsafe ZIP entry name '{entry_name}'"
        )));
    }
    let root = std::fs::canonicalize(out_dir)
        .map_err(|e| RvError::invalid_data(format!("output directory is not accessible: {e}")))?;
    let mut target = root.clone();
    for comp in entry_name.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                return Err(RvError::invalid_data(format!(
                    "ZIP entry '{entry_name}' escapes the output directory"
                )))
            }
            other => {
                if other.contains(':') && other.len() == 2 {
                    return Err(RvError::invalid_data(format!(
                        "ZIP entry '{entry_name}' has a drive prefix"
                    )));
                }
                target.push(other);
                if let Ok(metadata) = std::fs::symlink_metadata(&target) {
                    if metadata.file_type().is_symlink() {
                        return Err(RvError::invalid_data(format!(
                            "ZIP entry '{entry_name}' traverses a symlink"
                        )));
                    }
                }
            }
        }
    }
    if let Ok(canonical) = std::fs::canonicalize(&target) {
        if !canonical.starts_with(&root) {
            return Err(RvError::invalid_data(format!(
                "ZIP entry '{entry_name}' escapes the output directory"
            )));
        }
    }
    Ok(target)
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Write beside the destination and rename into place, so a failed write does
/// not leave a partially written unpacked file. The caller must have obtained
/// `path` from `safe_target`.
fn atomic_write(path: &Path, contents: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| RvError::invalid_data("output path has no parent"))?;
    let nonce = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp = parent.join(format!(".rv-unpack-{}-{nonce}.tmp", std::process::id()));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        file.write_all(contents)?;
        file.sync_all()?;
        std::fs::rename(&temp, path)?;
        Ok::<(), std::io::Error>(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result.map_err(RvError::from)
}

fn smali_relpath(dex_stem: &str, class_desc: &str) -> Result<String> {
    // Lpkg/Name$Inner; -> smali/pkg/Name$Inner.smali (dex_stem like "classes")
    let inner = class_desc
        .strip_prefix('L')
        .and_then(|s| s.strip_suffix(';'))
        .ok_or_else(|| {
            RvError::invalid_data(format!(
                "class descriptor '{class_desc}' is not an object type"
            ))
        })?;
    if inner.contains("..") || inner.contains('\\') {
        return Err(RvError::invalid_data(format!(
            "class descriptor '{class_desc}' maps to an unsafe path"
        )));
    }
    Ok(format!("{dex_stem}/{inner}.smali"))
}

fn dex_group_dir(dex_name: &str) -> String {
    // classes.dex -> smali ; classes2.dex -> smali_classes2
    let stem = dex_name.trim_end_matches(".dex");
    if stem == "classes" {
        "smali".to_string()
    } else {
        format!("smali_{stem}")
    }
}

/// Unpack an APK into a source directory:
/// - `AndroidManifest.xml` decoded to text XML (raw bytes kept if it
///   is not binary XML)
/// - each `classes*.dex` disassembled to `smali*/<class>.smali`
///   (raw DEX kept at its original path as a fallback if a class
///   cannot be disassembled)
/// - every other entry copied byte-for-byte
/// - `rv-unpack.json` metadata written at the root (skipped by build)
pub fn unpack_apk(apk_data: &[u8], out_dir: &Path) -> Result<UnpackReport> {
    if !out_dir.exists() {
        std::fs::create_dir_all(out_dir)?;
    }
    let zip = ZipArchive::parse(apk_data)?;
    let mut report = UnpackReport {
        entries: zip.entries().len(),
        dex_files: 0,
        smali_files: 0,
        raw_dex_fallbacks: 0,
        manifest_decoded: false,
        total_bytes: 0,
    };
    let mut written_smali: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();

    for entry in zip.entries() {
        let name = entry.name.clone();
        if entry.is_dir() {
            let dir = safe_target(out_dir, &name)?;
            std::fs::create_dir_all(dir)?;
            continue;
        }
        let content = zip.entry_data(entry)?;
        report.total_bytes += content.len() as u64;

        let is_dex = name == "classes.dex"
            || (name.starts_with("classes") && name.ends_with(".dex") && name.len() > 11);
        if is_dex {
            report.dex_files += 1;
            let stem = dex_group_dir(&name);
            match unpack_dex(&content, out_dir, &stem, &mut written_smali) {
                Ok(n) => {
                    report.smali_files += n;
                    continue;
                }
                Err(e) => {
                    eprintln!("warning: disassembling {name} failed ({e}); keeping raw DEX");
                    report.raw_dex_fallbacks += 1;
                    let target = safe_target(out_dir, &name)?;
                    if let Some(parent) = target.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    atomic_write(&target, &content)?;
                    continue;
                }
            }
        }
        if name == "AndroidManifest.xml" {
            let target = safe_target(out_dir, &name)?;
            match decode(&content) {
                Ok(doc) => {
                    let text = doc.to_text();
                    atomic_write(&target, text.as_bytes())?;
                    report.manifest_decoded = true;
                }
                Err(_) => {
                    atomic_write(&target, &content)?;
                }
            }
            continue;
        }
        let target = safe_target(out_dir, &name)?;
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        atomic_write(&target, &content)?;
    }

    let metadata = format!(
        "{{\"entries\":{},\"dex_files\":{},\"smali_files\":{},\"raw_dex_fallbacks\":{},\"manifest_decoded\":{},\"total_bytes\":{}}}\n",
        report.entries,
        report.dex_files,
        report.smali_files,
        report.raw_dex_fallbacks,
        report.manifest_decoded,
        report.total_bytes
    );
    let metadata_target = safe_target(out_dir, "rv-unpack.json")?;
    atomic_write(&metadata_target, metadata.as_bytes())?;
    Ok(report)
}

fn unpack_dex(
    dex_data: &[u8],
    out_dir: &Path,
    group_dir: &str,
    written: &mut std::collections::HashSet<PathBuf>,
) -> Result<usize> {
    let dex = DexFile::parse(dex_data)?;
    let mut count = 0usize;
    for ci in 0..dex.class_defs.len() {
        let desc = dex.type_name(dex.class_defs[ci].class_idx)?.to_string();
        let rel = smali_relpath(group_dir, &desc)?;
        let target = safe_target(out_dir, &rel)?;
        if written.contains(&target) {
            return Err(RvError::invalid_data(format!(
                "two classes map to the same smali path {rel}"
            )));
        }
        let text = format_class_smali(&dex, ci)?;
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        atomic_write(&target, text.as_bytes())?;
        written.insert(target);
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apk::archive::{write_zip, ZipWriteEntry};

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rv-unpack-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn unpack_minimal_apk() {
        let dir = tempdir("min1");
        let mut w = crate::core::writer::Writer::new();
        w.bytes(b"hello");
        let apk = write_zip(&[
            ZipWriteEntry::stored("res/raw.txt", b"resource-bytes".to_vec()),
            ZipWriteEntry::stored(
                "META-INF/MANIFEST.MF",
                b"Manifest-Version: 1.0\r\n".to_vec(),
            ),
        ])
        .unwrap();
        let report = unpack_apk(&apk, &dir).unwrap();
        assert_eq!(report.entries, 2);
        assert_eq!(
            std::fs::read(dir.join("res/raw.txt")).unwrap(),
            b"resource-bytes"
        );
        assert!(dir.join("rv-unpack.json").is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn zip_slip_rejected() {
        let dir = tempdir("slip1");
        // "../evil.txt" cannot be produced by write_zip validation, so
        // craft the archive by hand through the writer's raw path:
        // use a name that passes writer checks but escapes on unpack
        // via a nested ".." segment is also rejected by the writer, so
        // test safe_target directly.
        assert!(safe_target(&dir, "../evil.txt").is_err());
        assert!(safe_target(&dir, "a/../../evil.txt").is_err());
        assert!(safe_target(&dir, "/abs.txt").is_err());
        assert!(safe_target(&dir, "a/b.txt").is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_components_are_rejected() {
        use std::os::unix::fs::symlink;

        let dir = tempdir("symlink1");
        let outside = tempdir("symlink-outside");
        symlink(&outside, dir.join("redirect")).unwrap();
        let apk = write_zip(&[ZipWriteEntry::stored(
            "redirect/escaped.txt",
            b"must not be written".to_vec(),
        )])
        .unwrap();

        assert!(unpack_apk(&apk, &dir).is_err());
        assert!(!outside.join("escaped.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn writes_are_atomic_and_leave_no_temp_file() {
        let dir = tempdir("atomic1");
        let target = dir.join("out.txt");
        atomic_write(&target, b"complete").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"complete");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn smali_relpath_mapping() {
        assert_eq!(
            smali_relpath("smali", "Lcom/example/Foo$Bar;").unwrap(),
            "smali/com/example/Foo$Bar.smali"
        );
        assert!(smali_relpath("smali", "I").is_err());
        assert_eq!(dex_group_dir("classes.dex"), "smali");
        assert_eq!(dex_group_dir("classes3.dex"), "smali_classes3");
    }
}
