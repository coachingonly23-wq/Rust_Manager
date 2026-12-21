use crate::core::reader::Reader;

/// Kind of file recognised purely from its leading bytes (and, for
/// ZIP containers, from the entry names inside).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileKind {
    Apk,
    Zip,
    Dex,
    Elf,
    Pe,
    MachO,
    Unknown,
}

impl FileKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            FileKind::Apk => "apk",
            FileKind::Zip => "zip",
            FileKind::Dex => "dex",
            FileKind::Elf => "elf",
            FileKind::Pe => "pe",
            FileKind::MachO => "mach-o",
            FileKind::Unknown => "unknown",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            FileKind::Apk => "Android application package (APK)",
            FileKind::Zip => "ZIP archive",
            FileKind::Dex => "Dalvik Executable (DEX)",
            FileKind::Elf => "Executable and Linkable Format (ELF)",
            FileKind::Pe => "Portable Executable (PE)",
            FileKind::MachO => "Mach-O binary",
            FileKind::Unknown => "Unknown / unrecognised",
        }
    }

    pub fn mime_type(&self) -> &'static str {
        match self {
            FileKind::Apk => "application/vnd.android.package-archive",
            FileKind::Zip => "application/zip",
            FileKind::Dex => "application/x-dex",
            FileKind::Elf => "application/x-executable",
            FileKind::Pe => "application/x-pe",
            FileKind::MachO => "application/x-mach-binary",
            FileKind::Unknown => "application/octet-stream",
        }
    }
}

/// Result of magic-byte detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    pub kind: FileKind,
    /// Short factual note (e.g. DEX version, Mach-O bitness, ZIP entries).
    pub detail: String,
    /// Entry names found inside a ZIP/APK container (empty otherwise).
    pub zip_entries: Vec<String>,
}

impl Detection {
    fn unknown(detail: impl Into<String>) -> Self {
        Detection {
            kind: FileKind::Unknown,
            detail: detail.into(),
            zip_entries: Vec::new(),
        }
    }
}

/// Scan ZIP local file headers for entry names.
///
/// Bounds-checked throughout: a truncated archive yields the entries
/// collected so far. Central-directory records (`PK\x01\x02`) are also
/// consulted so archives whose local headers use data descriptors or
/// ZIP64 still expose names.
pub fn zip_entry_names(data: &[u8]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let push_name = |raw: &[u8], names: &mut Vec<String>| {
        if let Ok(s) = std::str::from_utf8(raw) {
            if !s.is_empty() && !names.iter().any(|n| n == s) {
                names.push(s.to_string());
            }
        }
    };

    let mut pos = 0usize;
    while pos + 4 <= data.len() {
        let sig = &data[pos..pos + 4];
        if sig == b"PK\x03\x04" {
            // Local file header: nameLen at +26, extraLen at +28.
            let mut r = match Reader::at(data, pos) {
                Ok(r) => r,
                Err(_) => break,
            };
            let _ = r.skip(26);
            let name_len = match r.u16_le() {
                Ok(v) => v as usize,
                Err(_) => break,
            };
            let extra_len = match r.u16_le() {
                Ok(v) => v as usize,
                Err(_) => break,
            };
            let name_start = pos + 30;
            match data.get(name_start..name_start.saturating_add(name_len)) {
                Some(raw) => push_name(raw, &mut names),
                None => break,
            }
            // Advance past this entry if sizes are sane; otherwise keep
            // scanning forward byte-by-byte for the next signature.
            let compressed = Reader::at(data, pos)
                .ok()
                .and_then(|mut rr| {
                    let _ = rr.skip(18);
                    rr.u32_le().ok()
                })
                .unwrap_or(0) as usize;
            let next = name_start
                .saturating_add(name_len)
                .saturating_add(extra_len)
                .saturating_add(compressed);
            if next > pos && next <= data.len() {
                pos = next;
            } else {
                pos += 4;
            }
        } else if sig == b"PK\x01\x02" {
            // Central directory header: nameLen at +28.
            let name_len = Reader::new(data).u16_le_at(pos + 28).unwrap_or(0) as usize;
            if let Some(raw) = data.get(pos + 46..pos + 46 + name_len) {
                push_name(raw, &mut names);
            }
            pos += 4;
        } else {
            pos += 1;
        }
    }
    names
}

fn is_apk_entry(name: &str) -> bool {
    name == "AndroidManifest.xml"
        || name == "resources.arsc"
        || name == "classes.dex"
        || (name.starts_with("classes") && name.ends_with(".dex") && name.len() > 9)
}

/// Detect the file kind from leading bytes. Never panics; short or
/// empty input yields [`FileKind::Unknown`] with an explanatory note.
pub fn detect(data: &[u8]) -> Detection {
    if data.is_empty() {
        return Detection::unknown("empty input");
    }

    // ZIP / APK: PK\x03\x04, PK\x05\x06 (empty archive), PK\x07\x08 (spanned)
    if data.len() >= 4
        && &data[0..2] == b"PK"
        && (data[2] == 0x03 || data[2] == 0x05 || data[2] == 0x07)
    {
        let entries = zip_entry_names(data);
        let is_apk = entries.iter().any(|n| is_apk_entry(n));
        let kind = if is_apk { FileKind::Apk } else { FileKind::Zip };
        let detail = if is_apk {
            "ZIP container with AndroidManifest.xml / classes*.dex / resources.arsc entry"
                .to_string()
        } else {
            format!(
                "ZIP container ({} local/central entries visible)",
                entries.len()
            )
        };
        return Detection {
            kind,
            detail,
            zip_entries: entries,
        };
    }

    // DEX: "dex\n" + 3 ASCII digits + NUL
    if data.len() >= 8 && &data[0..4] == b"dex\n" && data[7] == 0 {
        let ver = &data[4..7];
        if ver.iter().all(|b| b.is_ascii_digit()) {
            let version = String::from_utf8_lossy(ver).into_owned();
            return Detection {
                kind: FileKind::Dex,
                detail: format!("DEX version {version}"),
                zip_entries: Vec::new(),
            };
        }
        return Detection::unknown(
            "dex\\n magic present but version bytes 4..7 are not ASCII digits",
        );
    }
    if data.len() >= 4 && &data[0..4] == b"dex\n" {
        return Detection::unknown("truncated DEX magic (need 8 bytes: dex\\nNNN\\0)");
    }

    // ELF: 0x7F 'E' 'L' 'F'
    if data.len() >= 4 && data[0] == 0x7F && &data[1..4] == b"ELF" {
        return Detection {
            kind: FileKind::Elf,
            detail: "ELF magic".to_string(),
            zip_entries: Vec::new(),
        };
    }

    // PE: 'M' 'Z' ... 'P' 'E' \0 \0 at e_lfanew (u32 LE at 0x3C)
    if data.len() >= 2 && &data[0..2] == b"MZ" {
        if data.len() < 0x40 {
            return Detection::unknown("DOS MZ header truncated (no e_lfanew at 0x3C)");
        }
        let e_lfanew = match Reader::new(data).u32_le_at(0x3C) {
            Ok(v) => v as usize,
            Err(_) => return Detection::unknown("DOS MZ header truncated"),
        };
        match data.get(e_lfanew..e_lfanew.saturating_add(4)) {
            Some(sig) if sig == b"PE\0\0" => {
                return Detection {
                    kind: FileKind::Pe,
                    detail: format!("PE signature at offset 0x{e_lfanew:x}"),
                    zip_entries: Vec::new(),
                };
            }
            Some(_) => {
                return Detection::unknown(format!(
                    "MZ header present but no PE signature at e_lfanew=0x{e_lfanew:x}"
                ));
            }
            None => {
                return Detection::unknown(format!(
                    "MZ header truncated: e_lfanew=0x{e_lfanew:x} beyond input length {}",
                    data.len()
                ));
            }
        }
    }

    // Mach-O magics (as stored on disk)
    if data.len() >= 4 {
        let m = &data[0..4];
        let (kind_detail, is_fat): (&str, bool) = if m == [0xFE, 0xED, 0xFA, 0xCE] {
            ("Mach-O 32-bit, big-endian", false)
        } else if m == [0xCE, 0xFA, 0xED, 0xFE] {
            ("Mach-O 32-bit, little-endian", false)
        } else if m == [0xFE, 0xED, 0xFA, 0xCF] {
            ("Mach-O 64-bit, big-endian", false)
        } else if m == [0xCF, 0xFA, 0xED, 0xFE] {
            ("Mach-O 64-bit, little-endian", false)
        } else if m == [0xCA, 0xFE, 0xBA, 0xBE] {
            ("Mach-O fat (universal), big-endian fat header", true)
        } else if m == [0xBE, 0xBA, 0xFE, 0xCA] {
            ("Mach-O fat (universal), little-endian fat header", true)
        } else if m == [0xCA, 0xFE, 0xBA, 0xBF] || m == [0xBF, 0xBA, 0xFE, 0xCA] {
            ("Mach-O fat 64 (universal)", true)
        } else {
            ("", false)
        };
        if !kind_detail.is_empty() {
            let _ = is_fat;
            return Detection {
                kind: FileKind::MachO,
                detail: kind_detail.to_string(),
                zip_entries: Vec::new(),
            };
        }
    }

    Detection::unknown("no recognised magic bytes")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zip_with(entries: &[&str]) -> Vec<u8> {
        // Minimal local-file-header-only ZIP (stored, zero sizes except
        // we still write compressed size 0 so the scanner walks names).
        let mut out = Vec::new();
        for name in entries {
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&[0u8; 22]); // up to nameLen offset 26 (4 sig + 22)
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
        }
        out
    }

    #[test]
    fn detects_dex_versions() {
        for v in ["035", "037", "038", "039", "040", "041"] {
            let mut d = Vec::new();
            d.extend_from_slice(b"dex\n");
            d.extend_from_slice(v.as_bytes());
            d.push(0);
            d.extend_from_slice(&[0u8; 64]);
            let det = detect(&d);
            assert_eq!(det.kind, FileKind::Dex, "version {v}");
            assert!(det.detail.contains(v));
        }
    }

    #[test]
    fn detects_zip_and_apk() {
        let z = zip_with(&["hello.txt"]);
        assert_eq!(detect(&z).kind, FileKind::Zip);
        let a = zip_with(&["AndroidManifest.xml", "classes.dex"]);
        let det = detect(&a);
        assert_eq!(det.kind, FileKind::Apk);
        assert!(det.zip_entries.iter().any(|n| n == "classes.dex"));
        let a2 = zip_with(&["classes2.dex"]);
        assert_eq!(detect(&a2).kind, FileKind::Apk);
    }

    #[test]
    fn detects_empty_zip() {
        let det = detect(b"PK\x05\x06");
        assert_eq!(det.kind, FileKind::Zip);
    }

    #[test]
    fn detects_elf() {
        assert_eq!(detect(b"\x7fELF\x02\x01\x01\0").kind, FileKind::Elf);
    }

    #[test]
    fn detects_pe() {
        let mut d = vec![0u8; 0x40];
        d[0] = b'M';
        d[1] = b'Z';
        d[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        d.extend_from_slice(b"PE\0\0");
        d.extend_from_slice(&[0u8; 20]);
        assert_eq!(detect(&d).kind, FileKind::Pe);
    }

    #[test]
    fn detects_macho() {
        assert_eq!(
            detect(&[0xCF, 0xFA, 0xED, 0xFE, 0, 0, 0, 0]).kind,
            FileKind::MachO
        );
        assert_eq!(
            detect(&[0xFE, 0xED, 0xFA, 0xCE, 0, 0, 0, 0]).kind,
            FileKind::MachO
        );
        assert_eq!(
            detect(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 0]).kind,
            FileKind::MachO
        );
    }

    #[test]
    fn malformed_inputs_are_unknown_not_panics() {
        assert_eq!(detect(&[]).kind, FileKind::Unknown);
        assert_eq!(detect(&[0x50]).kind, FileKind::Unknown);
        assert_eq!(detect(b"PK").kind, FileKind::Unknown);
        assert_eq!(detect(b"dex\n").kind, FileKind::Unknown);
        assert_eq!(detect(b"dex\n0X9\0xxxx").kind, FileKind::Unknown);
        assert_eq!(detect(b"MZ").kind, FileKind::Unknown);
        assert_eq!(detect(b"\x7fEL").kind, FileKind::Unknown);
        assert_eq!(detect(&[0xCA, 0xFE]).kind, FileKind::Unknown);
        // MZ with absurd e_lfanew
        let mut d = vec![0u8; 0x40];
        d[0] = b'M';
        d[1] = b'Z';
        d[0x3C..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(detect(&d).kind, FileKind::Unknown);
    }

    #[test]
    fn every_truncation_of_valid_headers_is_safe() {
        let mut dex = b"dex\n039\0".to_vec();
        dex.extend_from_slice(&[7u8; 100]);
        let mut pe = vec![0u8; 0x80];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        let z = zip_with(&["AndroidManifest.xml", "classes.dex"]);
        for sample in [&dex, &pe, &z] {
            for cut in 0..sample.len() {
                let _ = detect(&sample[..cut]);
                let _ = zip_entry_names(&sample[..cut]);
            }
        }
    }
}
