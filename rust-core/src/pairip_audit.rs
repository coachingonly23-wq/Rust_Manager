// Pure-Rust Protected Split / PairIP / Packer Auditor & Safe Sanitizer.
// Memory-maps APKs read-only, inspects ZIP entries, AndroidManifest.xml (UTF-8 & UTF-16LE),
// and DEX bytecode markers without mutating VMRunner calls or corrupting native stubs.

use flate2::read::DeflateDecoder;
use memchr::memmem;
use memmap2::Mmap;
use std::fmt::Write as _;
use std::fs::File;
use std::io::Read;

const PAIRIP_MANIFEST_MARKERS: &[(&[u8], &str)] = &[
    (b"com.pairip.application.Application", "PairIP Application stub"),
    (b"com.pairip.SignatureCheck", "PairIP SignatureCheck"),
    (b"com.pairip.licensecheck", "PairIP LicenseCheck"),
    (b"com.pairip.StartupLauncher", "PairIP StartupLauncher"),
    (b"com.android.vending.splits.required", "Play Store splits.required"),
    (b"com.android.vending.splits", "Play Store splits metadata"),
    (b"com.android.vending.derived.apk.id", "Play derived APK ID"),
    (b"com.android.stamp.source", "Play Stamp source"),
    (b"com.android.stamp.type", "Play Stamp type"),
    (b"requiredSplitTypes", "requiredSplitTypes attribute"),
    (b"isSplitRequired", "isSplitRequired attribute"),
    (b"isolatedSplits", "isolatedSplits attribute"),
    (b"splitTypes", "splitTypes attribute"),
];

const PAIRIP_DEX_MARKERS: &[(&[u8], &str)] = &[
    (b"Lcom/pairip/VMRunner;", "PairIP VMRunner class"),
    (b"Lcom/pairip/SignatureCheck;", "PairIP SignatureCheck class"),
    (b"Lcom/pairip/licensecheck/LicenseActivity;", "PairIP LicenseActivity"),
    (b"Lcom/pairip/application/Application;", "PairIP Application wrapper"),
    (b"libpairipcore", "PairIP native loader reference"),
];

const PACKER_LIB_MARKERS: &[(&str, &str)] = &[
    ("libpairipcore.so", "Google PairIP / AIP"),
    ("libjiagu", "Qihoo 360 Jiagu"),
    ("libdexhelper", "Bangcle / SecNeo"),
    ("libsecexe", "SecShell"),
    ("libshell", "Tencent Legu / Shell"),
    ("libtup", "Tencent TP"),
    ("libnesec", "NetEase YiDun"),
    ("libkwsgmain", "Kuaishou Packer"),
    ("libprotect", "Generic Native Protector"),
    ("libxigncode", "Xigncode Anti-Cheat"),
    ("libil2cpp.so", "Unity IL2CPP (not a packer)"),
];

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

fn to_utf16le(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(b);
        out.push(0x00);
    }
    out
}

fn inflate_bounded(payload: &[u8], method: u16, max_bytes: usize) -> Option<Vec<u8>> {
    if method == 0 {
        let len = payload.len().min(max_bytes);
        return Some(payload[..len].to_vec());
    }
    if method == 8 {
        let mut out = Vec::new();
        let mut dec = DeflateDecoder::new(payload).take(max_bytes as u64);
        dec.read_to_end(&mut out).ok()?;
        return Some(out);
    }
    None
}

pub fn audit_apk_protection(apk_path: &str) -> Result<String, String> {
    let file = File::open(apk_path).map_err(|e| format!("Open failed: {e}"))?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if meta.len() < 22 || meta.len() > crate::MAX_ENGINE_MMAP_BYTES {
        return Err("APK size out of mmap range".to_string());
    }
    // SAFETY: Read-only mmap bounded by MAX_ENGINE_MMAP_BYTES.
    let mmap = unsafe { Mmap::map(&file) }.map_err(|e| e.to_string())?;
    let src = &mmap[..];

    let (cd_off, cd_end) = crate::dex::find_zip_cd_range_pub(src)?;
    let mut p = cd_off;

    let mut total_entries = 0usize;
    let mut dex_entries = 0usize;
    let mut has_stamp_cert = false;
    let mut stamp_meta_count = 0usize;
    let mut pairip_libs: Vec<String> = Vec::new();
    let mut pairip_assets: Vec<String> = Vec::new();
    let mut packer_hits: Vec<String> = Vec::new();
    let mut manifest_hits: Vec<String> = Vec::new();
    let mut dex_hits: Vec<String> = Vec::new();
    let mut split_flag = false;

    while p + 46 <= cd_end && src[p..p + 4] == [0x50, 0x4B, 0x01, 0x02] {
        let method = u16_le(src, p + 10).unwrap_or(0);
        let comp_size = u32_le(src, p + 20).unwrap_or(0) as usize;
        let name_len = u16_le(src, p + 28).unwrap_or(0) as usize;
        let extra_len = u16_le(src, p + 30).unwrap_or(0) as usize;
        let comment_len = u16_le(src, p + 32).unwrap_or(0) as usize;
        let lfh_off = u32_le(src, p + 42).unwrap_or(0) as usize;
        let end = p + 46 + name_len + extra_len + comment_len;
        if end > cd_end {
            break;
        }
        let name = String::from_utf8_lossy(&src[p + 46..p + 46 + name_len]).into_owned();
        let lower = name.to_ascii_lowercase();
        p = end;
        total_entries += 1;

        if lower == "stamp-cert-sha256" {
            has_stamp_cert = true;
        } else if lower.starts_with("meta-inf/stamp-") || lower.starts_with("meta-inf/bndltool.") {
            stamp_meta_count += 1;
        } else if lower.contains("pairip") && lower.ends_with(".so") {
            pairip_libs.push(name.clone());
        } else if lower.starts_with("assets/") && lower.contains("pairip") {
            pairip_assets.push(name.clone());
        }

        if lower.starts_with("lib/") && lower.ends_with(".so") {
            let file_only = lower.rsplit('/').next().unwrap_or(&lower);
            for &(marker, label) in PACKER_LIB_MARKERS {
                if file_only.contains(marker) {
                    let hit = format!("{label} ({name})");
                    if !packer_hits.contains(&hit) {
                        packer_hits.push(hit);
                    }
                }
            }
        }

        // Extract & scan AndroidManifest.xml (up to 4 MB)
        if name == "AndroidManifest.xml" && lfh_off + 30 <= src.len() && src[lfh_off..lfh_off + 4] == [0x50, 0x4B, 0x03, 0x04] {
            let lfh_n = u16_le(src, lfh_off + 26).unwrap_or(0) as usize;
            let lfh_e = u16_le(src, lfh_off + 28).unwrap_or(0) as usize;
            let ps = lfh_off + 30 + lfh_n + lfh_e;
            if let Some(pe) = ps.checked_add(comp_size) {
                if pe <= src.len() {
                    if let Some(xml_bytes) = inflate_bounded(&src[ps..pe], method, 4 * 1024 * 1024) {
                        for &(pat, label) in PAIRIP_MANIFEST_MARKERS {
                            let u16 = to_utf16le(pat);
                            if memmem::find(&xml_bytes, pat).is_some() || memmem::find(&xml_bytes, &u16).is_some() {
                                let label_s = label.to_string();
                                if label.contains("split") || label.contains("Split") {
                                    split_flag = true;
                                }
                                if !manifest_hits.contains(&label_s) {
                                    manifest_hits.push(label_s);
                                }
                            }
                        }
                    }
                }
            }
        }

        // Bounded scan of classes*.dex (up to 16 MB per DEX)
        if lower.starts_with("classes") && lower.ends_with(".dex") {
            dex_entries += 1;
            if dex_entries <= 16 && lfh_off + 30 <= src.len() && src[lfh_off..lfh_off + 4] == [0x50, 0x4B, 0x03, 0x04] {
                let lfh_n = u16_le(src, lfh_off + 26).unwrap_or(0) as usize;
                let lfh_e = u16_le(src, lfh_off + 28).unwrap_or(0) as usize;
                let ps = lfh_off + 30 + lfh_n + lfh_e;
                if let Some(pe) = ps.checked_add(comp_size) {
                    if pe <= src.len() {
                        if let Some(dex_bytes) = inflate_bounded(&src[ps..pe], method, 16 * 1024 * 1024) {
                            for &(pat, label) in PAIRIP_DEX_MARKERS {
                                if memmem::find(&dex_bytes, pat).is_some() {
                                    let hit = format!("{label} in {name}");
                                    if !dex_hits.contains(&hit) {
                                        dex_hits.push(hit);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let has_pairip = !pairip_libs.is_empty()
        || !dex_hits.is_empty()
        || manifest_hits.iter().any(|h| h.contains("PairIP"));
    let has_real_packer = packer_hits
        .iter()
        .any(|h| !h.contains("IL2CPP") && !h.contains("PairIP"));

    let status = if has_pairip {
        "PAIRIP_DETECTED"
    } else if has_real_packer {
        "PACKER_DETECTED"
    } else if split_flag || has_stamp_cert || stamp_meta_count > 0 {
        "SPLIT_OR_STAMP_PROTECTED"
    } else {
        "CLEAN"
    };

    let mut out = String::with_capacity(1024);
    let _ = writeln!(out, "STATUS: {status}");
    let _ = writeln!(out, "ENTRIES: {total_entries} | DEX: {dex_entries} | STAMP_CERT: {has_stamp_cert} | STAMP_META: {stamp_meta_count}");
    let _ = writeln!(out);

    if !pairip_libs.is_empty() {
        let _ = writeln!(out, "[PairIP Native Libraries]");
        for l in &pairip_libs {
            let _ = writeln!(out, "  • {l}");
        }
        let _ = writeln!(out);
    }
    if !pairip_assets.is_empty() {
        let _ = writeln!(out, "[PairIP Assets]");
        for a in &pairip_assets {
            let _ = writeln!(out, "  • {a}");
        }
        let _ = writeln!(out);
    }
    if !manifest_hits.is_empty() {
        let _ = writeln!(out, "[Manifest Split / Protection Markers]");
        for m in &manifest_hits {
            let _ = writeln!(out, "  • {m}");
        }
        let _ = writeln!(out);
    }
    if !dex_hits.is_empty() {
        let _ = writeln!(out, "[DEX VM / License Markers]");
        for d in &dex_hits {
            let _ = writeln!(out, "  • {d}");
        }
        let _ = writeln!(out);
    }
    if !packer_hits.is_empty() {
        let _ = writeln!(out, "[Native Library Signatures]");
        for pk in &packer_hits {
            let _ = writeln!(out, "  • {pk}");
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "[Recommended Action]");
    if has_pairip {
        let _ = writeln!(out, "  1. Run 'Sanitize Split & Stamp' below to neutralize Play split flags & stamp files.");
        let _ = writeln!(out, "  2. Note: libpairipcore.so / VMRunner is NOT deleted automatically (deleting breaks executeVM).");
        let _ = writeln!(out, "  3. After sanitizing, sign the APK with 1-Click Auto-Sign before installing.");
    } else if has_real_packer {
        let _ = writeln!(out, "  • Native packer detected. Standard manifest sanitize works; avoid modifying packed DEX directly.");
    } else if split_flag || has_stamp_cert || stamp_meta_count > 0 {
        let _ = writeln!(out, "  • Safe to run 'Sanitize Split & Stamp' + 1-Click Auto-Sign.");
    } else {
        let _ = writeln!(out, "  • No split flags, Play stamp, PairIP, or known packer detected.");
    }

    Ok(out)
}

/// Non-destructive pure-Rust sanitizer for single APK or merged split APK:
/// neutralizes Play split/stamp flags in AndroidManifest.xml, strips stamp & old META-INF signatures,
/// and 16 KB aligns uncompressed .so libraries (4-byte aligns resources.arsc).
pub fn clean_protected_split_apk(src_path: &str, dst_path: &str) -> Result<String, String> {
    crate::antisplit_core::merge_split_apks_raw(&[src_path.to_string()], dst_path)
}
