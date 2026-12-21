use rv_tools::apk::build as apk_build;
use rv_tools::axml::{decoder as axml_dec, encoder as axml_enc};
use rv_tools::decompiler::java_writer;
use rv_tools::dex::DexFile;
use rv_tools::resources::{arsc_reader, arsc_writer};
use rv_tools::signer::{ecdsa as rv_ecdsa, verify as sig_verify, x509 as rv_x509};
use rv_tools::smali::{disassembler, parser as smali_parser};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

fn find_class_index(dex: &DexFile, class_desc: &str) -> Result<usize, String> {
    let want = if class_desc.starts_with('L') && class_desc.ends_with(';') {
        class_desc.to_string()
    } else {
        format!("L{};", class_desc.replace('.', "/"))
    };
    for (i, cd) in dex.class_defs.iter().enumerate() {
        if let Ok(name) = dex.type_name(cd.class_idx) {
            if name == want {
                return Ok(i);
            }
        }
    }
    Err(format!("Class not found in DEX: {want}"))
}

/// Pure Rust DEX -> Smali disassembler powered by vendored MIT `rv-tools`.
pub fn disassemble_dex_class_smali(dex_bytes: &[u8], class_desc: &str) -> Result<String, String> {
    let dex = DexFile::parse(dex_bytes).map_err(|e| e.to_string())?;
    let idx = find_class_index(&dex, class_desc)?;
    disassembler::format_class_smali(&dex, idx).map_err(|e| e.to_string())
}

/// Pure Rust DEX -> Java decompiler powered by vendored MIT `rv-tools`.
pub fn decompile_dex_class_java(dex_bytes: &[u8], class_desc: &str) -> Result<String, String> {
    let dex = DexFile::parse(dex_bytes).map_err(|e| e.to_string())?;
    let idx = find_class_index(&dex, class_desc)?;
    java_writer::decompile_class(&dex, idx).map_err(|e| e.to_string())
}

/// Pure Rust Binary AXML -> XML text decoder powered by vendored MIT `rv-tools`.
pub fn decode_axml_bytes(axml_bytes: &[u8]) -> Result<String, String> {
    let doc = axml_dec::decode(axml_bytes).map_err(|e| e.to_string())?;
    Ok(doc.to_text())
}

/// Pure Rust XML text -> Binary AXML encoder powered by vendored MIT `rv-tools`.
pub fn encode_axml_to_file(xml_text: &str, out_path: &str) -> Result<String, String> {
    let bytes = axml_enc::encode_xml_text(xml_text).map_err(|e| e.to_string())?;
    fs::write(out_path, &bytes).map_err(|e| e.to_string())?;
    Ok(format!("OK;BYTES={}", bytes.len()))
}

/// Pure Rust APK V1/V2/V3 signature verifier powered by vendored MIT `rv-tools`.
pub fn verify_apk_signature_rust(apk_bytes: &[u8]) -> Result<String, String> {
    let report = sig_verify::verify_apk(apk_bytes).map_err(|e| e.to_string())?;
    let mut out = String::with_capacity(256);
    let _ = writeln!(out, "V1={}", report.v1.is_some());
    let _ = writeln!(out, "V2={}", report.v2.is_some());
    let _ = writeln!(out, "V3={}", report.v3.is_some());
    if let Some(ref v1) = report.v1 {
        let _ = writeln!(out, "V1_ENTRIES={}", v1.entries_checked);
        let _ = writeln!(out, "V1_SUBJECT={}", v1.subject_cn);
    }
    Ok(out)
}

/// Pure Rust standalone `resources.arsc` parser powered by vendored MIT `rv-tools`.
pub fn read_arsc_details_rust(arsc_bytes: &[u8]) -> Result<String, String> {
    let table = arsc_reader::parse(arsc_bytes).map_err(|e| e.to_string())?;
    let mut out = String::with_capacity(512);
    let _ = writeln!(out, "GLOBAL_STRINGS={}", table.global_strings.len());
    let _ = writeln!(out, "GLOBAL_UTF8={}", table.global_utf8);
    let _ = writeln!(out, "PACKAGES={}", table.packages.len());
    for pkg in &table.packages {
        let _ = writeln!(
            out,
            "PKG\t0x{:02x}\t{}\tTYPES={}\tKEYS={}",
            pkg.id,
            pkg.name,
            pkg.type_strings.len(),
            pkg.key_strings.len()
        );
    }
    Ok(out)
}

/// Pure Rust Smali -> DEX assembler powered by vendored MIT `rv-tools`.
pub fn assemble_smali_to_dex_file(smali_text: &str, out_dex_path: &str) -> Result<String, String> {
    let parsed = smali_parser::parse_smali_file(smali_text).map_err(|e| e.to_string())?;
    let dex_bytes = apk_build::build_dex(&[parsed]).map_err(|e| e.to_string())?;
    fs::write(out_dex_path, &dex_bytes).map_err(|e| e.to_string())?;
    Ok(format!("OK;BYTES={}", dex_bytes.len()))
}

/// Pure Rust unpacked directory -> APK builder powered by vendored MIT `rv-tools`.
pub fn build_apk_from_dir_rust(src_dir: &str, out_apk_path: &str) -> Result<String, String> {
    let apk_bytes = apk_build::build_apk(Path::new(src_dir)).map_err(|e| e.to_string())?;
    fs::write(out_apk_path, &apk_bytes).map_err(|e| e.to_string())?;
    Ok(format!("OK;BYTES={}", apk_bytes.len()))
}

/// Pure Rust APK V1 + V2 + V3 signer using PKCS#8 private key DER + X.509 certificate DER.
pub fn sign_apk_v123_rust(
    apk_bytes: &[u8],
    key_der: &[u8],
    cert_der: &[u8],
    out_apk_path: &str,
) -> Result<String, String> {
    let key = rv_ecdsa::parse_pkcs8_any(key_der).map_err(|e| e.to_string())?;
    let cert = rv_x509::parse_certificate(cert_der).map_err(|e| e.to_string())?;
    let signed = sig_verify::sign_apk_with_v3(apk_bytes, &key, cert_der, &cert, None, 21, u32::MAX)
        .map_err(|e| e.to_string())?;
    fs::write(out_apk_path, &signed).map_err(|e| e.to_string())?;
    Ok(format!("OK;BYTES={}", signed.len()))
}

/// 1-Click Pure-Rust APK V1 + V2 + V3 auto-signer using a fresh ECDSA P-256 self-signed cert.
/// Zero external key files needed — generates key + cert in milliseconds on device!
pub fn sign_apk_auto_rust(apk_bytes: &[u8], out_apk_path: &str) -> Result<String, String> {
    let ec_key = rv_ecdsa::generate_ec_keypair().map_err(|e| e.to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_700_000_000);
    let cert_der = rv_x509::build_self_signed_cert_ec(
        &ec_key,
        "CN=Rust Manager",
        now.max(1),
        now.saturating_sub(86400),
        now.saturating_add(30 * 365 * 86400),
    )
    .map_err(|e| e.to_string())?;
    let cert = rv_x509::parse_certificate(&cert_der).map_err(|e| e.to_string())?;
    let any_key = rv_ecdsa::AnyPrivateKey::Ec(ec_key);
    let signed = sig_verify::sign_apk_with_v3(apk_bytes, &any_key, &cert_der, &cert, None, 21, u32::MAX)
        .map_err(|e| e.to_string())?;
    fs::write(out_apk_path, &signed).map_err(|e| e.to_string())?;
    Ok(format!("OK;AUTO_ECDSA_V123;BYTES={}", signed.len()))
}

/// Pure Rust `resources.arsc` string replacer + binary table rebuilder.
pub fn replace_arsc_string_rust(
    arsc_bytes: &[u8],
    find_str: &str,
    replace_str: &str,
    out_arsc_path: &str,
) -> Result<String, String> {
    let mut table = arsc_reader::parse(arsc_bytes).map_err(|e| e.to_string())?;
    let mut count = 0usize;
    for s in &mut table.global_strings {
        if s.contains(find_str) {
            *s = s.replace(find_str, replace_str);
            count += 1;
        }
    }
    let encoded = arsc_writer::encode(&table).map_err(|e| e.to_string())?;
    fs::write(out_arsc_path, &encoded).map_err(|e| e.to_string())?;
    Ok(format!("OK;REPLACED={count};BYTES={}", encoded.len()))
}

fn collect_smali_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else { return; };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_smali_files(&p, out);
        } else if p.extension().and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("smali")).unwrap_or(false) {
            out.push(p);
        }
    }
}

/// Pure Rust batch `.smali` directory -> single `classes.dex` builder.
pub fn build_dex_from_smali_dir_rust(smali_dir: &str, out_dex_path: &str) -> Result<String, String> {
    let mut files = Vec::new();
    collect_smali_files(Path::new(smali_dir), &mut files);
    if files.is_empty() {
        return Err("No .smali files found in directory".to_string());
    }
    files.sort();
    let mut parsed = Vec::with_capacity(files.len());
    for f in &files {
        let text = fs::read_to_string(f).map_err(|e| format!("{}: {e}", f.display()))?;
        let sf = smali_parser::parse_smali_file(&text).map_err(|e| format!("{}: {e}", f.display()))?;
        parsed.push(sf);
    }
    let dex_bytes = apk_build::build_dex(&parsed).map_err(|e| e.to_string())?;
    fs::write(out_dex_path, &dex_bytes).map_err(|e| e.to_string())?;
    Ok(format!("OK;CLASSES={};BYTES={}", parsed.len(), dex_bytes.len()))
}

/// Pure-Rust APK Clone / Package Rename powered by vendored MIT `rv-tools`.
/// Unpacks APK, decodes binary `AndroidManifest.xml`, replaces package name, re-encodes AXML,
/// strips conflicting `META-INF/*` signatures, and rebuilds a clean APK ready to sign.
pub fn clone_apk_rust(
    src_apk: &str,
    old_pkg: &str,
    new_pkg: &str,
    dst_apk: &str,
) -> Result<String, String> {
    if old_pkg.is_empty() || new_pkg.is_empty() || old_pkg == new_pkg {
        return Err("Invalid old/new package names".to_string());
    }
    let tmp_dir = std::env::temp_dir().join(format!("rm_clone_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).map_err(|e| e.to_string())?;
    let tmp_str = tmp_dir.to_string_lossy().into_owned();

    let res = (|| -> Result<String, String> {
        let src_file = fs::File::open(src_apk).map_err(|e| format!("Open APK failed: {e}"))?;
        let src_meta = src_file.metadata().map_err(|e| e.to_string())?;
        if src_meta.len() < 22 || src_meta.len() > crate::MAX_ENGINE_MMAP_BYTES {
            return Err("APK size out of mmap range".to_string());
        }
        // SAFETY: Read-only mmap bounded by MAX_ENGINE_MMAP_BYTES.
        let src_mmap = unsafe { memmap2::Mmap::map(&src_file) }.map_err(|e| e.to_string())?;
        crate::fs_ops::extract_zip_to_dir(&src_mmap[..], &tmp_str)?;
        // Strip old signatures
        let meta_inf = tmp_dir.join("META-INF");
        if meta_inf.is_dir() {
            if let Ok(rd) = fs::read_dir(&meta_inf) {
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().to_ascii_uppercase();
                    if name == "MANIFEST.MF" || name.ends_with(".SF") || name.ends_with(".RSA") || name.ends_with(".DSA") || name.ends_with(".EC") {
                        let _ = fs::remove_file(entry.path());
                    }
                }
            }
        }
        // Rewrite AndroidManifest.xml package name
        let manifest_path = tmp_dir.join("AndroidManifest.xml");
        let raw_xml = fs::read(&manifest_path).map_err(|e| format!("Read manifest failed: {e}"))?;
        let doc = axml_dec::decode(&raw_xml).map_err(|e| format!("Decode AXML failed: {e}"))?;
        let xml_text = doc.to_text();
        if !xml_text.contains(old_pkg) {
            return Err(format!("Package '{old_pkg}' not found in AndroidManifest.xml"));
        }
        let patched_xml = xml_text.replace(old_pkg, new_pkg);
        let new_bin = axml_enc::encode_xml_text(&patched_xml).map_err(|e| format!("Encode AXML failed: {e}"))?;
        fs::write(&manifest_path, &new_bin).map_err(|e| e.to_string())?;
        let out_bytes = apk_build::build_apk(&tmp_dir).map_err(|e| format!("Rebuild APK failed: {e}"))?;
        fs::write(dst_apk, &out_bytes).map_err(|e| e.to_string())?;
        Ok(format!("OK;CLONED={new_pkg};BYTES={}", out_bytes.len()))
    })();

    let _ = fs::remove_dir_all(&tmp_dir);
    res
}
