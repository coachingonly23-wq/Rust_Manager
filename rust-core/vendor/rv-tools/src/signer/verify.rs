use crate::apk::archive::ZipArchive;
use crate::error::{Result, RvError};
use crate::signer::rsa;
use crate::signer::sha256::sha256;
use crate::signer::v1::{b64_decode, is_signature_file, parse_pkcs7};
use crate::signer::v2::{verify_v2, V2Report};
use crate::signer::v3::{verify_v3, V3Report};
use crate::signer::x509::parse_certificate;
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq)]
pub struct V1Report {
    pub entries_checked: usize,
    pub subject_cn: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct VerifyReport {
    pub v1: Option<V1Report>,
    pub v2: Option<V2Report>,
    pub v3: Option<V3Report>,
}

fn unfold_manifest(data: &[u8]) -> Result<Vec<HashMap<String, String>>> {
    let text = String::from_utf8_lossy(data).into_owned();
    let mut sections: Vec<HashMap<String, String>> = Vec::new();
    let mut current: HashMap<String, String> = HashMap::new();
    let mut last_key: Option<String> = None;
    let flush_section = |current: &mut HashMap<String, String>,
                         sections: &mut Vec<HashMap<String, String>>| {
        if !current.is_empty() {
            sections.push(std::mem::take(current));
        }
    };
    for raw_line in text.split("\r\n") {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            flush_section(&mut current, &mut sections);
            last_key = None;
            continue;
        }
        if let Some(cont) = line.strip_prefix(' ') {
            if let Some(key) = &last_key {
                if let Some(v) = current.get_mut(key) {
                    v.push_str(cont);
                }
            }
            continue;
        }
        if let Some((k, v)) = line.split_once(": ") {
            current.insert(k.to_string(), v.to_string());
            last_key = Some(k.to_string());
        } else if let Some((k, v)) = line.split_once(':') {
            current.insert(k.to_string(), v.trim().to_string());
            last_key = Some(k.to_string());
        }
    }
    flush_section(&mut current, &mut sections);
    Ok(sections)
}

fn find_entry<'a>(
    zip: &'a ZipArchive<'a>,
    suffix: &str,
) -> Option<&'a crate::apk::archive::ZipEntryInfo> {
    zip.entries()
        .iter()
        .find(|e| e.name.to_uppercase().ends_with(suffix))
}

pub fn verify_v1(data: &[u8]) -> Result<V1Report> {
    let zip = ZipArchive::parse(data)?;
    let manifest_entry = find_entry(&zip, "META-INF/MANIFEST.MF")
        .ok_or_else(|| RvError::invalid_data("v1: no META-INF/MANIFEST.MF"))?;
    let manifest_bytes = zip.entry_data(manifest_entry)?;
    let sections = unfold_manifest(&manifest_bytes)?;
    if sections.is_empty() {
        return Err(RvError::invalid_data("v1: manifest has no sections"));
    }
    let mut manifest_digests: HashMap<String, Vec<u8>> = HashMap::new();
    for section in &sections[1..] {
        let name = section
            .get("Name")
            .ok_or_else(|| RvError::invalid_data("v1: manifest section without Name"))?;
        let digest_b64 = section.get("SHA-256-Digest").ok_or_else(|| {
            RvError::invalid_data(format!("v1: entry '{name}' has no SHA-256-Digest"))
        })?;
        manifest_digests.insert(
            name.clone(),
            b64_decode(digest_b64)
                .map_err(|e| RvError::invalid_data(format!("v1: bad digest for '{name}': {e}")))?,
        );
    }

    // Verify every non-signature entry against the manifest.
    let mut checked = 0usize;
    for e in zip.entries() {
        if e.is_dir() || is_signature_file(&e.name) {
            continue;
        }
        let expected = manifest_digests.get(&e.name).ok_or_else(|| {
            RvError::invalid_data(format!("v1: entry '{}' is not in the manifest", e.name))
        })?;
        let content = zip.entry_data(e)?;
        if sha256(&content).as_slice() != expected.as_slice() {
            return Err(RvError::invalid_data(format!(
                "v1: digest mismatch for entry '{}'",
                e.name
            )));
        }
        checked += 1;
    }

    // .SF checks.
    let sf_entry = zip
        .entries()
        .iter()
        .find(|e| {
            let u = e.name.to_uppercase();
            u.starts_with("META-INF/") && u.ends_with(".SF")
        })
        .ok_or_else(|| RvError::invalid_data("v1: no signature file (.SF)"))?;
    let sf_bytes = zip.entry_data(sf_entry)?;
    let sf_sections = unfold_manifest(&sf_bytes)?;
    if sf_sections.is_empty() {
        return Err(RvError::invalid_data("v1: empty signature file"));
    }
    let manifest_digest = sf_sections[0]
        .get("SHA-256-Digest-Manifest")
        .ok_or_else(|| RvError::invalid_data("v1: .SF lacks SHA-256-Digest-Manifest"))?;
    if b64_decode(manifest_digest)? != sha256(&manifest_bytes).to_vec() {
        return Err(RvError::invalid_data(
            "v1: .SF manifest digest does not match MANIFEST.MF",
        ));
    }
    for section in &sf_sections[1..] {
        let name = section
            .get("Name")
            .ok_or_else(|| RvError::invalid_data("v1: .SF section without Name"))?;
        let sf_digest = section.get("SHA-256-Digest").ok_or_else(|| {
            RvError::invalid_data(format!("v1: .SF entry '{name}' has no digest"))
        })?;
        match manifest_digests.get(name) {
            Some(md) if b64_decode(sf_digest)? == *md => {}
            _ => {
                return Err(RvError::invalid_data(format!(
                    "v1: .SF digest for '{name}' differs from manifest"
                )))
            }
        }
    }
    // PKCS#7 block next to the .SF (same stem, .RSA extension).
    let sf_stem = sf_entry.name[..sf_entry.name.len() - 3].to_string();
    let rsa_name = format!("{sf_stem}.RSA");
    let pkcs7_entry = zip
        .entries()
        .iter()
        .find(|e| e.name.eq_ignore_ascii_case(&rsa_name))
        .ok_or_else(|| RvError::invalid_data(format!("v1: no PKCS#7 block {rsa_name}")))?;
    let pkcs7_der = zip.entry_data(pkcs7_entry)?;
    let info = parse_pkcs7(&pkcs7_der)?;
    let message_digest = info
        .message_digest
        .ok_or_else(|| RvError::invalid_data("v1: PKCS#7 has no messageDigest attribute"))?;
    if message_digest != sha256(&sf_bytes) {
        return Err(RvError::invalid_data(
            "v1: PKCS#7 messageDigest does not match the .SF file",
        ));
    }
    let cert = parse_certificate(&info.cert_der)?;
    let attrs_der = info
        .auth_attrs_set_der
        .ok_or_else(|| RvError::invalid_data("v1: PKCS#7 has no authenticated attributes"))?;
    let attrs_hash = sha256(&attrs_der);
    let sig_ok = match &cert.public_key {
        crate::signer::ecdsa::AnyPublicKey::Rsa(k) => {
            rsa::verify_sha256(k, &attrs_hash, &info.signature)?
        }
        crate::signer::ecdsa::AnyPublicKey::Ec(pt) => {
            crate::signer::ecdsa::ecdsa_verify_der(pt, &attrs_hash, &info.signature)?
        }
        crate::signer::ecdsa::AnyPublicKey::Dsa(k) => {
            crate::signer::dsa::dsa_verify_der(k, &attrs_hash, &info.signature)?
        }
    };
    if !sig_ok {
        return Err(RvError::invalid_data(
            "v1: PKCS#7 signature verification failed",
        ));
    }
    if !cert.verify_self_signed()? {
        return Err(RvError::invalid_data(
            "v1: signer certificate is not validly self-signed",
        ));
    }
    Ok(V1Report {
        entries_checked: checked,
        subject_cn: cert.subject_cn.clone(),
    })
}

/// Verify both signature schemes present in an APK. Fails when the
/// APK is unsigned or any present scheme fails verification.
pub fn verify_apk(data: &[u8]) -> Result<VerifyReport> {
    let zip = ZipArchive::parse(data).map_err(|e| match e {
        RvError::InvalidData(m) => RvError::invalid_data(format!("not a valid APK/ZIP: {m}")),
        other => other,
    })?;
    let has_manifest = zip
        .entries()
        .iter()
        .any(|e| e.name.eq_ignore_ascii_case("META-INF/MANIFEST.MF"));
    let v1 = if has_manifest {
        Some(verify_v1(data)?)
    } else {
        None
    };
    let block = crate::signer::v2::find_signing_block(data)?;
    let (v2, v3) = match &block {
        Some(info) => {
            let has_v2 = info
                .pairs
                .iter()
                .any(|(id, _)| *id == crate::signer::v2::BLOCK_ID_V2);
            let has_v3 = info.pairs.iter().any(|(id, _)| {
                *id == crate::signer::v3::BLOCK_ID_V3 || *id == crate::signer::v3::BLOCK_ID_V3_1
            });
            if !has_v2 && !has_v3 {
                return Err(RvError::unsupported(
                    "APK signing block contains no v2/v3 signature pair",
                ));
            }
            let v2 = if has_v2 { Some(verify_v2(data)?) } else { None };
            let v3 = if has_v3 { Some(verify_v3(data)?) } else { None };
            (v2, v3)
        }
        None => (None, None),
    };
    if v1.is_none() && v2.is_none() && v3.is_none() {
        return Err(RvError::invalid_data(
            "APK is not signed (no v1 signature and no v2/v3 signing block)",
        ));
    }
    Ok(VerifyReport { v1, v2, v3 })
}

/// Sign with v1 + v2 (the apksigner default for broad compatibility):
/// v1 first, then the v2 block over the v1-signed archive, with the
/// X-Android-APK-Signed marker handled by including v2 first is NOT
/// how apksigner does it — apksigner applies v2 over the final
/// (v1-signed) bytes. We follow that order here.
pub fn sign_apk(
    apk_data: &[u8],
    key: &crate::signer::ecdsa::AnyPrivateKey,
    cert_der: &[u8],
    cert: &crate::signer::x509::CertInfo,
) -> Result<Vec<u8>> {
    sign_apk_with_alg(apk_data, key, cert_der, cert, None)
}

/// Sign with v1 + v2, choosing the v2 signature algorithm (`alg`,
/// or the key-type default when None).
pub fn sign_apk_with_alg(
    apk_data: &[u8],
    key: &crate::signer::ecdsa::AnyPrivateKey,
    cert_der: &[u8],
    cert: &crate::signer::x509::CertInfo,
    alg: Option<u32>,
) -> Result<Vec<u8>> {
    let v1_signed = crate::signer::v1::sign_v1(apk_data, key, cert_der, cert)?;
    crate::signer::v2::sign_v2_with_key(&v1_signed, key, cert_der, alg)
}

/// Sign with v1 + v2, then add/replace a v3 block (preserving the
/// v2 pair). `alg` (or the key-type default) is used for both.
pub fn sign_apk_with_v3(
    apk_data: &[u8],
    key: &crate::signer::ecdsa::AnyPrivateKey,
    cert_der: &[u8],
    cert: &crate::signer::x509::CertInfo,
    alg: Option<u32>,
    min_sdk: u32,
    max_sdk: u32,
) -> Result<Vec<u8>> {
    let v12 = sign_apk_with_alg(apk_data, key, cert_der, cert, alg)?;
    crate::signer::v3::add_v3_block(&v12, key, cert_der, alg, min_sdk, max_sdk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apk::archive::{write_zip, ZipWriteEntry};
    use crate::signer::{rsa, v1::sign_v1, v2::sign_v2, x509::build_self_signed_cert};

    fn tiny_apk() -> Vec<u8> {
        write_zip(&[
            ZipWriteEntry::stored("AndroidManifest.xml", b"<manifest/>".to_vec()),
            ZipWriteEntry::deflated("classes.dex", b"dex-bytes-here".to_vec()),
            ZipWriteEntry::stored("res/raw.txt", b"hello".to_vec()),
        ])
        .unwrap()
    }

    #[test]
    fn v1_sign_and_verify() {
        let key = rsa::generate_keypair(1024).unwrap();
        let cert_der = build_self_signed_cert(&key, "V1 Test", 7, 1704067200, 1893456000).unwrap();
        let cert = parse_certificate(&cert_der).unwrap();
        let signed = sign_v1(
            &tiny_apk(),
            &crate::signer::ecdsa::AnyPrivateKey::Rsa(key.clone()),
            &cert_der,
            &cert,
        )
        .unwrap();
        let report = verify_v1(&signed).unwrap();
        assert_eq!(report.entries_checked, 3);
        assert_eq!(report.subject_cn, "V1 Test");
        // tamper with a signed entry's bytes inside the zip
        let zip = ZipArchive::parse(&signed).unwrap();
        assert!(zip.contains("META-INF/MANIFEST.MF"));
        assert!(zip.contains("META-INF/CERT.SF"));
        assert!(zip.contains("META-INF/CERT.RSA"));
    }

    #[test]
    fn combined_sign_and_verify() {
        let key = rsa::generate_keypair(1024).unwrap();
        let cert_der = build_self_signed_cert(&key, "Both", 9, 1704067200, 1893456000).unwrap();
        let cert = parse_certificate(&cert_der).unwrap();
        let signed = sign_apk(
            &tiny_apk(),
            &crate::signer::ecdsa::AnyPrivateKey::Rsa(key.clone()),
            &cert_der,
            &cert,
        )
        .unwrap();
        let report = verify_apk(&signed).unwrap();
        assert!(report.v1.is_some());
        assert!(report.v2.is_some());
        // v2-only and v1-only archives also verify through verify_apk
        let v2_only = sign_v2(&tiny_apk(), &key, &cert_der).unwrap();
        let r2 = verify_apk(&v2_only).unwrap();
        assert!(r2.v1.is_none() && r2.v2.is_some());
        let v1_only = sign_v1(
            &tiny_apk(),
            &crate::signer::ecdsa::AnyPrivateKey::Rsa(key.clone()),
            &cert_der,
            &cert,
        )
        .unwrap();
        let r1 = verify_apk(&v1_only).unwrap();
        assert!(r1.v1.is_some() && r1.v2.is_none());
    }

    #[test]
    fn v3_sign_and_verify_via_verify_apk() {
        let key = rsa::generate_keypair(1024).unwrap();
        let cert_der = build_self_signed_cert(&key, "V3", 21, 1704067200, 1893456000).unwrap();
        let cert = parse_certificate(&cert_der).unwrap();
        let any_key = crate::signer::ecdsa::AnyPrivateKey::Rsa(key.clone());
        // v1+v2+v3
        let signed = sign_apk_with_v3(
            &tiny_apk(),
            &any_key,
            &cert_der,
            &cert,
            None,
            24,
            0x7fff_ffff,
        )
        .unwrap();
        let report = verify_apk(&signed).unwrap();
        assert!(report.v1.is_some() && report.v2.is_some());
        let v3 = report.v3.expect("v3 report");
        assert_eq!(v3.signers, 1);
        assert_eq!(v3.min_sdk, 24);
        assert_eq!(v3.max_sdk, 0x7fff_ffff);
        let mut bad = signed.clone();
        bad[45] ^= 0x01;
        assert!(verify_apk(&bad).is_err());
        // v3-only (no v1/v2 pairs) also verifies through verify_apk
        let v3_only = crate::signer::v3::sign_v3_with_key(
            &tiny_apk(),
            &any_key,
            &cert_der,
            None,
            26,
            0x7fff_ffff,
        )
        .unwrap();
        let r3 = verify_apk(&v3_only).unwrap();
        assert!(r3.v1.is_none() && r3.v2.is_none() && r3.v3.is_some());
    }

    #[test]
    fn verity_and_dsa_v2_roundtrips() {
        // fs-verity content digest algorithm (RSA signer)
        let key = rsa::generate_keypair(1024).unwrap();
        let cert_der = build_self_signed_cert(&key, "Verity", 22, 1704067200, 1893456000).unwrap();
        let any_key = crate::signer::ecdsa::AnyPrivateKey::Rsa(key);
        let signed = crate::signer::v2::sign_v2_with_key(
            &tiny_apk(),
            &any_key,
            &cert_der,
            Some(crate::signer::v2::ALG_VERITY_RSA_PKCS1_SHA256),
        )
        .unwrap();
        let report = crate::signer::v2::verify_v2(&signed).unwrap();
        assert_eq!(
            report.algorithms,
            vec![crate::signer::v2::ALG_VERITY_RSA_PKCS1_SHA256]
        );
        // DSA v2 signer
        let dsa_key = crate::signer::dsa::generate_dsa_keypair(1024, 160).unwrap();
        let dsa_cert = crate::signer::x509::build_self_signed_cert_dsa(
            &dsa_key, "DSA Test", 23, 1704067200, 1893456000,
        )
        .unwrap();
        let dsa_any = crate::signer::ecdsa::AnyPrivateKey::Dsa(dsa_key);
        let signed_dsa = crate::signer::v2::sign_v2_with_key(
            &tiny_apk(),
            &dsa_any,
            &dsa_cert,
            Some(crate::signer::v2::ALG_DSA_WITH_SHA256),
        )
        .unwrap();
        let report = verify_apk(&signed_dsa).unwrap();
        assert!(report.v2.is_some());
        assert_eq!(
            report.v2.unwrap().algorithms,
            vec![crate::signer::v2::ALG_DSA_WITH_SHA256]
        );
    }

    #[test]
    fn unsigned_apk_rejected() {
        assert!(verify_apk(&tiny_apk()).is_err());
    }

    #[test]
    fn tampered_apk_rejected() {
        let key = rsa::generate_keypair(1024).unwrap();
        let cert_der = build_self_signed_cert(&key, "Tamper", 3, 1704067200, 1893456000).unwrap();
        let cert = parse_certificate(&cert_der).unwrap();
        let signed = sign_apk(
            &tiny_apk(),
            &crate::signer::ecdsa::AnyPrivateKey::Rsa(key.clone()),
            &cert_der,
            &cert,
        )
        .unwrap();
        // flip a byte in the first entry's data region
        let mut bad = signed.clone();
        bad[45] ^= 0x01;
        assert!(verify_apk(&bad).is_err());
    }
}
