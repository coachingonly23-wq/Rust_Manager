use crate::apk::archive::{write_zip, ZipArchive, ZipWriteEntry};
use crate::error::{Result, RvError};
use crate::signer::asn1;
use crate::signer::rsa;
use crate::signer::sha256::sha256;
use crate::signer::x509::CertInfo;

pub const OID_DATA: &str = "1.2.840.113549.1.7.1";
pub const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
pub const OID_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
pub const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
pub const OID_SIGNING_TIME: &str = "1.2.840.113549.1.9.5";

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64[((n >> 18) & 63) as usize] as char);
        out.push(B64[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn b64_decode(s: &str) -> Result<Vec<u8>> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut rev = [255u8; 256];
    for (i, &c) in B64.iter().enumerate() {
        rev[c as usize] = i as u8;
    }
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < clean.len() {
        if i + 4 > clean.len() {
            return Err(RvError::invalid_data(
                "base64 length is not a multiple of 4",
            ));
        }
        let chunk = &clean[i..i + 4];
        let mut vals = [0u32; 4];
        let mut pad = 0usize;
        for (j, &c) in chunk.iter().enumerate() {
            if c == b'=' {
                pad += 1;
                vals[j] = 0;
            } else {
                let v = rev[c as usize];
                if v == 255 {
                    return Err(RvError::invalid_data(format!(
                        "invalid base64 character '{}'",
                        c as char
                    )));
                }
                vals[j] = v as u32;
            }
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push(((n >> 16) & 0xFF) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if pad < 1 {
            out.push((n & 0xFF) as u8);
        }
        i += 4;
    }
    Ok(out)
}

fn push_manifest_line(out: &mut Vec<u8>, line: &[u8]) {
    let mut rest = line;
    let mut first = true;
    loop {
        let limit = if first { 72 } else { 71 };
        if rest.len() <= limit {
            if !first {
                out.push(b' ');
            }
            out.extend_from_slice(rest);
            out.extend_from_slice(b"\r\n");
            break;
        }
        if !first {
            out.push(b' ');
        }
        out.extend_from_slice(&rest[..limit]);
        out.extend_from_slice(b"\r\n");
        rest = &rest[limit..];
        first = false;
    }
}

fn manifest_attr(out: &mut Vec<u8>, name: &str, value: &str) {
    let line = format!("{name}: {value}");
    push_manifest_line(out, line.as_bytes());
}

/// Build a JAR manifest (MANIFEST.MF) for the given entry digests.
pub fn build_manifest(entries: &[(String, [u8; 32])]) -> Vec<u8> {
    let mut out = Vec::new();
    manifest_attr(&mut out, "Manifest-Version", "1.0");
    manifest_attr(&mut out, "Created-By", "rv-tools");
    out.extend_from_slice(b"\r\n");
    for (name, digest) in entries {
        manifest_attr(&mut out, "Name", name);
        manifest_attr(&mut out, "SHA-256-Digest", &b64_encode(digest));
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// Build a signature file (.SF) for a manifest.
pub fn build_sf(manifest: &[u8], entries: &[(String, [u8; 32])]) -> Vec<u8> {
    let mut out = Vec::new();
    manifest_attr(&mut out, "Signature-Version", "1.0");
    manifest_attr(&mut out, "Created-By", "rv-tools");
    manifest_attr(
        &mut out,
        "SHA-256-Digest-Manifest",
        &b64_encode(&sha256(manifest)),
    );
    out.extend_from_slice(b"\r\n");
    for (name, digest) in entries {
        manifest_attr(&mut out, "Name", name);
        manifest_attr(&mut out, "SHA-256-Digest", &b64_encode(digest));
        out.extend_from_slice(b"\r\n");
    }
    out
}

fn alg_id_sha256() -> Vec<u8> {
    asn1::sequence(
        &[
            asn1::oid_from_str(rsa::OID_SHA256).unwrap_or_default(),
            asn1::null(),
        ]
        .concat(),
    )
}

fn alg_id_rsa() -> Vec<u8> {
    asn1::sequence(
        &[
            asn1::oid_from_str(rsa::OID_RSA_ENCRYPTION).unwrap_or_default(),
            asn1::null(),
        ]
        .concat(),
    )
}

fn set_content(members: &[Vec<u8>]) -> Vec<u8> {
    let mut sorted: Vec<&Vec<u8>> = members.iter().collect();
    sorted.sort();
    let mut content = Vec::new();
    for m in sorted {
        content.extend_from_slice(m);
    }
    content
}

/// Build a PKCS#7 SignedData block over the given .SF file bytes.
pub fn build_pkcs7(
    key: &crate::signer::ecdsa::AnyPrivateKey,
    sf_bytes: &[u8],
    cert_der: &[u8],
    cert: &CertInfo,
    signing_time_unix: u64,
) -> Result<Vec<u8>> {
    let digest_sf = sha256(sf_bytes);
    let attr_content_type = asn1::sequence(
        &[
            asn1::oid_from_str(OID_CONTENT_TYPE).unwrap_or_default(),
            asn1::set_of(&[asn1::oid_from_str(OID_DATA).unwrap_or_default()]),
        ]
        .concat(),
    );
    let attr_signing_time = asn1::sequence(
        &[
            asn1::oid_from_str(OID_SIGNING_TIME).unwrap_or_default(),
            asn1::set_of(&[asn1::time_from_unix(signing_time_unix)]),
        ]
        .concat(),
    );
    let attr_message_digest = asn1::sequence(
        &[
            asn1::oid_from_str(OID_MESSAGE_DIGEST).unwrap_or_default(),
            asn1::set_of(&[asn1::octet_string(&digest_sf)]),
        ]
        .concat(),
    );
    let attrs = vec![attr_content_type, attr_signing_time, attr_message_digest];
    let attrs_content = set_content(&attrs);
    let attrs_set_der = asn1::tlv(0x31, &attrs_content);
    let attrs_hash = sha256(&attrs_set_der);
    let (enc_alg_der, signature) = match key {
        crate::signer::ecdsa::AnyPrivateKey::Rsa(k) => {
            (alg_id_rsa(), rsa::sign_sha256(k, &attrs_hash)?)
        }
        crate::signer::ecdsa::AnyPrivateKey::Ec(k) => {
            let alg = asn1::sequence(
                &asn1::oid_from_str(crate::signer::ecdsa::OID_ECDSA_WITH_SHA256)
                    .unwrap_or_default(),
            );
            (alg, crate::signer::ecdsa::ecdsa_sign_der(k, &attrs_hash)?)
        }
        crate::signer::ecdsa::AnyPrivateKey::Dsa(k) => {
            let alg = asn1::sequence(
                &asn1::oid_from_str(crate::signer::dsa::OID_DSA_WITH_SHA256).unwrap_or_default(),
            );
            (alg, crate::signer::dsa::dsa_sign_der(k, &attrs_hash)?)
        }
    };

    let issuer_and_serial =
        asn1::sequence(&[cert.issuer_der.clone(), asn1::integer_u64(cert.serial)].concat());
    let signer_info = asn1::sequence(
        &[
            asn1::integer_u64(1),
            issuer_and_serial,
            alg_id_sha256(),
            asn1::tlv(0xA0, &attrs_content),
            enc_alg_der,
            asn1::octet_string(&signature),
        ]
        .concat(),
    );
    let digest_algs = asn1::set_of(&[alg_id_sha256()]);
    let content_info = asn1::sequence(&asn1::oid_from_str(OID_DATA).unwrap_or_default());
    let certificates = asn1::tlv(0xA0, cert_der);
    let signer_infos = asn1::set_of(&[signer_info]);
    let signed_data = asn1::sequence(
        &[
            asn1::integer_u64(1),
            digest_algs,
            content_info,
            certificates,
            signer_infos,
        ]
        .concat(),
    );
    let content_info_outer = asn1::sequence(
        &[
            asn1::oid_from_str(OID_SIGNED_DATA).unwrap_or_default(),
            asn1::explicit(0, &signed_data),
        ]
        .concat(),
    );
    Ok(content_info_outer)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Pkcs7Info {
    pub cert_der: Vec<u8>,
    pub message_digest: Option<[u8; 32]>,
    /// SET OF authenticated attributes re-encoded with tag 0x31
    /// (the bytes that were signed).
    pub auth_attrs_set_der: Option<Vec<u8>>,
    pub signature: Vec<u8>,
}

pub fn parse_pkcs7(der: &[u8]) -> Result<Pkcs7Info> {
    let root = asn1::parse_one(der)?;
    root.expect_tag(0x30, "PKCS#7 ContentInfo")?;
    let parts = root.children()?;
    if parts.len() < 2 {
        return Err(RvError::invalid_data("PKCS#7 ContentInfo truncated"));
    }
    let oid = parts[0].as_oid_string().unwrap_or_default();
    if oid != OID_SIGNED_DATA {
        return Err(RvError::invalid_data(format!(
            "PKCS#7 content type is {oid}, expected signedData"
        )));
    }
    // [0] EXPLICIT SignedData
    let explicit_kids = parts[1].children()?;
    let signed_data = explicit_kids
        .first()
        .ok_or_else(|| RvError::invalid_data("PKCS#7 SignedData missing"))?;
    let sd = signed_data.children()?;
    if sd.len() < 4 {
        return Err(RvError::invalid_data("PKCS#7 SignedData truncated"));
    }
    // certificates: first [0] element among sd children after contentInfo
    let mut cert_der: Option<Vec<u8>> = None;
    let mut signer_info_node: Option<asn1::DerNode> = None;
    for child in &sd {
        if child.tag == 0xA0 && cert_der.is_none() {
            // content is the certificate DER itself
            let (cert_node, used) = asn1::parse_first(child.content)?;
            if used > 0 {
                cert_der = Some(cert_node.raw.to_vec());
            }
        }
        if child.tag == 0x31 {
            // SET OF signer infos: last SET child
            if let Ok(infos) = child.children() {
                if let Some(first) = infos.first() {
                    signer_info_node = Some(first.clone());
                }
            }
        }
    }
    let cert_der = cert_der.ok_or_else(|| RvError::invalid_data("PKCS#7 has no certificate"))?;
    let signer =
        signer_info_node.ok_or_else(|| RvError::invalid_data("PKCS#7 has no signer info"))?;
    let s_children = signer.children()?;
    if s_children.len() < 4 {
        return Err(RvError::invalid_data("SignerInfo truncated"));
    }
    // layout: version, issuerAndSerial, digestAlg, [0] attrs?, encAlg, signature
    let mut message_digest: Option<[u8; 32]> = None;
    let mut auth_attrs_set_der: Option<Vec<u8>> = None;
    let mut signature: Option<Vec<u8>> = None;
    for child in &s_children {
        if child.tag == 0xA0 {
            auth_attrs_set_der = Some(asn1::tlv(0x31, child.content));
            for attr in child.children()? {
                let ac = attr.children()?;
                if ac.len() >= 2 && ac[0].as_oid_string().unwrap_or_default() == OID_MESSAGE_DIGEST
                {
                    let set_children = ac[1].children()?;
                    if let Some(oct) = set_children.first() {
                        if oct.content.len() == 32 {
                            let mut d = [0u8; 32];
                            d.copy_from_slice(oct.content);
                            message_digest = Some(d);
                        }
                    }
                }
            }
        } else if child.tag == 0x04 {
            signature = Some(child.content.to_vec());
        }
    }
    let signature =
        signature.ok_or_else(|| RvError::invalid_data("SignerInfo has no signature"))?;
    Ok(Pkcs7Info {
        cert_der,
        message_digest,
        auth_attrs_set_der,
        signature,
    })
}

pub fn is_signature_file(name: &str) -> bool {
    let upper = name.to_uppercase();
    if !upper.starts_with("META-INF/") {
        return false;
    }
    let rest = &upper["META-INF/".len()..];
    if rest.contains('/') {
        return false;
    }
    rest == "MANIFEST.MF"
        || rest.ends_with(".SF")
        || rest.ends_with(".RSA")
        || rest.ends_with(".DSA")
        || rest.ends_with(".EC")
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Apply JAR (v1) signing to an APK: adds META-INF/MANIFEST.MF,
/// CERT.SF and CERT.RSA, dropping any previous signature files.
pub fn sign_v1(
    apk_data: &[u8],
    key: &crate::signer::ecdsa::AnyPrivateKey,
    cert_der: &[u8],
    cert: &CertInfo,
) -> Result<Vec<u8>> {
    // Strip an existing v2 signing block if present so the result is
    // a clean v1-only archive (use sign_apk to combine schemes).
    let stripped = crate::signer::v2::strip_signing_block(apk_data)?;
    let zip = ZipArchive::parse(&stripped)?;
    let mut digests: Vec<(String, [u8; 32])> = Vec::new();
    let mut originals: Vec<ZipWriteEntry> = Vec::new();
    for e in zip.entries() {
        if e.is_dir() || is_signature_file(&e.name) {
            continue;
        }
        let content = zip.entry_data(e)?;
        digests.push((e.name.clone(), sha256(&content)));
        originals.push(ZipWriteEntry {
            name: e.name.clone(),
            data: content,
            method: e.method,
            local_extra: Vec::new(),
        });
    }
    let manifest = build_manifest(&digests);
    let sf = build_sf(&manifest, &digests);
    let pkcs7 = build_pkcs7(key, &sf, cert_der, cert, now_unix())?;
    let mut entries = vec![
        ZipWriteEntry::deflated("META-INF/MANIFEST.MF", manifest),
        ZipWriteEntry::deflated("META-INF/CERT.SF", sf),
        ZipWriteEntry::stored("META-INF/CERT.RSA", pkcs7),
    ];
    entries.extend(originals);
    write_zip(&entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_vectors() {
        // RFC 4648 test vectors
        for (raw, enc) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(b64_encode(raw.as_bytes()), enc);
            assert_eq!(b64_decode(enc).unwrap(), raw.as_bytes());
        }
        assert!(b64_decode("!!!").is_err());
        assert!(b64_decode("Zg").is_err());
    }

    #[test]
    fn manifest_wrapping() {
        let long_name = "a".repeat(150);
        let entries = vec![(long_name.clone(), sha256(b"x"))];
        let m = build_manifest(&entries);
        let text = String::from_utf8_lossy(&m);
        // every physical line <= 72 bytes
        for line in text.split("\r\n") {
            assert!(line.len() <= 72, "line too long ({}): {line:?}", line.len());
        }
        assert!(text.contains(&long_name[..60]));
    }
}
