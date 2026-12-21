use crate::error::{Result, RvError};
use crate::signer::ecdsa::{parse_spki_any, AnyPrivateKey, AnyPublicKey};
use crate::signer::v2::{
    build_signing_block, canonical_base_zip, content_digest, find_signing_block,
    insert_signing_block, lp, read_lp, sign_signed_data, strip_signing_block,
    verify_signer_signature, ALG_DSA_WITH_SHA256, ALG_ECDSA_SHA256, ALG_ECDSA_SHA512,
    ALG_RSA_PKCS1_SHA256, ALG_RSA_PKCS1_SHA512, ALG_RSA_PSS_SHA256, ALG_RSA_PSS_SHA512,
    ALG_VERITY_ECDSA_SHA256, ALG_VERITY_RSA_PKCS1_SHA256,
};

pub const BLOCK_ID_V3: u32 = 0xf053_68c0;
/// APK Signature Scheme v3.1 block ID (apksig `V3SchemeConstants`);
/// the signer format is identical to v3. (0x6dff800d seen in some
/// production APKs is a different, stamp-related pair and must not
/// be parsed as v3.1.)
pub const BLOCK_ID_V3_1: u32 = 0x1b93_ad61;

fn u32_at(buf: &[u8], pos: &mut usize) -> Result<u32> {
    if *pos + 4 > buf.len() {
        return Err(RvError::truncated(*pos, 4, buf.len(), "u32 field"));
    }
    let v = u32::from_le_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]);
    *pos += 4;
    Ok(v)
}

#[derive(Debug, Clone)]
pub struct V3Signer {
    pub signed_data: Vec<u8>,
    pub min_sdk: u32,
    pub max_sdk: u32,
    pub signatures: Vec<(u32, Vec<u8>)>,
    pub digests: Vec<(u32, Vec<u8>)>,
    pub cert_der: Vec<u8>,
    pub public_key: AnyPublicKey,
}

pub fn parse_v3_signers(value: &[u8]) -> Result<Vec<V3Signer>> {
    let mut pos = 0usize;
    let signers = read_lp(value, &mut pos)?.to_vec();
    let mut out = Vec::new();
    let mut spos = 0usize;
    while spos < signers.len() {
        let signer = read_lp(&signers, &mut spos)?.to_vec();
        let mut p = 0usize;
        let signed_data = read_lp(&signer, &mut p)?.to_vec();
        let min_sdk = u32_at(&signer, &mut p)?;
        let max_sdk = u32_at(&signer, &mut p)?;
        if min_sdk > max_sdk {
            return Err(RvError::invalid_data(format!(
                "v3 signer SDK range inverted: min {min_sdk} > max {max_sdk}"
            )));
        }
        let signatures_buf = read_lp(&signer, &mut p)?.to_vec();
        let mut signatures = Vec::new();
        let mut sp = 0usize;
        while sp < signatures_buf.len() {
            let entry = read_lp(&signatures_buf, &mut sp)?.to_vec();
            let mut ep = 0usize;
            let alg = u32_at(&entry, &mut ep)?;
            let sig = read_lp(&entry, &mut ep)?.to_vec();
            signatures.push((alg, sig));
        }
        let pubkey_der = read_lp(&signer, &mut p)?.to_vec();
        let public_key = parse_spki_any(&pubkey_der)?;
        // signed_data: digests lp, certificates lp, min u32, max u32, attrs lp
        let mut dp = 0usize;
        let digests_buf = read_lp(&signed_data, &mut dp)?.to_vec();
        let certs_buf = read_lp(&signed_data, &mut dp)?.to_vec();
        let signed_min = u32_at(&signed_data, &mut dp)?;
        let signed_max = u32_at(&signed_data, &mut dp)?;
        if signed_min != min_sdk || signed_max != max_sdk {
            return Err(RvError::invalid_data(format!(
                "v3 SDK versions mismatch between signer ({min_sdk}..{max_sdk}) and signed_data ({signed_min}..{signed_max})"
            )));
        }
        let mut digests = Vec::new();
        let mut ep = 0usize;
        while ep < digests_buf.len() {
            let entry = read_lp(&digests_buf, &mut ep)?.to_vec();
            let mut epos = 0usize;
            let alg = u32_at(&entry, &mut epos)?;
            let dg = read_lp(&entry, &mut epos)?.to_vec();
            digests.push((alg, dg));
        }
        let mut cp = 0usize;
        let cert_der = read_lp(&certs_buf, &mut cp)?.to_vec();
        out.push(V3Signer {
            signed_data,
            min_sdk,
            max_sdk,
            signatures,
            digests,
            cert_der,
            public_key,
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq)]
pub struct V3Report {
    pub blocks: usize,
    pub signers: usize,
    pub algorithms: Vec<u32>,
    pub min_sdk: u32,
    pub max_sdk: u32,
}

pub fn verify_v3(data: &[u8]) -> Result<V3Report> {
    let info = find_signing_block(data)?
        .ok_or_else(|| RvError::invalid_data("no APK signing block found"))?;
    let present: Vec<&Vec<u8>> = info
        .pairs
        .iter()
        .filter_map(|(id, v)| {
            if *id == BLOCK_ID_V3 || *id == BLOCK_ID_V3_1 {
                Some(v)
            } else {
                None
            }
        })
        .collect();
    if present.is_empty() {
        return Err(RvError::invalid_data("no v3 signing block pair found"));
    }
    let sec1 = &data[..info.block_start];
    let sec2 = &data[info.cd_offset..info.eocd_offset];
    let mut sec3 = data[info.eocd_offset..].to_vec();
    sec3[16..20].copy_from_slice(&(info.block_start as u32).to_le_bytes());

    let mut total_signers = 0usize;
    let mut algorithms = Vec::new();
    let mut report_min = u32::MAX;
    let mut report_max = 0u32;
    for value in &present {
        let signers = parse_v3_signers(value)?;
        if signers.is_empty() {
            return Err(RvError::invalid_data("v3 block contains no signers"));
        }
        for signer in &signers {
            if signer.signatures.is_empty() {
                return Err(RvError::invalid_data("v3 signer has no signatures"));
            }
            report_min = report_min.min(signer.min_sdk);
            report_max = report_max.max(signer.max_sdk);
            total_signers += 1;
            for (sig_alg, signature) in &signer.signatures {
                algorithms.push(*sig_alg);
                let expected_digest = signer
                    .digests
                    .iter()
                    .find(|(a, _)| a == sig_alg)
                    .map(|(_, d)| d.clone())
                    .ok_or_else(|| {
                        RvError::invalid_data(format!(
                            "v3 signer has no digest entry for algorithm 0x{sig_alg:04x}"
                        ))
                    })?;
                let computed = content_digest(&[sec1, sec2, &sec3], *sig_alg)?;
                if computed != expected_digest {
                    return Err(RvError::invalid_data(format!(
                        "v3 content digest mismatch for algorithm 0x{sig_alg:04x}"
                    )));
                }
                let ok = verify_signer_signature(
                    &signer.public_key,
                    *sig_alg,
                    &signer.signed_data,
                    signature,
                )?;
                if !ok {
                    return Err(RvError::invalid_data(format!(
                        "v3 signature verification failed for algorithm 0x{sig_alg:04x}"
                    )));
                }
            }
            let cert = crate::signer::x509::parse_certificate(&signer.cert_der)?;
            if cert.public_key != signer.public_key {
                return Err(RvError::invalid_data(
                    "v3 signer public key does not match its certificate",
                ));
            }
        }
    }
    Ok(V3Report {
        blocks: present.len(),
        signers: total_signers,
        algorithms,
        min_sdk: if report_min == u32::MAX {
            0
        } else {
            report_min
        },
        max_sdk: report_max,
    })
}

fn default_alg_for(key: &AnyPrivateKey) -> u32 {
    match key {
        AnyPrivateKey::Rsa(_) => ALG_RSA_PKCS1_SHA256,
        AnyPrivateKey::Ec(_) => ALG_ECDSA_SHA256,
        AnyPrivateKey::Dsa(_) => ALG_DSA_WITH_SHA256,
    }
}

fn validate_alg_for_key(key: &AnyPrivateKey, alg: u32) -> Result<()> {
    let ok = match key {
        AnyPrivateKey::Rsa(_) => matches!(
            alg,
            ALG_RSA_PSS_SHA256
                | ALG_RSA_PSS_SHA512
                | ALG_RSA_PKCS1_SHA256
                | ALG_RSA_PKCS1_SHA512
                | ALG_VERITY_RSA_PKCS1_SHA256
        ),
        AnyPrivateKey::Ec(_) => matches!(
            alg,
            ALG_ECDSA_SHA256 | ALG_ECDSA_SHA512 | ALG_VERITY_ECDSA_SHA256
        ),
        AnyPrivateKey::Dsa(_) => alg == ALG_DSA_WITH_SHA256,
    };
    if ok {
        Ok(())
    } else {
        Err(RvError::invalid_argument(format!(
            "v3 signing algorithm 0x{alg:04x} is not compatible with this key type"
        )))
    }
}

pub(crate) fn spki_for_key(key: &AnyPrivateKey) -> Result<Vec<u8>> {
    Ok(match key {
        AnyPrivateKey::Rsa(k) => crate::signer::rsa::encode_spki(&k.public()),
        AnyPrivateKey::Ec(k) => crate::signer::ecdsa::encode_spki_ec(&k.public),
        AnyPrivateKey::Dsa(k) => crate::signer::dsa::encode_spki_dsa(&k.public_key()),
    })
}

fn build_v3_value(
    alg: u32,
    digest: &[u8],
    cert_der: &[u8],
    signature: &[u8],
    spki: &[u8],
    min_sdk: u32,
    max_sdk: u32,
) -> Vec<u8> {
    // signed_data: lp(digests) lp(certs) min max lp(attrs)
    let mut digest_entry = Vec::new();
    digest_entry.extend_from_slice(&alg.to_le_bytes());
    digest_entry.extend_from_slice(&lp(digest));
    let digests_content = lp(&digest_entry);
    let certs_content = lp(cert_der);
    let mut signed_data = Vec::new();
    signed_data.extend_from_slice(&lp(&digests_content));
    signed_data.extend_from_slice(&lp(&certs_content));
    signed_data.extend_from_slice(&min_sdk.to_le_bytes());
    signed_data.extend_from_slice(&max_sdk.to_le_bytes());
    signed_data.extend_from_slice(&lp(&[]));
    let mut sig_entry = Vec::new();
    sig_entry.extend_from_slice(&alg.to_le_bytes());
    sig_entry.extend_from_slice(&lp(signature));
    let signatures_content = lp(&sig_entry);
    let mut signer = Vec::new();
    signer.extend_from_slice(&lp(&signed_data));
    signer.extend_from_slice(&min_sdk.to_le_bytes());
    signer.extend_from_slice(&max_sdk.to_le_bytes());
    signer.extend_from_slice(&lp(&signatures_content));
    signer.extend_from_slice(&lp(spki));
    lp(&lp(&signer))
}

fn v3_signed_data_for_signing(
    alg: u32,
    digest: &[u8],
    cert_der: &[u8],
    min_sdk: u32,
    max_sdk: u32,
) -> Vec<u8> {
    // Reconstruct signed_data exactly as in build_v3_value so the
    // signature is computed over the stored bytes.
    let mut digest_entry = Vec::new();
    digest_entry.extend_from_slice(&alg.to_le_bytes());
    digest_entry.extend_from_slice(&lp(digest));
    let digests_content = lp(&digest_entry);
    let certs_content = lp(cert_der);
    let mut signed_data = Vec::new();
    signed_data.extend_from_slice(&lp(&digests_content));
    signed_data.extend_from_slice(&lp(&certs_content));
    signed_data.extend_from_slice(&min_sdk.to_le_bytes());
    signed_data.extend_from_slice(&max_sdk.to_le_bytes());
    signed_data.extend_from_slice(&lp(&[]));
    signed_data
}

/// Add (or replace) a v3 signing block pair on an APK that may
/// already carry a v2 (or v1+v2) signing block. Existing v2 pairs
/// are preserved; existing v3/v3.1 pairs are replaced.
pub fn add_v3_block(
    apk_data: &[u8],
    key: &AnyPrivateKey,
    cert_der: &[u8],
    alg: Option<u32>,
    min_sdk: u32,
    max_sdk: u32,
) -> Result<Vec<u8>> {
    add_v3_block_inner(apk_data, key, cert_der, alg, min_sdk, max_sdk, true)
}

fn add_v3_block_inner(
    apk_data: &[u8],
    key: &AnyPrivateKey,
    cert_der: &[u8],
    alg: Option<u32>,
    min_sdk: u32,
    max_sdk: u32,
    preserve_existing_pairs: bool,
) -> Result<Vec<u8>> {
    let alg = alg.unwrap_or_else(|| default_alg_for(key));
    validate_alg_for_key(key, alg)?;
    if min_sdk > max_sdk {
        return Err(RvError::invalid_argument(format!(
            "v3 SDK range inverted: min {min_sdk} > max {max_sdk}"
        )));
    }
    let old_pairs: Vec<(u32, Vec<u8>)> = if preserve_existing_pairs {
        match find_signing_block(apk_data)? {
            Some(info) => info
                .pairs
                .iter()
                .filter(|(id, _)| *id != BLOCK_ID_V3 && *id != BLOCK_ID_V3_1)
                .cloned()
                .collect(),
            None => Vec::new(),
        }
    } else {
        Vec::new()
    };
    let (base, cd_off, eocd_off) = canonical_base_zip(apk_data)?;
    let sec1 = &base[..cd_off];
    let sec2 = &base[cd_off..eocd_off];
    let mut sec3 = base[eocd_off..].to_vec();
    sec3[16..20].copy_from_slice(&(sec1.len() as u32).to_le_bytes());
    let digest = content_digest(&[sec1, sec2, &sec3], alg)?;
    let signed_data = v3_signed_data_for_signing(alg, &digest, cert_der, min_sdk, max_sdk);
    let signature = sign_signed_data(key, alg, &signed_data)?;
    let spki = spki_for_key(key)?;
    let v3_value = build_v3_value(alg, &digest, cert_der, &signature, &spki, min_sdk, max_sdk);
    let mut pairs = old_pairs;
    pairs.push((BLOCK_ID_V3, v3_value));
    let block = build_signing_block(&pairs);
    insert_signing_block(&base, &block)
}

/// Sign with the v3 scheme only (no v1/v2 pairs).
pub fn sign_v3_with_key(
    apk_data: &[u8],
    key: &AnyPrivateKey,
    cert_der: &[u8],
    alg: Option<u32>,
    min_sdk: u32,
    max_sdk: u32,
) -> Result<Vec<u8>> {
    let _ = strip_signing_block(apk_data)?; // validate existing block structure if any
    add_v3_block_inner(apk_data, key, cert_der, alg, min_sdk, max_sdk, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apk::archive::{write_zip, ZipWriteEntry};
    use crate::signer::rsa;
    use crate::signer::x509::build_self_signed_cert;

    fn tiny_apk() -> Vec<u8> {
        write_zip(&[ZipWriteEntry::stored("classes.dex", b"dexbytes".to_vec())]).unwrap()
    }

    #[test]
    fn v3_sign_verify_roundtrip() {
        let key = rsa::generate_keypair(1024).unwrap();
        let cert = build_self_signed_cert(&key, "V3 Test", 5, 1704067200, 1893456000).unwrap();
        let any_key = AnyPrivateKey::Rsa(key);
        let signed = sign_v3_with_key(&tiny_apk(), &any_key, &cert, None, 24, 0x7fff_ffff).unwrap();
        let report = verify_v3(&signed).unwrap();
        assert_eq!(report.blocks, 1);
        assert_eq!(report.signers, 1);
        assert_eq!(report.min_sdk, 24);
        assert_eq!(report.max_sdk, 0x7fff_ffff);
        let mut tampered = signed.clone();
        tampered[42] ^= 0xFF;
        assert!(verify_v3(&tampered).is_err());
    }

    #[test]
    fn v31_block_id_also_verifies() {
        // The v3.1 pair (0x1b93ad61) uses the identical signer format
        // as v3; rewriting the pair ID of a v3-signed APK must still
        // verify (content digests exclude the signing block).
        let key = rsa::generate_keypair(1024).unwrap();
        let cert = build_self_signed_cert(&key, "V31 Test", 7, 1704067200, 1893456000).unwrap();
        let any_key = AnyPrivateKey::Rsa(key);
        let signed = sign_v3_with_key(&tiny_apk(), &any_key, &cert, None, 24, 0x7fff_ffff).unwrap();
        let info = crate::signer::v2::find_signing_block(&signed)
            .unwrap()
            .unwrap();
        let mut renamed = signed.clone();
        let needle = BLOCK_ID_V3.to_le_bytes();
        let at = renamed[info.block_start..]
            .windows(4)
            .position(|w| w == needle)
            .map(|p| info.block_start + p)
            .expect("v3 pair id in block");
        renamed[at..at + 4].copy_from_slice(&BLOCK_ID_V3_1.to_le_bytes());
        let report = verify_v3(&renamed).unwrap();
        assert_eq!(report.blocks, 1);
        assert_eq!(report.signers, 1);
    }

    #[test]
    fn v3_preserves_v2_pair() {
        let key = rsa::generate_keypair(1024).unwrap();
        let cert = build_self_signed_cert(&key, "V3 Test", 6, 1704067200, 1893456000).unwrap();
        let any_key = AnyPrivateKey::Rsa(key);
        let v2_signed =
            crate::signer::v2::sign_v2_with_key(&tiny_apk(), &any_key, &cert, None).unwrap();
        assert!(crate::signer::v2::verify_v2(&v2_signed).is_ok());
        let both = add_v3_block(&v2_signed, &any_key, &cert, None, 26, 0x7fff_ffff).unwrap();
        assert!(crate::signer::v2::verify_v2(&both).is_ok());
        assert!(verify_v3(&both).is_ok());
    }
}
