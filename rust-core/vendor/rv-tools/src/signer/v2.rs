use crate::apk::archive::{find_eocd, write_zip, ZipArchive, ZipWriteEntry};
use crate::core::reader::Reader;
use crate::error::{Result, RvError};
use crate::signer::ecdsa::{AnyPrivateKey, AnyPublicKey};
use crate::signer::rsa::{self, RsaPrivateKey};
use crate::signer::sha256::sha256;
use crate::signer::sha512::sha512;

pub const BLOCK_ID_V2: u32 = 0x7109_871a;
pub const MAGIC: &[u8; 16] = b"APK Sig Block 42";
pub const ALG_RSA_PSS_SHA256: u32 = 0x0101;
pub const ALG_RSA_PSS_SHA512: u32 = 0x0102;
pub const ALG_RSA_PKCS1_SHA256: u32 = 0x0103;
pub const ALG_RSA_PKCS1_SHA512: u32 = 0x0104;
pub const ALG_ECDSA_SHA256: u32 = 0x0201;
pub const ALG_ECDSA_SHA512: u32 = 0x0202;
pub const ALG_VERITY_RSA_PKCS1_SHA256: u32 = 0x0421;
pub const ALG_VERITY_ECDSA_SHA256: u32 = 0x0423;
pub const ALG_DSA_WITH_SHA256: u32 = 0x0301;
const CHUNK_SIZE: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct SigningBlockInfo {
    pub block_start: usize,
    pub block_total_size: usize,
    pub cd_offset: usize,
    pub eocd_offset: usize,
    pub pairs: Vec<(u32, Vec<u8>)>,
}

fn hash_for(alg: u32, data: &[u8]) -> Result<Vec<u8>> {
    Ok(match alg {
        ALG_RSA_PSS_SHA256
        | ALG_RSA_PKCS1_SHA256
        | ALG_ECDSA_SHA256
        | ALG_DSA_WITH_SHA256
        | ALG_VERITY_RSA_PKCS1_SHA256
        | ALG_VERITY_ECDSA_SHA256 => sha256(data).to_vec(),
        ALG_RSA_PSS_SHA512 | ALG_RSA_PKCS1_SHA512 | ALG_ECDSA_SHA512 => sha512(data).to_vec(),
        other => {
            return Err(RvError::unsupported(format!(
                "v2 signature algorithm 0x{other:04x}"
            )))
        }
    })
}

/// Content digest over the three APK sections, per the APK Signature
/// Scheme v2 chunked-digest definition (1 MiB chunks per section,
/// chunk prefix 0xA5, final prefix 0x5A + chunk count).
pub fn content_digest(sections: &[&[u8]], alg: u32) -> Result<Vec<u8>> {
    if alg == ALG_VERITY_RSA_PKCS1_SHA256 || alg == ALG_VERITY_ECDSA_SHA256 {
        // fs-verity digest over the concatenated sections. Note Java
        // requires the pre-block section to be page-aligned for
        // verity-signed APKs; the tree hash itself is over the
        // concatenated stream regardless.
        return crate::signer::verity::verity_digest(sections);
    }
    let mut chunk_digests: Vec<Vec<u8>> = Vec::new();
    for section in sections {
        let mut offset = 0usize;
        while offset < section.len() {
            let end = (offset + CHUNK_SIZE).min(section.len());
            let chunk = &section[offset..end];
            let mut framed = Vec::with_capacity(5 + chunk.len());
            framed.push(0xA5u8);
            framed.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
            framed.extend_from_slice(chunk);
            chunk_digests.push(hash_for(alg, &framed)?);
            offset = end;
        }
    }
    let mut final_input =
        Vec::with_capacity(5 + chunk_digests.iter().map(|d| d.len()).sum::<usize>());
    final_input.push(0x5Au8);
    final_input.extend_from_slice(&(chunk_digests.len() as u32).to_le_bytes());
    for d in &chunk_digests {
        final_input.extend_from_slice(d);
    }
    hash_for(alg, &final_input)
}

/// Locate the APK signing block (if any) using the EOCD central
/// directory offset and the trailing magic.
pub fn find_signing_block(data: &[u8]) -> Result<Option<SigningBlockInfo>> {
    let eocd = find_eocd(data)?;
    let r = Reader::new(data);
    let cd_offset = r.u32_le_at(eocd + 16)? as usize;
    if cd_offset < 24 || data.get(cd_offset - 16..cd_offset) != Some(&MAGIC[..]) {
        return Ok(None);
    }
    let trailing_size = r.u64_le_at(cd_offset - 24)? as usize;
    let total = trailing_size + 8;
    if total < 8 + 8 + 16 || total > cd_offset {
        return Err(RvError::invalid_data(format!(
            "APK signing block size {total} is implausible"
        )));
    }
    let block_start = cd_offset - total;
    let leading_size = r.u64_le_at(block_start)? as usize;
    if leading_size != trailing_size {
        return Err(RvError::invalid_data(
            "APK signing block leading/trailing sizes differ",
        ));
    }
    // parse pairs between block_start+8 and cd_offset-24
    let mut pairs = Vec::new();
    let mut pos = block_start + 8;
    let pairs_end = cd_offset - 24;
    while pos < pairs_end {
        let len = r.u64_le_at(pos)? as usize;
        if len < 4 || pos + 8 + len > pairs_end + 8 {
            return Err(RvError::invalid_data(format!(
                "signing block pair at {pos} has invalid length {len}"
            )));
        }
        let id = r.u32_le_at(pos + 8)?;
        let value = data[pos + 12..pos + 8 + len].to_vec();
        pairs.push((id, value));
        pos += 8 + len;
    }
    Ok(Some(SigningBlockInfo {
        block_start,
        block_total_size: total,
        cd_offset,
        eocd_offset: eocd,
        pairs,
    }))
}

pub(crate) fn lp(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
    out
}

pub(crate) fn read_lp<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    if *pos + 4 > buf.len() {
        return Err(RvError::truncated(
            *pos,
            4,
            buf.len(),
            "length-prefixed field",
        ));
    }
    let len = u32::from_le_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]) as usize;
    *pos += 4;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| RvError::invalid_data("length-prefixed field overflow"))?;
    if end > buf.len() {
        return Err(RvError::truncated(
            *pos,
            len,
            buf.len(),
            "length-prefixed field",
        ));
    }
    let out = &buf[*pos..end];
    *pos = end;
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct V2Signer {
    pub alg: u32,
    pub digest: Vec<u8>,
    pub cert_der: Vec<u8>,
    pub signature: Vec<u8>,
    pub sig_alg: u32,
    pub signed_data: Vec<u8>,
    pub public_key: AnyPublicKey,
}

pub fn parse_v2_signers(value: &[u8]) -> Result<Vec<V2Signer>> {
    let mut pos = 0usize;
    let signers = read_lp(value, &mut pos)?.to_vec();
    let mut out = Vec::new();
    let mut spos = 0usize;
    while spos < signers.len() {
        let signer = read_lp(&signers, &mut spos)?.to_vec();
        let mut p = 0usize;
        let signed_data = read_lp(&signer, &mut p)?.to_vec();
        // signed_data: digests, certificates, attributes (each lp)
        let mut dp = 0usize;
        let digests = read_lp(&signed_data, &mut dp)?.to_vec();
        let certs = read_lp(&signed_data, &mut dp)?.to_vec();
        let mut ep = 0usize;
        let first_digest_entry = read_lp(&digests, &mut ep)?.to_vec();
        if first_digest_entry.len() < 4 {
            return Err(RvError::invalid_data("v2 digest entry too short"));
        }
        let alg = u32::from_le_bytes([
            first_digest_entry[0],
            first_digest_entry[1],
            first_digest_entry[2],
            first_digest_entry[3],
        ]);
        let digest = read_lp(&first_digest_entry, &mut 4usize.clone())?.to_vec();
        let mut cp = 0usize;
        let cert = read_lp(&certs, &mut cp)?.to_vec();

        let signatures = read_lp(&signer, &mut p)?.to_vec();
        let mut sp = 0usize;
        let sig_entry = read_lp(&signatures, &mut sp)?.to_vec();
        if sig_entry.len() < 4 {
            return Err(RvError::invalid_data("v2 signature entry too short"));
        }
        let sig_alg = u32::from_le_bytes([sig_entry[0], sig_entry[1], sig_entry[2], sig_entry[3]]);
        let signature = read_lp(&sig_entry, &mut 4usize.clone())?.to_vec();
        let pubkey_der = read_lp(&signer, &mut p)?.to_vec();
        let public_key = crate::signer::ecdsa::parse_spki_any(&pubkey_der)?;
        out.push(V2Signer {
            alg,
            digest,
            cert_der: cert,
            signature,
            sig_alg,
            signed_data,
            public_key,
        });
    }
    Ok(out)
}

/// Remove an existing signing block (returns the input unchanged if
/// there is none) and fix the EOCD central-directory offset.
pub fn strip_signing_block(data: &[u8]) -> Result<Vec<u8>> {
    let Some(info) = find_signing_block(data)? else {
        return Ok(data.to_vec());
    };
    let mut out = Vec::with_capacity(data.len() - info.block_total_size);
    out.extend_from_slice(&data[..info.block_start]);
    out.extend_from_slice(&data[info.cd_offset..]);
    // patch EOCD cd offset in the new buffer
    let new_eocd = info.eocd_offset - info.block_total_size;
    let new_cd = (info.cd_offset - info.block_total_size) as u32;
    out[new_eocd + 16..new_eocd + 20].copy_from_slice(&new_cd.to_le_bytes());
    Ok(out)
}

fn build_signed_data(alg: u32, digest: &[u8], cert_der: &[u8]) -> Vec<u8> {
    let mut digest_entry = Vec::new();
    digest_entry.extend_from_slice(&alg.to_le_bytes());
    digest_entry.extend_from_slice(&lp(digest));
    let digests_content = lp(&digest_entry);
    let certs_content = lp(cert_der);
    let attrs_content: Vec<u8> = Vec::new();
    let mut signed_data = Vec::new();
    signed_data.extend_from_slice(&lp(&digests_content));
    signed_data.extend_from_slice(&lp(&certs_content));
    signed_data.extend_from_slice(&lp(&attrs_content));
    signed_data
}

/// Strip any existing signing block and rebuild a canonical ZIP so
/// offsets are known exactly. Returns (zip bytes, cd offset, eocd offset).
pub(crate) fn canonical_base_zip(apk_data: &[u8]) -> Result<(Vec<u8>, usize, usize)> {
    let stripped = strip_signing_block(apk_data)?;
    let zip = ZipArchive::parse(&stripped)?;
    let mut entries: Vec<ZipWriteEntry> = Vec::new();
    for e in zip.entries() {
        if e.is_dir() {
            continue;
        }
        entries.push(ZipWriteEntry {
            name: e.name.clone(),
            data: zip.entry_data(e)?,
            method: e.method,
            local_extra: Vec::new(),
        });
    }
    let base = write_zip(&entries)?;
    let eocd_off = find_eocd(&base)?;
    let r = Reader::new(&base);
    let cd_off = r.u32_le_at(eocd_off + 16)? as usize;
    Ok((base, cd_off, eocd_off))
}

pub(crate) fn build_signing_block(pairs: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut pairs_bytes = Vec::new();
    for (id, value) in pairs {
        pairs_bytes.extend_from_slice(&((value.len() + 4) as u64).to_le_bytes());
        pairs_bytes.extend_from_slice(&id.to_le_bytes());
        pairs_bytes.extend_from_slice(value);
    }
    let total_block = 8 + pairs_bytes.len() + 8 + 16;
    let size_field = (total_block - 8) as u64;
    let mut block = Vec::with_capacity(total_block);
    block.extend_from_slice(&size_field.to_le_bytes());
    block.extend_from_slice(&pairs_bytes);
    block.extend_from_slice(&size_field.to_le_bytes());
    block.extend_from_slice(MAGIC);
    block
}

pub(crate) fn insert_signing_block(base: &[u8], block: &[u8]) -> Result<Vec<u8>> {
    let eocd_off = find_eocd(base)?;
    let r = Reader::new(base);
    let cd_off = r.u32_le_at(eocd_off + 16)? as usize;
    let mut out = Vec::with_capacity(base.len() + block.len());
    out.extend_from_slice(&base[..cd_off]);
    out.extend_from_slice(block);
    out.extend_from_slice(&base[cd_off..eocd_off]);
    let mut eocd_final = base[eocd_off..].to_vec();
    let new_cd_off = (cd_off + block.len()) as u32;
    eocd_final[16..20].copy_from_slice(&new_cd_off.to_le_bytes());
    out.extend_from_slice(&eocd_final);
    Ok(out)
}

fn assemble_signed(
    apk_data: &[u8],
    alg: u32,
    cert_der: &[u8],
    spki: &[u8],
    sign: &dyn Fn(&[u8]) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let (base, cd_off, eocd_off) = canonical_base_zip(apk_data)?;
    let sec1 = &base[..cd_off];
    let sec2 = &base[cd_off..eocd_off];
    let mut sec3 = base[eocd_off..].to_vec();
    // digest EOCD has CD offset = sec1 length (position without block)
    sec3[16..20].copy_from_slice(&(sec1.len() as u32).to_le_bytes());

    let digest = content_digest(&[sec1, sec2, &sec3], alg)?;
    let signed_data = build_signed_data(alg, &digest, cert_der);
    let signature = sign(&signed_data)?;
    let mut sig_entry = Vec::new();
    sig_entry.extend_from_slice(&alg.to_le_bytes());
    sig_entry.extend_from_slice(&lp(&signature));
    let signatures_content = lp(&sig_entry);
    let spki = spki.to_vec();
    let mut signer = Vec::new();
    signer.extend_from_slice(&lp(&signed_data));
    signer.extend_from_slice(&lp(&signatures_content));
    signer.extend_from_slice(&lp(&spki));
    let signers_content = lp(&signer);
    let v2_value = lp(&signers_content);

    let block = build_signing_block(&[(BLOCK_ID_V2, v2_value)]);
    insert_signing_block(&base, &block)
}

/// Apply APK Signature Scheme v2 signing (RSA PKCS#1 v1.5 + SHA-256).
pub fn sign_v2(apk_data: &[u8], key: &RsaPrivateKey, cert_der: &[u8]) -> Result<Vec<u8>> {
    sign_v2_with_alg(apk_data, key, cert_der, ALG_RSA_PKCS1_SHA256)
}

/// V2 signing with an explicit RSA signature algorithm
/// (0x0101 PSS-SHA256, 0x0102 PSS-SHA512, 0x0103 PKCS1-SHA256,
/// 0x0104 PKCS1-SHA512).
pub fn sign_v2_with_alg(
    apk_data: &[u8],
    key: &RsaPrivateKey,
    cert_der: &[u8],
    alg: u32,
) -> Result<Vec<u8>> {
    let spki = rsa::encode_spki(&key.public());
    let sign = |signed_data: &[u8]| -> Result<Vec<u8>> {
        match alg {
            ALG_RSA_PKCS1_SHA256 | ALG_VERITY_RSA_PKCS1_SHA256 => {
                rsa::sign_sha256(key, &sha256(signed_data))
            }
            ALG_RSA_PKCS1_SHA512 => rsa::sign_sha512(key, &sha512(signed_data)),
            ALG_RSA_PSS_SHA256 => rsa::sign_pss(key, &sha256(signed_data), false),
            ALG_RSA_PSS_SHA512 => rsa::sign_pss(key, &sha512(signed_data), true),
            other => Err(RvError::invalid_argument(format!(
                "v2 RSA signing algorithm 0x{other:04x} is not supported"
            ))),
        }
    };
    assemble_signed(apk_data, alg, cert_der, &spki, &sign)
}

/// V2 signing with any supported private key (RSA or EC P-256).
/// `alg` selects the signature algorithm; when None, defaults are
/// RSA PKCS#1 SHA-256 (0x0103) and ECDSA SHA-256 (0x0201).
pub fn sign_v2_with_key(
    apk_data: &[u8],
    key: &AnyPrivateKey,
    cert_der: &[u8],
    alg: Option<u32>,
) -> Result<Vec<u8>> {
    match key {
        AnyPrivateKey::Rsa(k) => {
            sign_v2_with_alg(apk_data, k, cert_der, alg.unwrap_or(ALG_RSA_PKCS1_SHA256))
        }
        AnyPrivateKey::Ec(k) => {
            let alg = alg.unwrap_or(ALG_ECDSA_SHA256);
            if alg != ALG_ECDSA_SHA256 && alg != ALG_ECDSA_SHA512 && alg != ALG_VERITY_ECDSA_SHA256
            {
                return Err(RvError::invalid_argument(format!(
                    "v2 ECDSA signing algorithm 0x{alg:04x} is not supported"
                )));
            }
            let spki = crate::signer::ecdsa::encode_spki_ec(&k.public);
            let sign = |signed_data: &[u8]| -> Result<Vec<u8>> {
                if alg == ALG_ECDSA_SHA512 {
                    crate::signer::ecdsa::ecdsa_sign_der(k, &sha512(signed_data))
                } else {
                    crate::signer::ecdsa::ecdsa_sign_der(k, &sha256(signed_data))
                }
            };
            assemble_signed(apk_data, alg, cert_der, &spki, &sign)
        }
        AnyPrivateKey::Dsa(k) => {
            let alg = alg.unwrap_or(ALG_DSA_WITH_SHA256);
            if alg != ALG_DSA_WITH_SHA256 {
                return Err(RvError::invalid_argument(format!(
                    "v2 DSA signing algorithm 0x{alg:04x} is not supported"
                )));
            }
            let spki = crate::signer::dsa::encode_spki_dsa(&k.public_key());
            let any_key = AnyPrivateKey::Dsa(k.clone());
            let sign = |signed_data: &[u8]| -> Result<Vec<u8>> {
                sign_signed_data(&any_key, alg, signed_data)
            };
            assemble_signed(apk_data, alg, cert_der, &spki, &sign)
        }
    }
}

/// Verify a signer signature over signed_data for any supported
/// v2/v3 signature algorithm. Returns Ok(true/false) for signature
/// validity; Err for unsupported algorithm/key combinations.
pub(crate) fn verify_signer_signature(
    pubkey: &AnyPublicKey,
    sig_alg: u32,
    signed_data: &[u8],
    signature: &[u8],
) -> Result<bool> {
    Ok(match (pubkey, sig_alg) {
        (AnyPublicKey::Rsa(k), ALG_RSA_PKCS1_SHA256)
        | (AnyPublicKey::Rsa(k), ALG_VERITY_RSA_PKCS1_SHA256) => {
            rsa::verify_sha256(k, &sha256(signed_data), signature)?
        }
        (AnyPublicKey::Rsa(k), ALG_RSA_PKCS1_SHA512) => {
            rsa::verify_sha512(k, &sha512(signed_data), signature)?
        }
        (AnyPublicKey::Rsa(k), ALG_RSA_PSS_SHA256) => {
            rsa::verify_pss(k, &sha256(signed_data), signature, false)?
        }
        (AnyPublicKey::Rsa(k), ALG_RSA_PSS_SHA512) => {
            rsa::verify_pss(k, &sha512(signed_data), signature, true)?
        }
        (AnyPublicKey::Ec(pt), ALG_ECDSA_SHA256)
        | (AnyPublicKey::Ec(pt), ALG_VERITY_ECDSA_SHA256) => {
            crate::signer::ecdsa::ecdsa_verify_der(pt, &sha256(signed_data), signature)?
        }
        (AnyPublicKey::Ec(pt), ALG_ECDSA_SHA512) => {
            crate::signer::ecdsa::ecdsa_verify_der(pt, &sha512(signed_data), signature)?
        }
        (AnyPublicKey::Dsa(k), ALG_DSA_WITH_SHA256) => {
            crate::signer::dsa::dsa_verify_der(k, &sha256(signed_data), signature)?
        }
        _ => {
            return Err(RvError::unsupported(format!(
                "signature algorithm 0x{sig_alg:04x} with this key type"
            )))
        }
    })
}

/// Sign signed_data with any supported key/algorithm combination
/// used by the v2/v3 signing paths.
pub(crate) fn sign_signed_data(
    key: &AnyPrivateKey,
    alg: u32,
    signed_data: &[u8],
) -> Result<Vec<u8>> {
    match key {
        AnyPrivateKey::Rsa(k) => match alg {
            ALG_RSA_PKCS1_SHA256 | ALG_VERITY_RSA_PKCS1_SHA256 => {
                rsa::sign_sha256(k, &sha256(signed_data))
            }
            ALG_RSA_PKCS1_SHA512 => rsa::sign_sha512(k, &sha512(signed_data)),
            ALG_RSA_PSS_SHA256 => rsa::sign_pss(k, &sha256(signed_data), false),
            ALG_RSA_PSS_SHA512 => rsa::sign_pss(k, &sha512(signed_data), true),
            other => Err(RvError::invalid_argument(format!(
                "v2/v3 RSA signing algorithm 0x{other:04x} is not supported"
            ))),
        },
        AnyPrivateKey::Ec(k) => match alg {
            ALG_ECDSA_SHA256 | ALG_VERITY_ECDSA_SHA256 => {
                crate::signer::ecdsa::ecdsa_sign_der(k, &sha256(signed_data))
            }
            ALG_ECDSA_SHA512 => crate::signer::ecdsa::ecdsa_sign_der(k, &sha512(signed_data)),
            other => Err(RvError::invalid_argument(format!(
                "v2/v3 ECDSA signing algorithm 0x{other:04x} is not supported"
            ))),
        },
        AnyPrivateKey::Dsa(k) => match alg {
            ALG_DSA_WITH_SHA256 => crate::signer::dsa::dsa_sign_der(k, &sha256(signed_data)),
            other => Err(RvError::invalid_argument(format!(
                "v2/v3 DSA signing algorithm 0x{other:04x} is not supported"
            ))),
        },
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct V2Report {
    pub signers: usize,
    pub algorithms: Vec<u32>,
}

pub fn verify_v2(data: &[u8]) -> Result<V2Report> {
    let info = find_signing_block(data)?
        .ok_or_else(|| RvError::invalid_data("no APK signing block found"))?;
    let v2_value = info
        .pairs
        .iter()
        .find(|(id, _)| *id == BLOCK_ID_V2)
        .map(|(_, v)| v.clone())
        .ok_or_else(|| RvError::invalid_data("v2 signing block pair not found"))?;
    let signers = parse_v2_signers(&v2_value)?;
    if signers.is_empty() {
        return Err(RvError::invalid_data("v2 block contains no signers"));
    }
    // sections
    let sec1 = &data[..info.block_start];
    let sec2 = &data[info.cd_offset..info.eocd_offset];
    let mut sec3 = data[info.eocd_offset..].to_vec();
    sec3[16..20].copy_from_slice(&(info.block_start as u32).to_le_bytes());

    let mut algorithms = Vec::new();
    for signer in &signers {
        algorithms.push(signer.alg);
        let computed = content_digest(&[sec1, sec2, &sec3], signer.alg)?;
        if computed != signer.digest {
            return Err(RvError::invalid_data(format!(
                "v2 content digest mismatch for algorithm 0x{:04x}",
                signer.alg
            )));
        }
        // signature over signed_data content
        let ok = verify_signer_signature(
            &signer.public_key,
            signer.sig_alg,
            &signer.signed_data,
            &signer.signature,
        )?;
        if !ok {
            return Err(RvError::invalid_data(format!(
                "v2 signature verification failed for algorithm 0x{:04x}",
                signer.sig_alg
            )));
        }
        // certificate must be consistent with the signer public key
        let cert = crate::signer::x509::parse_certificate(&signer.cert_der)?;
        if cert.public_key != signer.public_key {
            return Err(RvError::invalid_data(
                "v2 signer public key does not match its certificate",
            ));
        }
    }
    Ok(V2Report {
        signers: signers.len(),
        algorithms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apk::archive::{write_zip, ZipWriteEntry};
    use crate::signer::x509::build_self_signed_cert;

    fn tiny_apk() -> Vec<u8> {
        write_zip(&[
            ZipWriteEntry::stored("AndroidManifest.xml", b"<manifest/>".to_vec()),
            ZipWriteEntry::deflated("classes.dex", b"dex-nbytes".to_vec()),
        ])
        .unwrap()
    }

    #[test]
    fn sign_verify_v2_roundtrip() {
        let key = rsa::generate_keypair(1024).unwrap();
        let cert = build_self_signed_cert(&key, "Test", 42, 1704067200, 1893456000).unwrap();
        let signed = sign_v2(&tiny_apk(), &key, &cert).unwrap();
        assert!(find_signing_block(&signed).unwrap().is_some());
        let report = verify_v2(&signed).unwrap();
        assert_eq!(report.signers, 1);
        assert_eq!(report.algorithms, vec![ALG_RSA_PKCS1_SHA256]);
        // zip still parses and contents intact
        let zip = ZipArchive::parse(&signed).unwrap();
        assert_eq!(zip.read_entry("classes.dex").unwrap(), b"dex-nbytes");
        // tamper a content byte inside sec1 -> digest must fail
        let mut tampered = signed.clone();
        tampered[40] ^= 0xFF;
        assert!(verify_v2(&tampered).is_err());
        // stripping then re-verifying finds no block
        let stripped = strip_signing_block(&signed).unwrap();
        assert!(find_signing_block(&stripped).unwrap().is_none());
        assert!(verify_v2(&stripped).is_err());
    }

    #[test]
    fn pss_and_ec_sign_verify_roundtrips() {
        // RSA-PSS (SHA-256)
        let key = rsa::generate_keypair(1024).unwrap();
        let cert = build_self_signed_cert(&key, "PSS Test", 11, 1704067200, 1893456000).unwrap();
        let signed = sign_v2_with_alg(&tiny_apk(), &key, &cert, ALG_RSA_PSS_SHA256).unwrap();
        let report = verify_v2(&signed).unwrap();
        assert_eq!(report.algorithms, vec![ALG_RSA_PSS_SHA256]);
        // ECDSA P-256
        let eckey = crate::signer::ecdsa::generate_ec_keypair().unwrap();
        let eccert = crate::signer::x509::build_self_signed_cert_ec(
            &eckey, "EC Test", 12, 1704067200, 1893456000,
        )
        .unwrap();
        let any_key = crate::signer::ecdsa::AnyPrivateKey::Ec(eckey);
        let signed_ec = sign_v2_with_key(&tiny_apk(), &any_key, &eccert, None).unwrap();
        let report = verify_v2(&signed_ec).unwrap();
        assert_eq!(report.algorithms, vec![ALG_ECDSA_SHA256]);
    }

    #[test]
    fn content_digest_empty_sections() {
        // empty sections contribute no chunks; digest of empty input
        // sections is hash(0x5a || 0)
        let d = content_digest(&[b"", b""], ALG_RSA_PKCS1_SHA256).unwrap();
        assert_eq!(d.len(), 32);
        let direct = sha256(&[0x5Au8, 0, 0, 0, 0]);
        assert_eq!(d, direct.to_vec());
    }
}
