use crate::error::{Result, RvError};
use crate::signer::asn1;
use crate::signer::ecdsa::{AnyPublicKey, EcPrivateKey};
use crate::signer::rsa::{self, RsaPrivateKey};

pub const OID_SHA256_WITH_RSA: &str = "1.2.840.113549.1.1.11";
pub const OID_CN: &str = "2.5.4.3";

fn name_der(cn: &str) -> Vec<u8> {
    let atv = asn1::sequence(
        &[
            asn1::oid_from_str(OID_CN).unwrap_or_default(),
            asn1::utf8_string(cn),
        ]
        .concat(),
    );
    asn1::sequence(&asn1::set_of(&[atv]))
}

fn alg_id(oid: &str) -> Vec<u8> {
    asn1::sequence(&[asn1::oid_from_str(oid).unwrap_or_default(), asn1::null()].concat())
}

fn build_cert_inner(
    spki_der: &[u8],
    sig_alg_id: &[u8],
    cn: &str,
    serial: u64,
    not_before: u64,
    not_after: u64,
    sign: &dyn Fn(&[u8]) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let pub_der = spki_der.to_vec();
    // subjectKeyIdentifier = SHA1 of the public key BIT STRING contents
    let ski = crate::signer::sha1::sha1(&pub_der);
    let basic_constraints = asn1::sequence(
        &[
            asn1::oid_from_str("2.5.29.19").unwrap_or_default(),
            asn1::boolean(true),
            asn1::octet_string(&asn1::sequence(&[])),
        ]
        .concat(),
    );
    // keyUsage: digitalSignature (bit 0) -> BIT STRING 0x80, 7 unused bits
    let key_usage_bits = asn1::tlv(0x03, &[0x07, 0x80]);
    let key_usage = asn1::sequence(
        &[
            asn1::oid_from_str("2.5.29.15").unwrap_or_default(),
            asn1::boolean(true),
            asn1::octet_string(&key_usage_bits),
        ]
        .concat(),
    );
    let subject_key_id = asn1::sequence(
        &[
            asn1::oid_from_str("2.5.29.14").unwrap_or_default(),
            asn1::octet_string(&asn1::octet_string(&ski)),
        ]
        .concat(),
    );
    let extensions = asn1::explicit(
        3,
        &asn1::sequence(&[basic_constraints, key_usage, subject_key_id].concat()),
    );
    let name = name_der(cn);
    let validity = asn1::sequence(
        &[
            asn1::time_from_unix(not_before),
            asn1::time_from_unix(not_after),
        ]
        .concat(),
    );
    let tbs = asn1::sequence(
        &[
            asn1::explicit(0, &asn1::integer_i64(2)),
            asn1::integer_u64(serial),
            sig_alg_id.to_vec(),
            name.clone(),
            validity,
            name,
            pub_der,
            extensions,
        ]
        .concat(),
    );
    let signature = sign(&tbs)?;
    let cert = asn1::sequence(&[tbs, sig_alg_id.to_vec(), asn1::bit_string(&signature)].concat());
    Ok(cert)
}

/// Build a self-signed X.509 v3 certificate (SHA256withRSA).
/// `not_before`/`not_after` are unix seconds.
pub fn build_self_signed_cert(
    key: &RsaPrivateKey,
    cn: &str,
    serial: u64,
    not_before: u64,
    not_after: u64,
) -> Result<Vec<u8>> {
    build_cert_inner(
        &rsa::encode_spki(&key.public()),
        &alg_id(OID_SHA256_WITH_RSA),
        cn,
        serial,
        not_before,
        not_after,
        &|tbs| {
            let digest = crate::signer::sha256::sha256(tbs);
            rsa::sign_sha256(key, &digest)
        },
    )
}

/// Build a self-signed X.509 v3 certificate with ECDSA P-256
/// (ecdsa-with-SHA256).
pub fn build_self_signed_cert_ec(
    key: &EcPrivateKey,
    cn: &str,
    serial: u64,
    not_before: u64,
    not_after: u64,
) -> Result<Vec<u8>> {
    let alg = asn1::sequence(
        &asn1::oid_from_str(crate::signer::ecdsa::OID_ECDSA_WITH_SHA256).unwrap_or_default(),
    );
    build_cert_inner(
        &crate::signer::ecdsa::encode_spki_ec(&key.public),
        &alg,
        cn,
        serial,
        not_before,
        not_after,
        &|tbs| {
            let digest = crate::signer::sha256::sha256(tbs);
            crate::signer::ecdsa::ecdsa_sign_der(key, &digest)
        },
    )
}

/// Build a self-signed X.509 v3 certificate with DSA (dsa-with-SHA256).
pub fn build_self_signed_cert_dsa(
    key: &crate::signer::dsa::DsaPrivateKey,
    cn: &str,
    serial: u64,
    not_before: u64,
    not_after: u64,
) -> Result<Vec<u8>> {
    let alg = asn1::sequence(
        &asn1::oid_from_str(crate::signer::dsa::OID_DSA_WITH_SHA256).unwrap_or_default(),
    );
    build_cert_inner(
        &crate::signer::dsa::encode_spki_dsa(&key.public_key()),
        &alg,
        cn,
        serial,
        not_before,
        not_after,
        &|tbs| {
            let digest = crate::signer::sha256::sha256(tbs);
            crate::signer::dsa::dsa_sign_der(key, &digest)
        },
    )
}

#[derive(Debug, Clone, PartialEq)]
pub struct CertInfo {
    pub subject_cn: String,
    pub issuer_cn: String,
    pub serial: u64,
    pub not_before_text: String,
    pub not_after_text: String,
    pub public_key: AnyPublicKey,
    /// Raw DER of the TBSCertificate.
    pub tbs_der: Vec<u8>,
    /// Raw DER of the issuer Name (for PKCS#7 issuerAndSerialNumber).
    pub issuer_der: Vec<u8>,
    pub signature: Vec<u8>,
    pub signature_alg_oid: String,
}

fn cn_from_name(name: &asn1::DerNode) -> Result<String> {
    // Name = SEQ OF SET OF SEQ{OID, value}; find CN (2.5.4.3)
    for rdn in name.children()? {
        for atv in rdn.children()? {
            let parts = atv.children()?;
            if parts.len() >= 2 && parts[0].as_oid_string().unwrap_or_default() == OID_CN {
                return parts[1].as_text();
            }
        }
    }
    Ok(String::new())
}

/// Parse an X.509 certificate (DER).
pub fn parse_certificate(der: &[u8]) -> Result<CertInfo> {
    let root = asn1::parse_one(der)?;
    root.expect_tag(0x30, "Certificate SEQUENCE")?;
    let parts = root.children()?;
    if parts.len() < 3 {
        return Err(RvError::invalid_data(
            "certificate has fewer than 3 elements",
        ));
    }
    let tbs = &parts[0];
    let tbs_children = tbs.children()?;
    let mut idx = 0usize;
    // optional [0] version
    if !tbs_children.is_empty() && tbs_children[0].tag == 0xA0 {
        idx = 1;
    }
    let need = |i: usize| -> Result<&asn1::DerNode> {
        tbs_children
            .get(idx + i)
            .ok_or_else(|| RvError::invalid_data("TBSCertificate truncated"))
    };
    let serial = need(0)?.as_u64().unwrap_or(0);
    let _sig_alg = need(1)?;
    let issuer = need(2)?;
    let validity = need(3)?;
    let subject = need(4)?;
    let spki_node = need(5)?;
    let validity_children = validity.children()?;
    let not_before_text = if !validity_children.is_empty() {
        asn1::parse_time_content(validity_children[0].tag, validity_children[0].content)?
    } else {
        String::new()
    };
    let not_after_text = if validity_children.len() > 1 {
        asn1::parse_time_content(validity_children[1].tag, validity_children[1].content)?
    } else {
        String::new()
    };
    let public_key = crate::signer::ecdsa::parse_spki_any(spki_node.raw)?;
    let sig_alg_oid = parts[1]
        .children()
        .ok()
        .and_then(|c| c.first().and_then(|n| n.as_oid_string().ok()))
        .unwrap_or_default();
    let sig_bits = &parts[2];
    sig_bits.expect_tag(0x03, "signature BIT STRING")?;
    if sig_bits.content.first() != Some(&0) {
        return Err(RvError::invalid_data(
            "certificate signature BIT STRING has non-zero unused-bits count",
        ));
    }
    Ok(CertInfo {
        subject_cn: cn_from_name(subject)?,
        issuer_cn: cn_from_name(issuer)?,
        serial,
        not_before_text,
        not_after_text,
        public_key,
        tbs_der: tbs.raw.to_vec(),
        issuer_der: issuer.raw.to_vec(),
        signature: sig_bits.content[1..].to_vec(),
        signature_alg_oid: sig_alg_oid,
    })
}

impl CertInfo {
    /// Verify the certificate's own signature with its embedded
    /// public key (self-signed check).
    pub fn verify_self_signed(&self) -> Result<bool> {
        match (&self.public_key, self.signature_alg_oid.as_str()) {
            (AnyPublicKey::Rsa(k), OID_SHA256_WITH_RSA) => {
                let digest = crate::signer::sha256::sha256(&self.tbs_der);
                rsa::verify_sha256(k, &digest, &self.signature)
            }
            (AnyPublicKey::Ec(pt), crate::signer::ecdsa::OID_ECDSA_WITH_SHA256) => {
                let digest = crate::signer::sha256::sha256(&self.tbs_der);
                crate::signer::ecdsa::ecdsa_verify_der(pt, &digest, &self.signature)
            }
            (AnyPublicKey::Ec(pt), crate::signer::ecdsa::OID_ECDSA_WITH_SHA512) => {
                let digest = crate::signer::sha512::sha512(&self.tbs_der);
                crate::signer::ecdsa::ecdsa_verify_der(pt, &digest, &self.signature)
            }
            (AnyPublicKey::Dsa(k), crate::signer::dsa::OID_DSA_WITH_SHA256) => {
                let digest = crate::signer::sha256::sha256(&self.tbs_der);
                crate::signer::dsa::dsa_verify_der(k, &digest, &self.signature)
            }
            _ => Err(RvError::unsupported(format!(
                "certificate signature algorithm {} with this public key type",
                self.signature_alg_oid
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_signed_roundtrip() {
        let key = rsa::generate_keypair(1024).unwrap();
        let cert =
            build_self_signed_cert(&key, "Test Signer", 0x1234, 1704067200, 1893456000).unwrap();
        let info = parse_certificate(&cert).unwrap();
        assert_eq!(info.subject_cn, "Test Signer");
        assert_eq!(info.issuer_cn, "Test Signer");
        assert_eq!(info.serial, 0x1234);
        assert_eq!(info.not_before_text, "240101000000Z");
        assert_eq!(info.public_key, AnyPublicKey::Rsa(key.public()));
        assert!(info.verify_self_signed().unwrap());
        // tamper tbs byte -> self-signature must fail
        let mut tampered = cert.clone();
        let pos = tampered.len() / 2;
        tampered[pos] ^= 0xFF;
        // parsing may still succeed; signature check must fail (or parse error)
        if let Ok(i) = parse_certificate(&tampered) {
            assert!(!i.verify_self_signed().unwrap_or(false))
        }
    }

    #[test]
    fn ec_self_signed_roundtrip() {
        let key = crate::signer::ecdsa::generate_ec_keypair().unwrap();
        let cert =
            build_self_signed_cert_ec(&key, "EC Signer", 0x99, 1704067200, 1893456000).unwrap();
        let info = parse_certificate(&cert).unwrap();
        assert_eq!(info.subject_cn, "EC Signer");
        assert_eq!(info.serial, 0x99);
        assert_eq!(info.public_key, AnyPublicKey::Ec(key.public.clone()));
        assert!(info.verify_self_signed().unwrap());
    }

    #[test]
    fn parse_errors_on_garbage() {
        assert!(parse_certificate(b"not a cert........").is_err());
        assert!(parse_certificate(&[]).is_err());
    }
}
