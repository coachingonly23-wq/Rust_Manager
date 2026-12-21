use crate::error::{Result, RvError};
use crate::signer::asn1;
use crate::signer::rsa::{mod_inverse, random_bytes, BigUint, RsaPrivateKey, RsaPublicKey};
use std::cmp::Ordering;

pub const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
pub const OID_PRIME256V1: &str = "1.2.840.10045.3.1.7";
pub const OID_ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
pub const OID_ECDSA_WITH_SHA512: &str = "1.2.840.10045.4.3.3";

fn from_hex_bytes(hex: &[u8; 32]) -> BigUint {
    BigUint::from_bytes_be(hex)
}

pub fn p256_p() -> BigUint {
    from_hex_bytes(&[
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF,
    ])
}
pub fn p256_a() -> BigUint {
    from_hex_bytes(&[
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFC,
    ])
}
pub fn p256_b() -> BigUint {
    from_hex_bytes(&[
        0x5A, 0xC6, 0x35, 0xD8, 0xAA, 0x3A, 0x93, 0xE7, 0xB3, 0xEB, 0xBD, 0x55, 0x76, 0x98, 0x86,
        0xBC, 0x65, 0x1D, 0x06, 0xB0, 0xCC, 0x53, 0xB0, 0xF6, 0x3B, 0xCE, 0x3C, 0x3E, 0x27, 0xD2,
        0x60, 0x4B,
    ])
}
pub fn p256_gx() -> BigUint {
    from_hex_bytes(&[
        0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40,
        0xF2, 0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98,
        0xC2, 0x96,
    ])
}
pub fn p256_gy() -> BigUint {
    from_hex_bytes(&[
        0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E,
        0x16, 0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF,
        0x51, 0xF5,
    ])
}
pub fn p256_n() -> BigUint {
    from_hex_bytes(&[
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63,
        0x25, 0x51,
    ])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EcPoint {
    Infinity,
    Affine { x: BigUint, y: BigUint },
}

fn mod_add(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    a.add(b).rem(m).unwrap_or_else(|_| BigUint::zero())
}
fn mod_sub(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    if a.cmp_abs(b) == Ordering::Less {
        // a + (k*m - b): add m first (a < m, b < m in our uses after rem)
        let a2 = a.rem(m).unwrap_or_else(|_| a.clone());
        let b2 = b.rem(m).unwrap_or_else(|_| b.clone());
        if a2.cmp_abs(&b2) == Ordering::Less {
            a2.add(m).sub(&b2)
        } else {
            a2.sub(&b2)
        }
        .rem(m)
        .unwrap_or_else(|_| BigUint::zero())
    } else {
        a.sub(b).rem(m).unwrap_or_else(|_| BigUint::zero())
    }
}
fn mod_mul(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    a.mul(b).rem(m).unwrap_or_else(|_| BigUint::zero())
}
fn mod_inv(a: &BigUint, m: &BigUint) -> Result<BigUint> {
    mod_inverse(&a.rem(m)?, m)
}

pub fn is_on_curve(pt: &EcPoint) -> bool {
    match pt {
        EcPoint::Infinity => true,
        EcPoint::Affine { x, y } => {
            let p = p256_p();
            if x.cmp_abs(&p) != Ordering::Less || y.cmp_abs(&p) != Ordering::Less {
                return false;
            }
            let left = mod_mul(y, y, &p);
            let x3 = mod_mul(&mod_mul(x, x, &p), x, &p);
            let ax = mod_mul(&p256_a(), x, &p);
            let right = mod_add(&mod_add(&x3, &ax, &p), &p256_b(), &p);
            left == right
        }
    }
}

fn point_double(pt: &EcPoint) -> EcPoint {
    let p = p256_p();
    match pt {
        EcPoint::Infinity => EcPoint::Infinity,
        EcPoint::Affine { x, y } => {
            if y.is_zero() {
                return EcPoint::Infinity;
            }
            // lambda = (3x^2 + a) / (2y)
            let num = mod_add(
                &mod_mul(&BigUint::from_u32(3), &mod_mul(x, x, &p), &p),
                &p256_a(),
                &p,
            );
            let den = mod_mul(&BigUint::from_u32(2), y, &p);
            let lambda = match mod_inv(&den, &p) {
                Ok(inv) => mod_mul(&num, &inv, &p),
                Err(_) => return EcPoint::Infinity,
            };
            let x3 = mod_sub(&mod_sub(&mod_mul(&lambda, &lambda, &p), x, &p), x, &p);
            let y3 = mod_sub(&mod_mul(&lambda, &mod_sub(x, &x3, &p), &p), y, &p);
            EcPoint::Affine { x: x3, y: y3 }
        }
    }
}

fn point_add(p1: &EcPoint, p2: &EcPoint) -> EcPoint {
    let p = p256_p();
    match (p1, p2) {
        (EcPoint::Infinity, other) => other.clone(),
        (other, EcPoint::Infinity) => other.clone(),
        (EcPoint::Affine { x: x1, y: y1 }, EcPoint::Affine { x: x2, y: y2 }) => {
            if x1 == x2 {
                if mod_add(y1, y2, &p).is_zero() {
                    // inverses (or same point with y=0)
                    if y1 == y2 {
                        return point_double(p1);
                    }
                    return EcPoint::Infinity;
                }
                return point_double(p1);
            }
            let num = mod_sub(y2, y1, &p);
            let den = mod_sub(x2, x1, &p);
            let lambda = match mod_inv(&den, &p) {
                Ok(inv) => mod_mul(&num, &inv, &p),
                Err(_) => return EcPoint::Infinity,
            };
            let x3 = mod_sub(&mod_sub(&mod_mul(&lambda, &lambda, &p), x1, &p), x2, &p);
            let y3 = mod_sub(&mod_mul(&lambda, &mod_sub(x1, &x3, &p), &p), y1, &p);
            EcPoint::Affine { x: x3, y: y3 }
        }
    }
}

pub fn scalar_mul(pt: &EcPoint, scalar: &BigUint) -> EcPoint {
    let mut result = EcPoint::Infinity;
    let bits = scalar.bit_len();
    for i in (0..bits).rev() {
        result = point_double(&result);
        if scalar.bit(i) {
            result = point_add(&result, pt);
        }
    }
    result
}

pub fn generator() -> EcPoint {
    EcPoint::Affine {
        x: p256_gx(),
        y: p256_gy(),
    }
}

fn digest_to_z(digest: &[u8]) -> BigUint {
    // leftmost bits up to the order bit length (truncate hash to 256 bits)
    let take = digest.len().min(32);
    BigUint::from_bytes_be(&digest[..take])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcPrivateKey {
    pub d: BigUint,
    pub public: EcPoint,
}

impl EcPrivateKey {
    pub fn public_key(&self) -> EcPoint {
        self.public.clone()
    }
}

pub fn ec_public_from_private(d: &BigUint) -> EcPoint {
    scalar_mul(&generator(), d)
}

pub fn generate_ec_keypair() -> Result<EcPrivateKey> {
    let n = p256_n();
    loop {
        let bytes = random_bytes(32);
        let d = BigUint::from_bytes_be(&bytes);
        if d.is_zero() || d.cmp_abs(&n) != Ordering::Less {
            continue;
        }
        let public = ec_public_from_private(&d);
        return Ok(EcPrivateKey { d, public });
    }
}

pub fn ecdsa_sign(key: &EcPrivateKey, digest: &[u8]) -> Result<(BigUint, BigUint)> {
    let n = p256_n();
    let z = digest_to_z(digest).rem(&n)?;
    loop {
        let k_bytes = random_bytes(32);
        let k = BigUint::from_bytes_be(&k_bytes);
        if k.is_zero() || k.cmp_abs(&n) != Ordering::Less {
            continue;
        }
        let pt = scalar_mul(&generator(), &k);
        let r = match &pt {
            EcPoint::Affine { x, .. } => x.rem(&n)?,
            EcPoint::Infinity => continue,
        };
        if r.is_zero() {
            continue;
        }
        let kinv = mod_inverse(&k, &n)?;
        let s = mod_mul(&kinv, &mod_add(&z, &mod_mul(&r, &key.d, &n), &n), &n);
        if s.is_zero() {
            continue;
        }
        return Ok((r, s));
    }
}

pub fn ecdsa_verify(pubkey: &EcPoint, digest: &[u8], r: &BigUint, s: &BigUint) -> Result<bool> {
    let n = p256_n();
    if !is_on_curve(pubkey) {
        return Err(RvError::invalid_data(
            "EC public key is not on the P-256 curve",
        ));
    }
    if r.is_zero()
        || s.is_zero()
        || r.cmp_abs(&n) != Ordering::Less
        || s.cmp_abs(&n) != Ordering::Less
    {
        return Ok(false);
    }
    let z = digest_to_z(digest).rem(&n)?;
    let w = mod_inverse(s, &n)?;
    let u1 = mod_mul(&z, &w, &n);
    let u2 = mod_mul(r, &w, &n);
    let pt = point_add(&scalar_mul(&generator(), &u1), &scalar_mul(pubkey, &u2));
    match pt {
        EcPoint::Infinity => Ok(false),
        EcPoint::Affine { x, .. } => Ok(x.rem(&n)? == *r),
    }
}

pub fn ecdsa_sign_der(key: &EcPrivateKey, digest: &[u8]) -> Result<Vec<u8>> {
    let (r, s) = ecdsa_sign(key, digest)?;
    Ok(asn1::sequence(
        &[
            asn1::integer_from_bytes_be(&r.to_bytes_be()),
            asn1::integer_from_bytes_be(&s.to_bytes_be()),
        ]
        .concat(),
    ))
}

pub fn ecdsa_verify_der(pubkey: &EcPoint, digest: &[u8], der_sig: &[u8]) -> Result<bool> {
    let node = asn1::parse_one(der_sig)?;
    node.expect_tag(0x30, "ECDSA-Signature SEQUENCE")?;
    let kids = node.children()?;
    if kids.len() != 2 {
        return Err(RvError::invalid_data("ECDSA signature needs r and s"));
    }
    let r = BigUint::from_bytes_be(&kids[0].as_unsigned_bytes()?);
    let s = BigUint::from_bytes_be(&kids[1].as_unsigned_bytes()?);
    ecdsa_verify(pubkey, digest, &r, &s)
}

pub fn encode_spki_ec(pubkey: &EcPoint) -> Vec<u8> {
    let alg = asn1::sequence(
        &[
            asn1::oid_from_str(OID_EC_PUBLIC_KEY).unwrap_or_default(),
            asn1::oid_from_str(OID_PRIME256V1).unwrap_or_default(),
        ]
        .concat(),
    );
    let (x, y) = match pubkey {
        EcPoint::Affine { x, y } => (x.clone(), y.clone()),
        EcPoint::Infinity => (BigUint::zero(), BigUint::zero()),
    };
    let mut point_bytes = vec![0x04u8];
    point_bytes.extend_from_slice(&x.to_bytes_be_padded(32).unwrap_or_default());
    point_bytes.extend_from_slice(&y.to_bytes_be_padded(32).unwrap_or_default());
    asn1::sequence(&[alg, asn1::bit_string(&point_bytes)].concat())
}

pub fn parse_spki_ec(der: &[u8]) -> Result<EcPoint> {
    let node = asn1::parse_one(der)?;
    node.expect_tag(0x30, "SubjectPublicKeyInfo")?;
    let kids = node.children()?;
    if kids.len() < 2 {
        return Err(RvError::invalid_data("EC SPKI truncated"));
    }
    let alg_kids = kids[0].children()?;
    if alg_kids.len() < 2 || alg_kids[0].as_oid_string().unwrap_or_default() != OID_EC_PUBLIC_KEY {
        return Err(RvError::invalid_data(
            "SPKI algorithm is not id-ecPublicKey",
        ));
    }
    if alg_kids[1].as_oid_string().unwrap_or_default() != OID_PRIME256V1 {
        return Err(RvError::unsupported(
            "only prime256v1 EC curves are supported",
        ));
    }
    let bits = &kids[1];
    bits.expect_tag(0x03, "BIT STRING")?;
    if bits.content.first() != Some(&0) || bits.content.len() != 66 || bits.content[1] != 0x04 {
        return Err(RvError::invalid_data(
            "EC public key must be an uncompressed 65-byte point",
        ));
    }
    let pt = EcPoint::Affine {
        x: BigUint::from_bytes_be(&bits.content[2..34]),
        y: BigUint::from_bytes_be(&bits.content[34..66]),
    };
    if !is_on_curve(&pt) {
        return Err(RvError::invalid_data(
            "EC public key point is not on the curve",
        ));
    }
    Ok(pt)
}

pub fn encode_pkcs8_ec(key: &EcPrivateKey) -> Vec<u8> {
    let alg = asn1::sequence(
        &[
            asn1::oid_from_str(OID_EC_PUBLIC_KEY).unwrap_or_default(),
            asn1::oid_from_str(OID_PRIME256V1).unwrap_or_default(),
        ]
        .concat(),
    );
    let d_bytes = key.d.to_bytes_be_padded(32).unwrap_or_default();
    let sec1 = asn1::sequence(
        &[
            asn1::integer_u64(1),
            asn1::octet_string(&d_bytes),
            asn1::explicit(0, &asn1::oid_from_str(OID_PRIME256V1).unwrap_or_default()),
        ]
        .concat(),
    );
    asn1::sequence(&[asn1::integer_u64(0), alg, asn1::octet_string(&sec1)].concat())
}

pub fn parse_pkcs8_ec(der: &[u8]) -> Result<EcPrivateKey> {
    let node = asn1::parse_one(der)?;
    node.expect_tag(0x30, "PrivateKeyInfo")?;
    let kids = node.children()?;
    if kids.len() < 3 {
        return Err(RvError::invalid_data("EC PrivateKeyInfo truncated"));
    }
    let sec1 = asn1::parse_one(kids[2].content)?;
    let parts = sec1.children()?;
    if parts.len() < 2 {
        return Err(RvError::invalid_data("ECPrivateKey truncated"));
    }
    parts[1].expect_tag(0x04, "OCTET STRING (private key)")?;
    let d = BigUint::from_bytes_be(parts[1].content);
    if d.is_zero() || d.cmp_abs(&p256_n()) != Ordering::Less {
        return Err(RvError::invalid_data("EC private scalar out of range"));
    }
    let public = ec_public_from_private(&d);
    Ok(EcPrivateKey { d, public })
}

/// Unified public key (RSA or EC) as found in SPKI / certificates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnyPublicKey {
    Rsa(RsaPublicKey),
    Ec(EcPoint),
    Dsa(crate::signer::dsa::DsaPublicKey),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnyPrivateKey {
    Rsa(RsaPrivateKey),
    Ec(EcPrivateKey),
    Dsa(crate::signer::dsa::DsaPrivateKey),
}

impl AnyPrivateKey {
    pub fn public_any(&self) -> AnyPublicKey {
        match self {
            AnyPrivateKey::Rsa(k) => AnyPublicKey::Rsa(k.public()),
            AnyPrivateKey::Ec(k) => AnyPublicKey::Ec(k.public.clone()),
            AnyPrivateKey::Dsa(k) => AnyPublicKey::Dsa(k.public_key()),
        }
    }
}

/// Peek the algorithm OID inside a SubjectPublicKeyInfo or
/// PrivateKeyInfo structure.
fn peek_alg_oid(der: &[u8]) -> Result<String> {
    let node = asn1::parse_one(der)?;
    let kids = node.children()?;
    // SPKI: [algId, bitstring]; PrivateKeyInfo: [version, algId, octet]
    let alg_node = if kids.len() >= 2 && kids[0].tag == 0x30 {
        &kids[0]
    } else if kids.len() >= 2 {
        &kids[1]
    } else {
        return Err(RvError::invalid_data(
            "DER structure has no algorithm identifier",
        ));
    };
    let alg_kids = alg_node.children()?;
    alg_kids
        .first()
        .map(|n| n.as_oid_string())
        .transpose()?
        .ok_or_else(|| RvError::invalid_data("algorithm identifier without OID"))
}

pub fn parse_spki_any(der: &[u8]) -> Result<AnyPublicKey> {
    let oid = peek_alg_oid(der)?;
    match oid.as_str() {
        crate::signer::rsa::OID_RSA_ENCRYPTION => {
            Ok(AnyPublicKey::Rsa(crate::signer::rsa::parse_spki(der)?))
        }
        OID_EC_PUBLIC_KEY => Ok(AnyPublicKey::Ec(parse_spki_ec(der)?)),
        crate::signer::dsa::OID_DSA => {
            Ok(AnyPublicKey::Dsa(crate::signer::dsa::parse_spki_dsa(der)?))
        }
        other => Err(RvError::unsupported(format!(
            "public key algorithm OID {other} not supported"
        ))),
    }
}

pub fn parse_pkcs8_any(der: &[u8]) -> Result<AnyPrivateKey> {
    let oid = peek_alg_oid(der)?;
    match oid.as_str() {
        crate::signer::rsa::OID_RSA_ENCRYPTION => Ok(AnyPrivateKey::Rsa(
            crate::signer::rsa::parse_pkcs8_private_key(der)?,
        )),
        OID_EC_PUBLIC_KEY => Ok(AnyPrivateKey::Ec(parse_pkcs8_ec(der)?)),
        crate::signer::dsa::OID_DSA => Ok(AnyPrivateKey::Dsa(crate::signer::dsa::parse_pkcs8_dsa(
            der,
        )?)),
        other => Err(RvError::unsupported(format!(
            "private key algorithm OID {other} not supported"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curve_constants_sane() {
        // G must be on the curve; n*G must be infinity.
        assert!(is_on_curve(&generator()));
        assert_eq!(scalar_mul(&generator(), &p256_n()), EcPoint::Infinity);
        // (n-1)*G = -G
        let neg = scalar_mul(&generator(), &p256_n().sub(&BigUint::one()));
        if let (EcPoint::Affine { x: x1, y: y1 }, EcPoint::Affine { x: x2, y: y2 }) =
            (&generator(), &neg)
        {
            assert_eq!(x1, x2);
            assert_eq!(y1.add(y2).rem(&p256_p()).unwrap(), BigUint::zero());
        } else {
            panic!("(n-1)*G must be an affine point");
        }
    }

    #[test]
    fn sign_verify_roundtrip() {
        let key = generate_ec_keypair().unwrap();
        let digest = crate::signer::sha256::sha256(b"ecdsa message");
        let der = ecdsa_sign_der(&key, &digest).unwrap();
        assert!(ecdsa_verify_der(&key.public, &digest, &der).unwrap());
        let other = crate::signer::sha256::sha256(b"different");
        assert!(!ecdsa_verify_der(&key.public, &other, &der).unwrap());
        // tamper DER
        let mut bad = der.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        assert!(!ecdsa_verify_der(&key.public, &digest, &bad).unwrap_or(false));
    }

    #[test]
    fn spki_and_pkcs8_roundtrip() {
        let key = generate_ec_keypair().unwrap();
        let spki = encode_spki_ec(&key.public);
        assert_eq!(parse_spki_ec(&spki).unwrap(), key.public);
        let pkcs8 = encode_pkcs8_ec(&key);
        assert_eq!(parse_pkcs8_ec(&pkcs8).unwrap(), key);
        let any_pub = parse_spki_any(&spki).unwrap();
        assert_eq!(any_pub, AnyPublicKey::Ec(key.public.clone()));
        let any_priv = parse_pkcs8_any(&pkcs8).unwrap();
        assert_eq!(any_priv, AnyPrivateKey::Ec(key));
    }

    #[test]
    fn wrong_curve_key_rejected() {
        // point (1,1) is not on P-256
        let pt = EcPoint::Affine {
            x: BigUint::one(),
            y: BigUint::one(),
        };
        assert!(!is_on_curve(&pt));
        let digest = crate::signer::sha256::sha256(b"x");
        assert!(ecdsa_verify(&pt, &digest, &BigUint::one(), &BigUint::one()).is_err());
    }
}
