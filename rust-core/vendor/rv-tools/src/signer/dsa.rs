use crate::error::{Result, RvError};
use crate::signer::asn1;
use crate::signer::rsa::{generate_prime_with, mod_inverse, modpow, random_bytes, BigUint};

pub const OID_DSA: &str = "1.2.840.10040.4.1";
pub const OID_DSA_WITH_SHA256: &str = "2.16.840.1.101.3.4.3.2";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DsaPublicKey {
    pub p: BigUint,
    pub q: BigUint,
    pub g: BigUint,
    pub y: BigUint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DsaPrivateKey {
    pub p: BigUint,
    pub q: BigUint,
    pub g: BigUint,
    pub x: BigUint,
    pub y: BigUint,
}

impl DsaPrivateKey {
    pub fn public_key(&self) -> DsaPublicKey {
        DsaPublicKey {
            p: self.p.clone(),
            q: self.q.clone(),
            g: self.g.clone(),
            y: self.y.clone(),
        }
    }
}

fn bigint_der(v: &BigUint) -> Vec<u8> {
    asn1::integer_from_bytes_be(&v.to_bytes_be())
}

fn rand_below(n: &BigUint) -> BigUint {
    let bytes = n.bit_len().div_ceil(8);
    loop {
        let cand = BigUint::from_bytes_be(&random_bytes(bytes));
        if cand.cmp_abs(n) == std::cmp::Ordering::Less {
            return cand;
        }
    }
}

pub fn generate_dsa_keypair(p_bits: usize, q_bits: usize) -> Result<DsaPrivateKey> {
    if q_bits < 160 || p_bits < 1024 {
        return Err(RvError::invalid_argument(
            "DSA parameters too small (need p>=1024, q>=160 bits)",
        ));
    }
    let q = generate_prime_with(q_bits, &mut |n| random_bytes(n))?;
    // p = k*q + 1 prime with exactly p_bits bits
    let k_bits = p_bits - q_bits;
    let mut pow2 = BigUint::one();
    for _ in 0..(k_bits - 1) {
        pow2 = pow2.mul(&BigUint::from_u32(2));
    }
    let p = loop {
        let k_bytes = random_bytes(k_bits.div_ceil(8));
        let k0 = BigUint::from_bytes_be(&k_bytes);
        // force k >= 2^(k_bits-1) so the product reaches p_bits
        let k = k0.add(&pow2);
        let cand = k.mul(&q).add(&BigUint::one());
        if cand.bit_len() != p_bits {
            continue;
        }
        if crate::signer::rsa::is_probable_prime(&cand) {
            break cand;
        }
    };
    let one = BigUint::one();
    let exp = p.sub(&one).div(&q)?;
    let g = loop {
        let h = rand_below(&p.sub(&BigUint::from_u32(2))).add(&BigUint::from_u32(2));
        let g = modpow(&h, &exp, &p)?;
        if g.cmp_abs(&one) != std::cmp::Ordering::Equal {
            break g;
        }
    };
    let x = loop {
        let v = rand_below(&q);
        if !v.is_zero() {
            break v;
        }
    };
    let y = modpow(&g, &x, &p)?;
    Ok(DsaPrivateKey { p, q, g, x, y })
}

fn digest_to_z(digest: &[u8], q: &BigUint) -> BigUint {
    // leftmost bits up to q's bit length
    let qbytes = q.bit_len().div_ceil(8);
    let take = digest.len().min(qbytes);
    let v = BigUint::from_bytes_be(&digest[..take]);
    // if q bit length is not a multiple of 8, shift right the excess
    let excess = take * 8 - q.bit_len();
    if excess > 0 && take == qbytes && digest.len() >= qbytes {
        // v >> excess, via division by 2^excess
        let mut pow2 = BigUint::one();
        for _ in 0..excess {
            pow2 = pow2.mul(&BigUint::from_u32(2));
        }
        v.div(&pow2).unwrap_or_else(|_| BigUint::zero())
    } else {
        v
    }
}

pub fn dsa_sign(key: &DsaPrivateKey, digest: &[u8]) -> Result<(BigUint, BigUint)> {
    let z = digest_to_z(digest, &key.q);
    loop {
        let k = loop {
            let v = rand_below(&key.q);
            if !v.is_zero() {
                break v;
            }
        };
        let r = modpow(&key.g, &k, &key.p)?.rem(&key.q)?;
        if r.is_zero() {
            continue;
        }
        let kinv = mod_inverse(&k, &key.q)?;
        let sum = key.x.mul(&r).add(&z).rem(&key.q)?;
        let s_val = kinv.mul(&sum).rem(&key.q)?;
        if s_val.is_zero() {
            continue;
        }
        return Ok((r, s_val));
    }
}

pub fn dsa_verify(pubkey: &DsaPublicKey, digest: &[u8], r: &BigUint, s: &BigUint) -> Result<bool> {
    if r.is_zero()
        || s.is_zero()
        || r.cmp_abs(&pubkey.q) != std::cmp::Ordering::Less
        || s.cmp_abs(&pubkey.q) != std::cmp::Ordering::Less
    {
        return Ok(false);
    }
    let z = digest_to_z(digest, &pubkey.q);
    let w = mod_inverse(s, &pubkey.q)?;
    let u1 = z.mul(&w).rem(&pubkey.q)?;
    let u2 = r.mul(&w).rem(&pubkey.q)?;
    let v = modpow(&pubkey.g, &u1, &pubkey.p)?
        .mul(&modpow(&pubkey.y, &u2, &pubkey.p)?)
        .rem(&pubkey.p)?
        .rem(&pubkey.q)?;
    Ok(v == *r)
}

pub fn dsa_sign_der(key: &DsaPrivateKey, digest: &[u8]) -> Result<Vec<u8>> {
    let (r, s) = dsa_sign(key, digest)?;
    Ok(asn1::sequence(&[bigint_der(&r), bigint_der(&s)].concat()))
}

pub fn dsa_verify_der(pubkey: &DsaPublicKey, digest: &[u8], der_sig: &[u8]) -> Result<bool> {
    let node = asn1::parse_one(der_sig)?;
    node.expect_tag(0x30, "DSS-Signature SEQUENCE")?;
    let kids = node.children()?;
    if kids.len() != 2 {
        return Err(RvError::invalid_data("DSA signature needs r and s"));
    }
    let r = BigUint::from_bytes_be(&kids[0].as_unsigned_bytes()?);
    let s = BigUint::from_bytes_be(&kids[1].as_unsigned_bytes()?);
    dsa_verify(pubkey, digest, &r, &s)
}

pub fn encode_spki_dsa(pubkey: &DsaPublicKey) -> Vec<u8> {
    let params = asn1::sequence(
        &[
            bigint_der(&pubkey.p),
            bigint_der(&pubkey.q),
            bigint_der(&pubkey.g),
        ]
        .concat(),
    );
    let alg = asn1::sequence(&[asn1::oid_from_str(OID_DSA).unwrap_or_default(), params].concat());
    asn1::sequence(&[alg, asn1::bit_string(&bigint_der(&pubkey.y))].concat())
}

pub fn parse_spki_dsa(der: &[u8]) -> Result<DsaPublicKey> {
    let node = asn1::parse_one(der)?;
    node.expect_tag(0x30, "SubjectPublicKeyInfo")?;
    let kids = node.children()?;
    if kids.len() < 2 {
        return Err(RvError::invalid_data("DSA SPKI truncated"));
    }
    let alg_kids = kids[0].children()?;
    if alg_kids.len() < 2 || alg_kids[0].as_oid_string().unwrap_or_default() != OID_DSA {
        return Err(RvError::invalid_data("SPKI algorithm is not id-dsa"));
    }
    let params = alg_kids[1].children()?;
    if params.len() < 3 {
        return Err(RvError::invalid_data("DSA params truncated"));
    }
    let p = BigUint::from_bytes_be(&params[0].as_unsigned_bytes()?);
    let q = BigUint::from_bytes_be(&params[1].as_unsigned_bytes()?);
    let g = BigUint::from_bytes_be(&params[2].as_unsigned_bytes()?);
    let bits = &kids[1];
    bits.expect_tag(0x03, "BIT STRING")?;
    if bits.content.first() != Some(&0) {
        return Err(RvError::invalid_data(
            "DSA pubkey BIT STRING unused-bits != 0",
        ));
    }
    let y_node = asn1::parse_one(&bits.content[1..])?;
    let y = BigUint::from_bytes_be(&y_node.as_unsigned_bytes()?);
    Ok(DsaPublicKey { p, q, g, y })
}

pub fn encode_pkcs8_dsa(key: &DsaPrivateKey) -> Vec<u8> {
    let params =
        asn1::sequence(&[bigint_der(&key.p), bigint_der(&key.q), bigint_der(&key.g)].concat());
    let alg = asn1::sequence(&[asn1::oid_from_str(OID_DSA).unwrap_or_default(), params].concat());
    asn1::sequence(
        &[
            asn1::integer_u64(0),
            alg,
            asn1::octet_string(&bigint_der(&key.x)),
        ]
        .concat(),
    )
}

pub fn parse_pkcs8_dsa(der: &[u8]) -> Result<DsaPrivateKey> {
    let node = asn1::parse_one(der)?;
    node.expect_tag(0x30, "PrivateKeyInfo")?;
    let kids = node.children()?;
    if kids.len() < 3 {
        return Err(RvError::invalid_data("DSA PrivateKeyInfo truncated"));
    }
    let alg_kids = kids[1].children()?;
    if alg_kids.len() < 2 {
        return Err(RvError::invalid_data("DSA alg params missing"));
    }
    let params = alg_kids[1].children()?;
    if params.len() < 3 {
        return Err(RvError::invalid_data("DSA params truncated"));
    }
    let p = BigUint::from_bytes_be(&params[0].as_unsigned_bytes()?);
    let q = BigUint::from_bytes_be(&params[1].as_unsigned_bytes()?);
    let g = BigUint::from_bytes_be(&params[2].as_unsigned_bytes()?);
    kids[2].expect_tag(0x04, "OCTET STRING")?;
    let x_node = asn1::parse_one(kids[2].content)?;
    let x = BigUint::from_bytes_be(&x_node.as_unsigned_bytes()?);
    let y = modpow(&g, &x, &p)?;
    Ok(DsaPrivateKey { p, q, g, x, y })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dsa_roundtrip_small_params() {
        // Legacy-sized parameters for a fast test (1024/160).
        let key = generate_dsa_keypair(1024, 160).unwrap();
        assert_eq!(key.p.bit_len(), 1024);
        assert_eq!(key.q.bit_len(), 160);
        // (p-1) divisible by q
        let one = BigUint::one();
        assert!(key.p.sub(&one).rem(&key.q).unwrap().is_zero());
        let digest = crate::signer::sha256::sha256(b"dsa message");
        let der = dsa_sign_der(&key, &digest).unwrap();
        assert!(dsa_verify_der(&key.public_key(), &digest, &der).unwrap());
        let other = crate::signer::sha256::sha256(b"other");
        assert!(!dsa_verify_der(&key.public_key(), &other, &der).unwrap());
        // SPKI / PKCS8 round trips
        let spki = encode_spki_dsa(&key.public_key());
        assert_eq!(parse_spki_dsa(&spki).unwrap(), key.public_key());
        let pkcs8 = encode_pkcs8_dsa(&key);
        assert_eq!(parse_pkcs8_dsa(&pkcs8).unwrap(), key);
    }
}
