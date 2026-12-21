use crate::error::{Result, RvError};
use crate::signer::asn1;
use std::cmp::Ordering;

/// Arbitrary-precision unsigned integer (little-endian u32 limbs,
/// trimmed; zero is the empty limb list).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BigUint {
    limbs: Vec<u32>,
}

impl BigUint {
    pub fn zero() -> Self {
        BigUint { limbs: Vec::new() }
    }
    pub fn one() -> Self {
        BigUint::from_u32(1)
    }
    pub fn from_u32(v: u32) -> Self {
        if v == 0 {
            Self::zero()
        } else {
            BigUint { limbs: vec![v] }
        }
    }
    pub fn from_u64(v: u64) -> Self {
        let mut b = BigUint {
            limbs: vec![(v & 0xFFFF_FFFF) as u32, (v >> 32) as u32],
        };
        b.trim();
        b
    }
    fn trim(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.pop_limb();
        }
    }
    fn pop_limb(&mut self) -> u32 {
        self.limbs.pop().unwrap_or(0)
    }
    pub fn is_zero(&self) -> bool {
        self.limbs.iter().all(|l| *l == 0)
    }
    pub fn is_even(&self) -> bool {
        self.limbs.first().map(|l| l & 1 == 0).unwrap_or(true)
    }
    pub fn bit_len(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(top) => (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize),
        }
    }
    pub fn bit(&self, i: usize) -> bool {
        let limb = i / 32;
        match self.limbs.get(limb) {
            Some(v) => (v >> (i % 32)) & 1 == 1,
            None => false,
        }
    }
    pub fn from_bytes_be(bytes: &[u8]) -> Self {
        let mut limbs = Vec::new();
        let mut i = bytes.len();
        while i >= 4 {
            limbs.push(u32::from_be_bytes([
                bytes[i - 4],
                bytes[i - 3],
                bytes[i - 2],
                bytes[i - 1],
            ]));
            i -= 4;
        }
        if i > 0 {
            let mut v: u32 = 0;
            for &b in &bytes[..i] {
                v = (v << 8) | b as u32;
            }
            limbs.push(v);
        }
        let mut out = BigUint { limbs };
        out.trim();
        out
    }
    pub fn to_bytes_be(&self) -> Vec<u8> {
        if self.is_zero() {
            return vec![0];
        }
        let mut out = Vec::with_capacity(self.limbs.len() * 4);
        for limb in self.limbs.iter().rev() {
            out.extend_from_slice(&limb.to_be_bytes());
        }
        // strip the leading zero bytes introduced by limb padding
        let mut start = 0;
        while start + 1 < out.len() && out[start] == 0 {
            start += 1;
        }
        out[start..].to_vec()
    }
    pub fn to_bytes_be_padded(&self, len: usize) -> Result<Vec<u8>> {
        let bytes = self.to_bytes_be();
        let content_len = if self.is_zero() { 0 } else { bytes.len() };
        if content_len > len {
            return Err(RvError::invalid_data(format!(
                "integer needs {content_len} bytes, buffer is {len}"
            )));
        }
        let mut out = vec![0u8; len - content_len];
        if !self.is_zero() {
            out.extend_from_slice(&bytes);
        }
        Ok(out)
    }
    pub fn to_u64(&self) -> Option<u64> {
        if self.limbs.len() > 2 {
            return None;
        }
        let lo = self.limbs.first().copied().unwrap_or(0) as u64;
        let hi = self.limbs.get(1).copied().unwrap_or(0) as u64;
        Some(lo | (hi << 32))
    }

    pub fn cmp_abs(&self, other: &Self) -> Ordering {
        let a = self.trimmed_len();
        let b = other.trimmed_len();
        if a != b {
            return a.cmp(&b);
        }
        for i in (0..a).rev() {
            let av = self.limbs.get(i).copied().unwrap_or(0);
            let bv = other.limbs.get(i).copied().unwrap_or(0);
            if av != bv {
                return av.cmp(&bv);
            }
        }
        Ordering::Equal
    }
    fn trimmed_len(&self) -> usize {
        let mut n = self.limbs.len();
        while n > 0 && self.limbs[n - 1] == 0 {
            n -= 1;
        }
        n
    }

    pub fn add(&self, other: &Self) -> Self {
        let n = self.limbs.len().max(other.limbs.len());
        let mut out = Vec::with_capacity(n + 1);
        let mut carry: u64 = 0;
        for i in 0..n {
            let s = self.limbs.get(i).copied().unwrap_or(0) as u64
                + other.limbs.get(i).copied().unwrap_or(0) as u64
                + carry;
            out.push((s & 0xFFFF_FFFF) as u32);
            carry = s >> 32;
        }
        if carry > 0 {
            out.push(carry as u32);
        }
        let mut r = BigUint { limbs: out };
        r.trim();
        r
    }

    /// self - other (requires self >= other).
    pub fn sub(&self, other: &Self) -> Self {
        let mut out = Vec::with_capacity(self.limbs.len());
        let mut borrow: i64 = 0;
        for i in 0..self.limbs.len() {
            let cur = self.limbs.get(i).copied().unwrap_or(0) as i64
                - other.limbs.get(i).copied().unwrap_or(0) as i64
                - borrow;
            out.push((cur & 0xFFFF_FFFF) as u32);
            borrow = if cur < 0 { 1 } else { 0 };
        }
        let mut r = BigUint { limbs: out };
        r.trim();
        r
    }

    pub fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut out = vec![0u32; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry: u128 = 0;
            for (j, &b) in other.limbs.iter().enumerate() {
                let cur = out[i + j] as u128 + (a as u128) * (b as u128) + carry;
                out[i + j] = (cur & 0xFFFF_FFFF) as u32;
                carry = cur >> 32;
            }
            let mut k = i + other.limbs.len();
            while carry > 0 {
                let cur = out[k] as u128 + carry;
                out[k] = (cur & 0xFFFF_FFFF) as u32;
                carry = cur >> 32;
                k += 1;
                if k >= out.len() {
                    // cannot happen with the allocated size, but be safe
                    out.push(0);
                }
            }
        }
        let mut r = BigUint { limbs: out };
        r.trim();
        r
    }

    pub fn rem(&self, other: &Self) -> Result<Self> {
        Ok(Self::divmod_checked(self, other)?.1)
    }
    pub fn div(&self, other: &Self) -> Result<Self> {
        Ok(Self::divmod_checked(self, other)?.0)
    }

    /// Knuth Algorithm D division. None on division by zero.
    pub fn divmod_checked(a: &Self, b: &Self) -> Result<(Self, Self)> {
        if b.is_zero() {
            return Err(RvError::invalid_data("division by zero"));
        }
        Ok(divmod_nonzero(a, b))
    }
}

fn shl_bits(limbs: &[u32], shift: u32) -> Vec<u32> {
    if shift == 0 {
        return limbs.to_vec();
    }
    let mut out = vec![0u32; limbs.len() + 1];
    for i in (0..limbs.len()).rev() {
        out[i + 1] |= limbs[i] >> (32 - shift);
        out[i] = limbs[i] << shift;
    }
    while out.len() > 1 && out[out.len() - 1] == 0 {
        out.pop();
    }
    out
}

fn shr_bits(limbs: &[u32], shift: u32) -> Vec<u32> {
    if shift == 0 {
        return limbs.to_vec();
    }
    let mut out = vec![0u32; limbs.len()];
    for i in 0..limbs.len() {
        let lo = limbs[i] >> shift;
        let hi = if i + 1 < limbs.len() {
            limbs[i + 1] << (32 - shift)
        } else {
            0
        };
        out[i] = lo | hi;
    }
    while out.len() > 1 && out[out.len() - 1] == 0 {
        out.pop();
    }
    out
}

fn divmod_nonzero(a: &BigUint, b: &BigUint) -> (BigUint, BigUint) {
    if a.cmp_abs(b) == Ordering::Less {
        return (BigUint::zero(), a.clone());
    }
    let n = b.trimmed_len();
    let vn_full: Vec<u32> = b.limbs[..n].to_vec();
    let shift = vn_full[n - 1].leading_zeros();
    let vn = shl_bits(&vn_full, shift);
    // vn may have shrunk if shift==0 trimmed... ensure length n by
    // padding zeros on the left (most significant side).
    let mut vn = vn;
    while vn.len() < n {
        vn.push(0);
    }
    let m = a.trimmed_len().saturating_sub(n);
    let mut un = shl_bits(&a.limbs[..a.trimmed_len()], shift);
    un.resize(m + n + 1, 0);
    let mut q = vec![0u32; m + 1];
    let v_top = vn[n - 1] as u64;
    let v_next = if n > 1 { vn[n - 2] as u64 } else { 0 };
    for j in (0..=m).rev() {
        let numerator = ((un[j + n] as u64) << 32) | (un[j + n - 1] as u64);
        let mut qhat = numerator / v_top;
        let mut rhat = numerator % v_top;
        loop {
            let too_big = qhat >= (1u64 << 32)
                || (n > 1 && qhat * v_next > ((rhat << 32) | (un[j + n - 2] as u64)));
            if !too_big {
                break;
            }
            qhat -= 1;
            rhat += v_top;
            if rhat >= (1u64 << 32) {
                break;
            }
        }
        // un[j..j+n+1] -= qhat * vn (as if vn extended by one limb)
        let mut carry_prod: u128 = 0;
        let mut borrow: u64 = 0;
        for i in 0..n {
            let prod = (qhat as u128) * (vn[i] as u128) + carry_prod;
            let prod_lo = (prod & 0xFFFF_FFFF) as u64;
            carry_prod = prod >> 32;
            let cur = un[j + i] as u64;
            let sub = prod_lo + borrow;
            un[j + i] = cur.wrapping_sub(sub) as u32;
            borrow = if cur < sub { 1 } else { 0 };
        }
        let cur = un[j + n] as u64;
        let sub = (carry_prod as u64) + borrow;
        un[j + n] = cur.wrapping_sub(sub) as u32;
        if cur < sub {
            // Add back: qhat was one too large.
            qhat -= 1;
            let mut carry2: u64 = 0;
            for i in 0..n {
                let cur2 = un[j + i] as u64 + carry2 + vn[i] as u64;
                un[j + i] = (cur2 & 0xFFFF_FFFF) as u32;
                carry2 = cur2 >> 32;
            }
            un[j + n] = un[j + n].wrapping_add(carry2 as u32);
        }
        q[j] = qhat as u32;
    }
    let rem_limbs = shr_bits(&un[..n], shift);
    let mut quotient = BigUint { limbs: q };
    quotient.trim();
    let mut remainder = BigUint { limbs: rem_limbs };
    remainder.trim();
    (quotient, remainder)
}

pub fn modpow(base: &BigUint, exp: &BigUint, modulus: &BigUint) -> Result<BigUint> {
    if modulus.is_zero() {
        return Err(RvError::invalid_data("modpow with zero modulus"));
    }
    if modulus.cmp_abs(&BigUint::one()) == Ordering::Equal {
        return Ok(BigUint::zero());
    }
    let mut result = BigUint::one();
    let b = base.rem(modulus)?;
    let bits = exp.bit_len();
    for i in (0..bits).rev() {
        result = result.mul(&result).rem(modulus)?;
        if exp.bit(i) {
            result = result.mul(&b).rem(modulus)?;
        }
    }
    Ok(result)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SignedBig {
    neg: bool,
    mag: BigUint,
}

impl SignedBig {
    fn from_big(mag: BigUint) -> Self {
        let neg = false;
        SignedBig { neg, mag }
    }
    fn zero() -> Self {
        SignedBig::from_big(BigUint::zero())
    }
    fn negated(&self) -> Self {
        SignedBig {
            neg: !self.neg && !self.mag.is_zero(),
            mag: self.mag.clone(),
        }
    }
    fn add(&self, other: &Self) -> Self {
        if self.neg == other.neg {
            let mag = self.mag.add(&other.mag);
            SignedBig {
                neg: self.neg && !mag.is_zero(),
                mag,
            }
        } else {
            match self.mag.cmp_abs(&other.mag) {
                Ordering::Greater => SignedBig {
                    neg: self.neg,
                    mag: self.mag.sub(&other.mag),
                },
                Ordering::Less => SignedBig {
                    neg: other.neg,
                    mag: other.mag.sub(&self.mag),
                },
                Ordering::Equal => SignedBig::zero(),
            }
        }
    }
    fn sub(&self, other: &Self) -> Self {
        self.add(&other.negated())
    }
    fn mul_uint(&self, q: &BigUint) -> Self {
        let mag = self.mag.mul(q);
        SignedBig {
            neg: self.neg && !mag.is_zero(),
            mag,
        }
    }
    fn to_mod(&self, modulus: &BigUint) -> BigUint {
        let r = self.mag.rem(modulus).unwrap_or_else(|_| BigUint::zero());
        if self.neg && !r.is_zero() {
            modulus.sub(&r)
        } else {
            r
        }
    }
}

/// Modular inverse of `a` modulo `m` (extended Euclidean algorithm).
/// Errors when gcd(a, m) != 1.
pub fn mod_inverse(a: &BigUint, m: &BigUint) -> Result<BigUint> {
    if m.is_zero() {
        return Err(RvError::invalid_data("mod_inverse with zero modulus"));
    }
    let mut old_r = a.rem(m)?;
    let mut r = m.clone();
    let mut old_s = SignedBig::from_big(BigUint::one());
    let mut s = SignedBig::zero();
    while !r.is_zero() {
        let q = old_r.div(&r)?;
        let next_r = old_r.rem(&r)?;
        old_r = r;
        r = next_r;
        let next_s = old_s.sub(&s.mul_uint(&q));
        old_s = s;
        s = next_s;
    }
    if old_r.cmp_abs(&BigUint::one()) != Ordering::Equal {
        return Err(RvError::invalid_data(format!(
            "mod_inverse: gcd is {}, not 1",
            old_r
                .to_bytes_be()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        )));
    }
    Ok(old_s.to_mod(m))
}

pub fn gcd(a: &BigUint, b: &BigUint) -> BigUint {
    let mut x = a.clone();
    let mut y = b.clone();
    while !y.is_zero() {
        let r = x.rem(&y).unwrap_or_else(|_| BigUint::zero());
        x = y;
        y = r;
    }
    x
}

fn small_primes() -> Vec<u64> {
    let mut primes = Vec::new();
    let mut c = 2u64;
    while primes.len() < 100 {
        if primes
            .iter()
            .take_while(|p| **p * **p <= c)
            .all(|p| !c.is_multiple_of(*p))
        {
            primes.push(c);
        }
        c += 1;
    }
    primes
}

pub fn is_probable_prime(n: &BigUint) -> bool {
    if n.cmp_abs(&BigUint::from_u32(2)) == Ordering::Less {
        return false;
    }
    let primes = small_primes();
    for p in &primes {
        let pv = BigUint::from_u64(*p);
        match n.cmp_abs(&pv) {
            Ordering::Equal => return true,
            Ordering::Less => return false,
            Ordering::Greater => {
                if n.rem(&pv).map(|r| r.is_zero()).unwrap_or(false) {
                    return false;
                }
            }
        }
    }
    // Miller-Rabin with the first 12 prime bases.
    let one = BigUint::one();
    let n_minus_1 = n.sub(&one);
    let mut d = n_minus_1.clone();
    let mut r = 0usize;
    while d.is_even() {
        d = shr_big(&d, 1);
        r += 1;
    }
    for &base in primes.iter().take(12) {
        let a = BigUint::from_u64(base);
        let mut x = match modpow(&a, &d, n) {
            Ok(v) => v,
            Err(_) => return false,
        };
        if x.cmp_abs(&one) == Ordering::Equal || x.cmp_abs(&n_minus_1) == Ordering::Equal {
            continue;
        }
        let mut composite = true;
        for _ in 0..r.saturating_sub(1) {
            x = x.mul(&x);
            x = match x.rem(n) {
                Ok(v) => v,
                Err(_) => return false,
            };
            if x.cmp_abs(&n_minus_1) == Ordering::Equal {
                composite = false;
                break;
            }
        }
        if composite {
            return false;
        }
    }
    true
}

fn shr_big(a: &BigUint, shift: u32) -> BigUint {
    let limbs = shr_bits(&a.limbs, shift);
    let mut out = BigUint { limbs };
    out.trim();
    out
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    use std::io::Read;
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let mut buf = vec![0u8; n];
        if f.read_exact(&mut buf).is_ok() {
            return buf;
        }
    }
    // Portable fallback: hash counter values with a randomly-keyed
    // SipHash (RandomState) plus the current time.
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    let mut out = Vec::with_capacity(n);
    let mut ctr: u64 = 0;
    while out.len() < n {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(ctr ^ nanos);
        let v = h.finish();
        out.extend_from_slice(&v.to_le_bytes());
        ctr += 1;
    }
    out.truncate(n);
    out
}

pub(crate) fn generate_prime_with(
    bits: usize,
    rng: &mut dyn FnMut(usize) -> Vec<u8>,
) -> Result<BigUint> {
    if bits < 16 {
        return Err(RvError::invalid_argument("prime bit size too small"));
    }
    let bytes_len = bits.div_ceil(8);
    for _ in 0..20_000 {
        let mut buf = rng(bytes_len);
        if buf.len() < bytes_len {
            buf.resize(bytes_len, 0);
        }
        // set the top two bits and the low bit (odd, exact bit size)
        buf[0] |= 0xC0;
        let excess = bytes_len * 8 - bits;
        if excess > 0 {
            let mask = 0xFFu8 >> excess;
            buf[0] &= mask;
            buf[0] |= 1u8 << (7 - excess);
            buf[0] |= 1u8 << (6 - excess);
        }
        buf[bytes_len - 1] |= 1;
        let cand = BigUint::from_bytes_be(&buf);
        if cand.bit_len() != bits {
            continue;
        }
        if is_probable_prime(&cand) {
            return Ok(cand);
        }
    }
    Err(RvError::invalid_data("prime generation attempts exhausted"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaPublicKey {
    pub n: BigUint,
    pub e: BigUint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaPrivateKey {
    pub n: BigUint,
    pub e: BigUint,
    pub d: BigUint,
    pub p: BigUint,
    pub q: BigUint,
    pub dp: BigUint,
    pub dq: BigUint,
    pub qinv: BigUint,
}

impl RsaPrivateKey {
    pub fn public(&self) -> RsaPublicKey {
        RsaPublicKey {
            n: self.n.clone(),
            e: self.e.clone(),
        }
    }
    pub fn modulus_bytes(&self) -> usize {
        self.n.bit_len().div_ceil(8)
    }
}

impl RsaPublicKey {
    pub fn modulus_bytes(&self) -> usize {
        self.n.bit_len().div_ceil(8)
    }
}

pub fn generate_keypair(bits: usize) -> Result<RsaPrivateKey> {
    generate_keypair_with(bits, &mut |n| random_bytes(n))
}

fn generate_keypair_with(
    bits: usize,
    rng: &mut dyn FnMut(usize) -> Vec<u8>,
) -> Result<RsaPrivateKey> {
    if !(512..=4096).contains(&bits) || !bits.is_multiple_of(16) {
        return Err(RvError::invalid_argument(format!(
            "RSA key size {bits} must be a multiple of 16 within 512..=4096"
        )));
    }
    let e = BigUint::from_u32(65537);
    loop {
        let p = generate_prime_with(bits / 2, rng)?;
        let q = generate_prime_with(bits / 2, rng)?;
        if p == q {
            continue;
        }
        let n = p.mul(&q);
        if n.bit_len() != bits {
            continue;
        }
        let one = BigUint::one();
        let phi = p.sub(&one).mul(&q.sub(&one));
        if gcd(&e, &phi).cmp_abs(&one) != Ordering::Equal {
            continue;
        }
        let d = mod_inverse(&e, &phi)?;
        let dp = d.rem(&p.sub(&one))?;
        let dq = d.rem(&q.sub(&one))?;
        let qinv = mod_inverse(&q, &p)?;
        return Ok(RsaPrivateKey {
            n,
            e,
            d,
            p,
            q,
            dp,
            dq,
            qinv,
        });
    }
}

pub fn digest_info(alg_oid: &str, digest: &[u8]) -> Vec<u8> {
    let alg_id = asn1::sequence(
        &[
            asn1::oid_from_str(alg_oid).unwrap_or_default(),
            asn1::null(),
        ]
        .concat(),
    );
    asn1::sequence(&[alg_id, asn1::octet_string(digest)].concat())
}

pub const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
pub const OID_SHA512: &str = "2.16.840.1.101.3.4.2.3";
pub const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";

fn pkcs1_sign_digest_info(priv_key: &RsaPrivateKey, info: &[u8]) -> Result<Vec<u8>> {
    let k = priv_key.modulus_bytes();
    if k < info.len() + 11 {
        return Err(RvError::invalid_data(format!(
            "RSA key too small ({k} bytes) for DigestInfo of {} bytes",
            info.len()
        )));
    }
    let mut em = vec![0x00u8, 0x01u8];
    em.extend(vec![0xFFu8; k - info.len() - 3]);
    em.push(0x00);
    em.extend_from_slice(info);
    let m = BigUint::from_bytes_be(&em);
    let s = modpow(&m, &priv_key.d, &priv_key.n)?;
    s.to_bytes_be_padded(k)
}

pub fn sign_sha256(priv_key: &RsaPrivateKey, digest: &[u8; 32]) -> Result<Vec<u8>> {
    pkcs1_sign_digest_info(priv_key, &digest_info(OID_SHA256, digest))
}

pub fn sign_sha512(priv_key: &RsaPrivateKey, digest: &[u8; 64]) -> Result<Vec<u8>> {
    pkcs1_sign_digest_info(priv_key, &digest_info(OID_SHA512, digest))
}

pub fn verify_pkcs1_digest_info(
    pub_key: &RsaPublicKey,
    info: &[u8],
    signature: &[u8],
) -> Result<bool> {
    let k = pub_key.modulus_bytes();
    if signature.len() != k {
        return Ok(false);
    }
    if k < info.len() + 11 {
        return Ok(false);
    }
    let s = BigUint::from_bytes_be(signature);
    if s.cmp_abs(&pub_key.n) != Ordering::Less {
        return Ok(false);
    }
    let m = modpow(&s, &pub_key.e, &pub_key.n)?;
    let em = m.to_bytes_be_padded(k)?;
    let mut expected = vec![0x00u8, 0x01u8];
    expected.extend(vec![0xFFu8; k - info.len() - 3]);
    expected.push(0x00);
    expected.extend_from_slice(info);
    Ok(em == expected)
}

fn mgf1(seed: &[u8], len: usize, use_sha512: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut counter: u32 = 0;
    while out.len() < len {
        let mut data = Vec::with_capacity(seed.len() + 4);
        data.extend_from_slice(seed);
        data.extend_from_slice(&counter.to_be_bytes());
        if use_sha512 {
            out.extend_from_slice(&crate::signer::sha512::sha512(&data));
        } else {
            out.extend_from_slice(&crate::signer::sha256::sha256(&data));
        }
        counter += 1;
    }
    out.truncate(len);
    out
}

fn hash_for_pss(data: &[u8], use_sha512: bool) -> Vec<u8> {
    if use_sha512 {
        crate::signer::sha512::sha512(data).to_vec()
    } else {
        crate::signer::sha256::sha256(data).to_vec()
    }
}

/// RSASSA-PSS signing over a precomputed message digest.
/// Salt length follows the apksig defaults (digest size).
pub fn sign_pss(priv_key: &RsaPrivateKey, digest: &[u8], use_sha512: bool) -> Result<Vec<u8>> {
    let hlen = digest.len();
    let salt_len = hlen;
    let mod_bits = priv_key.n.bit_len();
    let em_bits = mod_bits - 1;
    let em_len = em_bits.div_ceil(8);
    let k = priv_key.modulus_bytes();
    if em_len < hlen + salt_len + 2 {
        return Err(RvError::invalid_data("RSA key too small for PSS encoding"));
    }
    let salt = random_bytes(salt_len);
    let mut m_prime = Vec::with_capacity(8 + hlen + salt_len);
    m_prime.extend_from_slice(&[0u8; 8]);
    m_prime.extend_from_slice(digest);
    m_prime.extend_from_slice(&salt);
    let h = hash_for_pss(&m_prime, use_sha512);
    let mut db = vec![0u8; em_len - hlen - salt_len - 2];
    db.push(0x01);
    db.extend_from_slice(&salt);
    let db_mask = mgf1(&h, db.len(), use_sha512);
    let mut masked_db: Vec<u8> = db.iter().zip(db_mask.iter()).map(|(a, b)| a ^ b).collect();
    // clear the top bits beyond emBits in the first byte
    let top_bits = 8 * em_len - em_bits;
    if top_bits > 0 {
        masked_db[0] &= 0xFFu8 >> top_bits;
    }
    let mut em = masked_db;
    em.extend_from_slice(&h);
    em.push(0xBC);
    let m = BigUint::from_bytes_be(&em);
    let s = modpow(&m, &priv_key.d, &priv_key.n)?;
    s.to_bytes_be_padded(k)
}

/// RSASSA-PSS verification over a precomputed message digest.
/// The salt length is recovered from the encoding (any length).
pub fn verify_pss(
    pub_key: &RsaPublicKey,
    digest: &[u8],
    signature: &[u8],
    use_sha512: bool,
) -> Result<bool> {
    let mod_bits = pub_key.n.bit_len();
    let em_bits = mod_bits - 1;
    let em_len = em_bits.div_ceil(8);
    if signature.len() != pub_key.modulus_bytes() || em_len < digest.len() + 2 {
        return Ok(false);
    }
    let s = BigUint::from_bytes_be(signature);
    if s.cmp_abs(&pub_key.n) != Ordering::Less {
        return Ok(false);
    }
    let m = modpow(&s, &pub_key.e, &pub_key.n)?;
    let em = m.to_bytes_be_padded(em_len)?;
    let hlen = digest.len();
    if em[em.len() - 1] != 0xBC {
        return Ok(false);
    }
    let db_len = em_len - hlen - 1;
    let (masked_db, h) = em.split_at(db_len);
    let h = &h[..hlen];
    let top_bits = 8 * em_len - em_bits;
    if top_bits > 0 && masked_db[0] >> (8 - top_bits) != 0 {
        return Ok(false);
    }
    let mask = mgf1(h, db_len, use_sha512);
    let mut db: Vec<u8> = masked_db
        .iter()
        .zip(mask.iter())
        .map(|(a, b)| a ^ b)
        .collect();
    if top_bits > 0 {
        db[0] &= 0xFFu8 >> top_bits;
    }
    // DB = PS(0x00...) || 0x01 || salt
    let mut i = 0usize;
    while i < db.len() && db[i] == 0 {
        i += 1;
    }
    if i >= db.len() || db[i] != 0x01 {
        return Ok(false);
    }
    let salt = &db[i + 1..];
    let mut m_prime = Vec::with_capacity(8 + hlen + salt.len());
    m_prime.extend_from_slice(&[0u8; 8]);
    m_prime.extend_from_slice(digest);
    m_prime.extend_from_slice(salt);
    Ok(hash_for_pss(&m_prime, use_sha512).as_slice() == h)
}

pub fn verify_sha256(pub_key: &RsaPublicKey, digest: &[u8; 32], sig: &[u8]) -> Result<bool> {
    verify_pkcs1_digest_info(pub_key, &digest_info(OID_SHA256, digest), sig)
}

pub fn verify_sha512(pub_key: &RsaPublicKey, digest: &[u8; 64], sig: &[u8]) -> Result<bool> {
    verify_pkcs1_digest_info(pub_key, &digest_info(OID_SHA512, digest), sig)
}

// ------------------------------------------------------------ DER key codecs

fn bigint_der(v: &BigUint) -> Vec<u8> {
    asn1::integer_from_bytes_be(&v.to_bytes_be())
}

pub fn encode_pkcs1_private_key(k: &RsaPrivateKey) -> Vec<u8> {
    let content = [
        asn1::integer_u64(0),
        bigint_der(&k.n),
        bigint_der(&k.e),
        bigint_der(&k.d),
        bigint_der(&k.p),
        bigint_der(&k.q),
        bigint_der(&k.dp),
        bigint_der(&k.dq),
        bigint_der(&k.qinv),
    ]
    .concat();
    asn1::sequence(&content)
}

pub fn encode_pkcs8_private_key(k: &RsaPrivateKey) -> Vec<u8> {
    let alg = asn1::sequence(
        &[
            asn1::oid_from_str(OID_RSA_ENCRYPTION).unwrap_or_default(),
            asn1::null(),
        ]
        .concat(),
    );
    let content = [
        asn1::integer_u64(0),
        alg,
        asn1::octet_string(&encode_pkcs1_private_key(k)),
    ]
    .concat();
    asn1::sequence(&content)
}

fn ints_from_sequence(node: &asn1::DerNode, what: &str) -> Result<Vec<BigUint>> {
    node.expect_tag(0x30, what)?;
    let mut out = Vec::new();
    for child in node.children()? {
        let bytes = child.as_unsigned_bytes()?;
        out.push(BigUint::from_bytes_be(&bytes));
    }
    Ok(out)
}

pub fn parse_pkcs1_private_key(der: &[u8]) -> Result<RsaPrivateKey> {
    let node = asn1::parse_one(der)?;
    let ints = ints_from_sequence(&node, "RSAPrivateKey SEQUENCE")?;
    if ints.len() < 9 {
        return Err(RvError::invalid_data(format!(
            "RSAPrivateKey has {} integers (need >= 9)",
            ints.len()
        )));
    }
    if !ints[0].is_zero() {
        return Err(RvError::unsupported(
            "multi-prime RSA private keys are not supported",
        ));
    }
    Ok(RsaPrivateKey {
        n: ints[1].clone(),
        e: ints[2].clone(),
        d: ints[3].clone(),
        p: ints[4].clone(),
        q: ints[5].clone(),
        dp: ints[6].clone(),
        dq: ints[7].clone(),
        qinv: ints[8].clone(),
    })
}

pub fn parse_pkcs8_private_key(der: &[u8]) -> Result<RsaPrivateKey> {
    let node = asn1::parse_one(der)?;
    node.expect_tag(0x30, "PrivateKeyInfo SEQUENCE")?;
    let kids = node.children()?;
    if kids.len() < 3 {
        return Err(RvError::invalid_data(
            "PrivateKeyInfo has fewer than 3 elements",
        ));
    }
    // kids[1] is AlgorithmIdentifier; verify OID if present
    let alg_kids = kids[1].children().unwrap_or_default();
    if let Some(oid_node) = alg_kids.first() {
        let oid = oid_node.as_oid_string().unwrap_or_default();
        if oid != OID_RSA_ENCRYPTION {
            return Err(RvError::unsupported(format!(
                "PKCS#8 algorithm OID {oid} is not rsaEncryption"
            )));
        }
    }
    kids[2].expect_tag(0x04, "OCTET STRING")?;
    parse_pkcs1_private_key(kids[2].content)
}

pub fn encode_spki(pub_key: &RsaPublicKey) -> Vec<u8> {
    let alg = asn1::sequence(
        &[
            asn1::oid_from_str(OID_RSA_ENCRYPTION).unwrap_or_default(),
            asn1::null(),
        ]
        .concat(),
    );
    let rsa_seq = asn1::sequence(&[bigint_der(&pub_key.n), bigint_der(&pub_key.e)].concat());
    asn1::sequence(&[alg, asn1::bit_string(&rsa_seq)].concat())
}

pub fn parse_spki(der: &[u8]) -> Result<RsaPublicKey> {
    let node = asn1::parse_one(der)?;
    node.expect_tag(0x30, "SubjectPublicKeyInfo SEQUENCE")?;
    let kids = node.children()?;
    if kids.len() < 2 {
        return Err(RvError::invalid_data("SPKI has fewer than 2 elements"));
    }
    let bitstr = &kids[1];
    bitstr.expect_tag(0x03, "BIT STRING")?;
    if bitstr.content.first() != Some(&0) {
        return Err(RvError::invalid_data(
            "SPKI BIT STRING has non-zero unused-bits count",
        ));
    }
    let inner = asn1::parse_one(&bitstr.content[1..])?;
    let ints = ints_from_sequence(&inner, "RSAPublicKey SEQUENCE")?;
    if ints.len() < 2 {
        return Err(RvError::invalid_data(
            "RSAPublicKey needs modulus and exponent",
        ));
    }
    Ok(RsaPublicKey {
        n: ints[0].clone(),
        e: ints[1].clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from_hex(s: &str) -> BigUint {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        let mut bytes = Vec::new();
        let b = clean.as_bytes();
        let mut i = 0;
        if b.len() % 2 == 1 {
            bytes.push((b[0] as char).to_digit(16).unwrap() as u8);
            i = 1;
        }
        while i < b.len() {
            let hi = (b[i] as char).to_digit(16).unwrap();
            let lo = (b[i + 1] as char).to_digit(16).unwrap();
            bytes.push(((hi << 4) | lo) as u8);
            i += 2;
        }
        BigUint::from_bytes_be(&bytes)
    }

    #[test]
    fn arithmetic_small() {
        let a = BigUint::from_u64(123456789);
        let b = BigUint::from_u64(98765);
        assert_eq!(a.mul(&b).to_u64(), Some(123456789u64 * 98765));
        assert_eq!(a.add(&b).to_u64(), Some(123456789 + 98765));
        assert_eq!(a.sub(&b).to_u64(), Some(123456789 - 98765));
        assert_eq!(BigUint::from_bytes_be(&[0x01, 0x00]).to_u64(), Some(256));
        assert_eq!(BigUint::from_u64(0).to_bytes_be(), vec![0]);
    }

    #[test]
    fn divmod_vectors() {
        // (a, b, q, r) computed with Python integers (independent).
        let cases: [(&str, &str, &str, &str); 3] = [
            (
                "8000000000000000000000000000000000000000000000000000000000003039",
                "100000000000000000000000000001a85",
                "7ffffffffffffffffffffffffffff2bd",
                "800000000000000000000000015fe208",
            ),
            (
                "19322fed157cf9c6b16e2d5cabeb959208f0ebd4950cddd9ce97b5bdf073eed1f149f542e935b87017346b4501eaf6141de9ea6670d3da1fc735df5ef7697fb9",
                "a5f58994953040e1e30c9ed0248fc9799a707e36d6004762a223c9f90c95ac96628c4381837",
                "26ddb9eed0d3b385dbdcd069776707fe41992334f2462aa0d002c",
                "7c8bec4b34c9c7f5caf45920e4c6e7182c30e0d7c261b4efa77ff69ddbf7b5f18617cfa5645",
            ),
            (
                "d283eb3a5fbd238ec9cf158de6e96d45cae8c077377925b396a1da2c9cfbba43b8e3c71f6bf08d62331057ca7d411fab9fb932d4f039772216ff82e389e3995ab35331ceaf2ed9dd87e355b26210b784baa1c6f1404b6eaf162a01dec28753f8221c4e003f9931ee3af27f802dc5fd3d9974d75b333824fe61790134676b1b69",
                "ad689cf88759f153b7785728f2655b19153d3a3f56bc09cb91215785d99773382dd301c8a91afa5c7623c4dd26fb984f366c5acdaeafb905dc8ac0bb635b4c41",
                "136c7a69008e0d23a359ffcf6ce14354b40f3fcfe00226d5519bc147e75a3d342442834fd1035c61617e7d22b2e560ff95df31fdce9c2665941b6298cb1f18501",
                "8be77403ead1dbfc6173d450c34648a57fc0419749143395c0135e521be9e89703ed7be95be57d1b63dc58955672d45fb2b21427b1d42f41c25820a2db410a28",
            ),
        ];
        for (a_hex, b_hex, q_hex, r_hex) in cases {
            let (q, r) = BigUint::divmod_checked(&from_hex(a_hex), &from_hex(b_hex)).unwrap();
            assert_eq!(q, from_hex(q_hex), "quotient");
            assert_eq!(r, from_hex(r_hex), "remainder");
        }
        // identity checks on the same values
        let a = from_hex(cases[2].0);
        let b = from_hex(cases[2].1);
        let (q, r) = BigUint::divmod_checked(&a, &b).unwrap();
        assert_eq!(q.mul(&b).add(&r), a);
        assert!(BigUint::divmod_checked(&a, &BigUint::zero()).is_err());
    }

    #[test]
    fn divmod_identity_pseudorandom() {
        // Deterministic LCG producing byte strings of varied lengths.
        let mut state: u64 = 0x1234_5678_9abc_def0;
        let mut next_byte = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u8
        };
        for trial in 0..300 {
            let alen = 1 + (next_byte() as usize % 80);
            let blen = 1 + (next_byte() as usize % 48);
            let a_bytes: Vec<u8> = (0..alen).map(|_| next_byte()).collect();
            let mut b_bytes: Vec<u8> = (0..blen).map(|_| next_byte()).collect();
            if b_bytes.iter().all(|b| *b == 0) {
                b_bytes[0] = 1;
            }
            let a = BigUint::from_bytes_be(&a_bytes);
            let b = BigUint::from_bytes_be(&b_bytes);
            if b.is_zero() {
                continue;
            }
            let (q, r) = BigUint::divmod_checked(&a, &b).unwrap();
            assert_eq!(
                q.mul(&b).add(&r),
                a,
                "trial {trial} alen={alen} blen={blen}"
            );
            assert!(
                r.cmp_abs(&b) == Ordering::Less,
                "trial {trial} remainder >= divisor"
            );
        }
    }

    #[test]
    fn modpow_vectors() {
        let v = modpow(
            &BigUint::from_u64(7),
            &BigUint::from_u64(12345),
            &BigUint::from_u64(1000000007),
        )
        .unwrap();
        assert_eq!(v.to_u64(), Some(709293446));
        // 2^512-1 modulus vector (computed with Python pow)
        let modulus2 = from_hex(&"ff".repeat(64));
        let got = modpow(&from_hex("deadbeef"), &from_hex("1234567"), &modulus2).unwrap();
        assert_eq!(
            got,
            from_hex("33b58eb18064dfed7f3cb63db1b64a0e31bbf4a7b12556b40b998b6b545450a9570441a2aff98e945062820456dd301f8ee1c46319c9bb484858da6a4139b91")
        );
    }

    #[test]
    fn mod_inverse_vectors() {
        // 17^-1 mod 3120 = 2753 (17*2753 = 15*3120+1)
        assert_eq!(
            mod_inverse(&BigUint::from_u64(17), &BigUint::from_u64(3120)).unwrap(),
            BigUint::from_u64(2753)
        );
        // 3^-1 mod 7 = 5
        assert_eq!(
            mod_inverse(&BigUint::from_u64(3), &BigUint::from_u64(7)).unwrap(),
            BigUint::from_u64(5)
        );
        // non-coprime -> error
        assert!(mod_inverse(&BigUint::from_u64(6), &BigUint::from_u64(10)).is_err());
        assert!(mod_inverse(&BigUint::from_u64(5), &BigUint::zero()).is_err());
        // large: inverse of 65537 modulo a 512-bit phi-like modulus
        let m = from_hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe");
        let inv = mod_inverse(&BigUint::from_u64(65537), &m).unwrap();
        assert_eq!(
            BigUint::from_u64(65537).mul(&inv).rem(&m).unwrap(),
            BigUint::one()
        );
    }

    #[test]
    fn primality() {
        for (n, prime) in [
            (2u64, true),
            (3, true),
            (4, false),
            (561, false),   // Carmichael
            (104729, true), // 10000th prime
            (104730, false),
            (1105, false),
        ] {
            assert_eq!(is_probable_prime(&BigUint::from_u64(n)), prime, "n={n}");
        }
        // 2^127 - 1 is prime (Mersenne)
        let mersenne = from_hex("7fffffffffffffffffffffffffffffff");
        assert!(is_probable_prime(&mersenne));
        assert!(!is_probable_prime(&BigUint::zero()));
        assert!(!is_probable_prime(&BigUint::one()));
    }

    #[test]
    fn keygen_sign_verify_roundtrip_512() {
        let key = generate_keypair(512).unwrap();
        assert_eq!(key.n.bit_len(), 512);
        // e*d must be 1 mod phi(n), and p/q must multiply to n.
        assert_eq!(key.p.mul(&key.q), key.n);
        let phi = key.p.sub(&BigUint::one()).mul(&key.q.sub(&BigUint::one()));
        assert_eq!(key.e.mul(&key.d).rem(&phi).unwrap(), BigUint::one());
        assert!(is_probable_prime(&key.p));
        assert!(is_probable_prime(&key.q));
        // n == p*q, e*d == 1 mod phi sanity via a tiny pow check
        let digest = crate::signer::sha256::sha256(b"test message");
        let sig = sign_sha256(&key, &digest).unwrap();
        assert_eq!(sig.len(), 64);
        assert!(verify_sha256(&key.public(), &digest, &sig).unwrap());
        let bad = crate::signer::sha256::sha256(b"other message");
        assert!(!verify_sha256(&key.public(), &bad, &sig).unwrap());
        let mut tampered = sig.clone();
        tampered[10] ^= 0x01;
        assert!(!verify_sha256(&key.public(), &digest, &tampered).unwrap());
        // DER round trips
        let pkcs8 = encode_pkcs8_private_key(&key);
        assert_eq!(parse_pkcs8_private_key(&pkcs8).unwrap(), key);
        let pkcs1 = encode_pkcs1_private_key(&key);
        assert_eq!(parse_pkcs1_private_key(&pkcs1).unwrap(), key);
        let spki = encode_spki(&key.public());
        assert_eq!(parse_spki(&spki).unwrap(), key.public());
    }

    #[test]
    fn pss_sign_verify_roundtrip() {
        let key = generate_keypair(1024).unwrap();
        let d256 = crate::signer::sha256::sha256(b"pss message");
        let sig = sign_pss(&key, &d256, false).unwrap();
        assert_eq!(sig.len(), 128);
        assert!(verify_pss(&key.public(), &d256, &sig, false).unwrap());
        assert!(!verify_pss(
            &key.public(),
            &crate::signer::sha256::sha256(b"other"),
            &sig,
            false
        )
        .unwrap());
        // SHA-512 PSS needs a larger modulus (1024-bit key too small)
        let d512 = crate::signer::sha512::sha512(b"pss message");
        assert!(sign_pss(&key, &d512, true).is_err());
        let big_key = generate_keypair(1536).unwrap();
        let sig512 = sign_pss(&big_key, &d512, true).unwrap();
        assert!(verify_pss(&big_key.public(), &d512, &sig512, true).unwrap());
        // PSS signature must not validate as PKCS1 and vice versa
        assert!(!verify_sha256(&key.public(), &d256, &sig).unwrap());
    }

    #[test]
    fn keygen_rejects_bad_sizes() {
        assert!(generate_keypair(511).is_err());
        assert!(generate_keypair(8192).is_err());
        assert!(generate_keypair(500).is_err());
    }
}
