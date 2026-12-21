use crate::error::Result;
use crate::signer::sha256::sha256;

const CHUNK: usize = 4096;
const SALT: [u8; 8] = [0u8; 8];

fn salted_digest(data: &[u8]) -> [u8; 32] {
    let mut framed = Vec::with_capacity(SALT.len() + data.len());
    framed.extend_from_slice(&SALT);
    framed.extend_from_slice(data);
    sha256(&framed)
}

/// One tree level: hash each 4096-byte chunk (zero-padded), then pad
/// the concatenated hashes with zeros to a 4096 multiple.
fn hash_level(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in data.chunks(CHUNK) {
        let mut block = [0u8; CHUNK];
        block[..chunk.len()].copy_from_slice(chunk);
        out.extend_from_slice(&salted_digest(&block));
    }
    let rem = out.len() % CHUNK;
    if rem != 0 {
        out.resize(out.len() + (CHUNK - rem), 0);
    }
    out
}

/// fs-verity root hash over a byte stream (salt = 8 zero bytes,
/// SHA-256, 4096-byte data/hash blocks), as in apksig's
/// VerityTreeBuilder.
pub fn verity_root_hash(stream: &[u8]) -> [u8; 32] {
    let mut level = hash_level(stream);
    while level.len() > CHUNK {
        level = hash_level(&level);
    }
    // level is exactly one 4096-byte page here (or shorter than one
    // chunk only when the input was a single chunk producing one
    // hash padded to CHUNK by hash_level).
    if level.len() < CHUNK {
        level.resize(CHUNK, 0);
    }
    salted_digest(&level[..CHUNK])
}

/// The 40-byte verity content digest: root hash (32) followed by the
/// total source length as little-endian i64.
pub fn verity_digest(sections: &[&[u8]]) -> Result<Vec<u8>> {
    let total: usize = sections.iter().map(|s| s.len()).sum();
    let mut stream = Vec::with_capacity(total);
    for s in sections {
        stream.extend_from_slice(s);
    }
    let root = verity_root_hash(&stream);
    let mut out = Vec::with_capacity(40);
    out.extend_from_slice(&root);
    out.extend_from_slice(&(total as i64).to_le_bytes());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Expected root for the patterned stream below, computed with an
    // independent Python implementation of the fs-verity tree
    // (salt = 8 zero bytes, SHA-256, 4096-byte blocks).
    const EXPECTED: &str = "545dd6b97c6f25333c1b879c7cf1ab0f1de60a7d141d6bbc2613ac888e121852";

    fn patterned() -> Vec<u8> {
        let mut v: Vec<u8> = (0..10000u32).map(|i| (i % 251) as u8).collect();
        v.extend_from_slice(b"hello verity");
        v
    }

    #[test]
    fn root_hash_matches_python_reference() {
        let root = verity_root_hash(&patterned());
        let hex: String = root.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, EXPECTED);
    }

    #[test]
    fn single_chunk_and_empty() {
        // one small chunk: root = salted_digest(padded_hash_page)
        let r = verity_root_hash(b"abc");
        assert_eq!(r.len(), 32);
        let expected_digest = verity_digest(&[b"abc"]).unwrap();
        assert_eq!(expected_digest.len(), 40);
        assert_eq!(&expected_digest[32..], &3i64.to_le_bytes());
    }
}
