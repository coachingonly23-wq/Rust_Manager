use crate::core::reader::Reader;
use crate::dex::header::DexHeader;
use crate::error::{Result, RvError};

/// Parse `type_ids`: each item is a `descriptor_idx` (string index).
/// Returns the descriptor strings in type-id order.
pub fn parse_types(data: &[u8], header: &DexHeader, strings: &[String]) -> Result<Vec<String>> {
    DexHeader::check_section(
        data.len(),
        header.type_ids_off,
        header.type_ids_size,
        4,
        "type_ids",
    )?;
    let r = Reader::new(data);
    let mut out = Vec::with_capacity(header.type_ids_size as usize);
    for i in 0..header.type_ids_size as usize {
        let off = header.type_ids_off as usize + i * 4;
        let desc_idx = r.u32_le_at(off)? as usize;
        match strings.get(desc_idx) {
            Some(s) => out.push(s.clone()),
            None => {
                return Err(RvError::invalid_data(format!(
                    "type_id {i} descriptor_idx {desc_idx} out of range ({} strings)",
                    strings.len()
                )))
            }
        }
    }
    Ok(out)
}

/// Parse a `type_list` at `off` (used for proto parameters and class
/// interfaces): `size: u32`, then `size` u16 type indices.
/// `off == 0` yields an empty list.
pub fn parse_type_list(data: &[u8], off: u32) -> Result<Vec<u16>> {
    if off == 0 {
        return Ok(Vec::new());
    }
    let r = Reader::new(data);
    let size = r.u32_le_at(off as usize)? as usize;
    // Guard against absurd sizes before allocating.
    let bytes_needed = size
        .checked_mul(2)
        .and_then(|s| s.checked_add(4))
        .ok_or_else(|| RvError::invalid_data("type_list size overflow"))?;
    if size > 1_000_000 {
        return Err(RvError::invalid_data(format!(
            "type_list size {size} is implausible"
        )));
    }
    if (off as usize) + bytes_needed > data.len() {
        return Err(RvError::truncated(
            off as usize,
            bytes_needed,
            data.len(),
            "type_list",
        ));
    }
    let mut out = Vec::with_capacity(size);
    for i in 0..size {
        out.push(r.u16_le_at(off as usize + 4 + i * 2)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_list_parsing() {
        // Prefix 4 bytes so the list sits at a non-zero offset (0 = none).
        let mut data = vec![0u8; 4];
        data.extend_from_slice(&3u32.to_le_bytes());
        data.extend_from_slice(&5u16.to_le_bytes());
        data.extend_from_slice(&7u16.to_le_bytes());
        data.extend_from_slice(&9u16.to_le_bytes());
        assert_eq!(parse_type_list(&data, 0).unwrap(), Vec::<u16>::new());
        assert_eq!(parse_type_list(&data, 4).unwrap(), vec![5, 7, 9]);
        // truncated variants
        assert!(parse_type_list(&data[..8], 4).is_err());
        assert!(parse_type_list(&data, 9999).is_err());
        // implausible size
        let mut bad = vec![0u8; 4];
        bad.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_type_list(&bad, 4).is_err());
    }
}
