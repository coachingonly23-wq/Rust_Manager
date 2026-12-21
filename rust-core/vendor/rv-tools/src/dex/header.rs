use crate::core::reader::Reader;
use crate::error::{Result, RvError};

pub const HEADER_SIZE: usize = 0x70;
pub const ENDIAN_TAG: u32 = 0x1234_5678;

/// Parsed DEX file header (`header_item`, 0x70 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexHeader {
    pub version: String,
    pub checksum: u32,
    pub signature: [u8; 20],
    pub file_size: u32,
    pub header_size: u32,
    pub endian_tag: u32,
    pub link_size: u32,
    pub link_off: u32,
    pub map_off: u32,
    pub string_ids_size: u32,
    pub string_ids_off: u32,
    pub type_ids_size: u32,
    pub type_ids_off: u32,
    pub proto_ids_size: u32,
    pub proto_ids_off: u32,
    pub field_ids_size: u32,
    pub field_ids_off: u32,
    pub method_ids_size: u32,
    pub method_ids_off: u32,
    pub class_defs_size: u32,
    pub class_defs_off: u32,
    pub data_size: u32,
    pub data_off: u32,
}

impl DexHeader {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < HEADER_SIZE {
            return Err(RvError::truncated(
                0,
                HEADER_SIZE,
                data.len(),
                "dex header_item (0x70 bytes)",
            ));
        }
        if &data[0..4] != b"dex\n" || data[7] != 0 {
            return Err(RvError::invalid_data(
                "bad DEX magic (expected dex\\nNNN\\0)",
            ));
        }
        let ver = &data[4..7];
        if !ver.iter().all(|b| b.is_ascii_digit()) {
            return Err(RvError::invalid_data(
                "DEX version bytes 4..7 are not ASCII digits",
            ));
        }
        let version = String::from_utf8_lossy(ver).into_owned();
        let mut r = Reader::at(data, 8)?;
        let checksum = r.u32_le()?;
        let mut signature = [0u8; 20];
        signature.copy_from_slice(r.bytes(20)?);
        let file_size = r.u32_le()?;
        let header_size = r.u32_le()?;
        let endian_tag = r.u32_le()?;
        let link_size = r.u32_le()?;
        let link_off = r.u32_le()?;
        let map_off = r.u32_le()?;
        let string_ids_size = r.u32_le()?;
        let string_ids_off = r.u32_le()?;
        let type_ids_size = r.u32_le()?;
        let type_ids_off = r.u32_le()?;
        let proto_ids_size = r.u32_le()?;
        let proto_ids_off = r.u32_le()?;
        let field_ids_size = r.u32_le()?;
        let field_ids_off = r.u32_le()?;
        let method_ids_size = r.u32_le()?;
        let method_ids_off = r.u32_le()?;
        let class_defs_size = r.u32_le()?;
        let class_defs_off = r.u32_le()?;
        let data_size = r.u32_le()?;
        let data_off = r.u32_le()?;
        if header_size != HEADER_SIZE as u32 && header_size != 0x78 {
            return Err(RvError::invalid_data(format!(
                "dex header_size is {header_size:#x}, expected 0x70 (or 0x78 for version 041)"
            )));
        }
        if (header_size as usize) > data.len() {
            return Err(RvError::truncated(
                0,
                header_size as usize,
                data.len(),
                "dex header_item (declared header_size)",
            ));
        }
        if endian_tag != ENDIAN_TAG {
            return Err(RvError::invalid_data(format!(
                "dex endian_tag is {endian_tag:#x}, expected 0x12345678 (reverse-endian DEX is unsupported)"
            )));
        }
        Ok(DexHeader {
            version,
            checksum,
            signature,
            file_size,
            header_size,
            endian_tag,
            link_size,
            link_off,
            map_off,
            string_ids_size,
            string_ids_off,
            type_ids_size,
            type_ids_off,
            proto_ids_size,
            proto_ids_off,
            field_ids_size,
            field_ids_off,
            method_ids_size,
            method_ids_off,
            class_defs_size,
            class_defs_off,
            data_size,
            data_off,
        })
    }

    /// Verify a (section offset, count, item size) triple fits in the file.
    pub fn check_section(
        data_len: usize,
        off: u32,
        count: u32,
        item_size: usize,
        what: &str,
    ) -> Result<()> {
        if count == 0 {
            return Ok(());
        }
        let bytes = (count as usize)
            .checked_mul(item_size)
            .ok_or_else(|| RvError::invalid_data(format!("{what}: size overflow")))?;
        let end = (off as usize)
            .checked_add(bytes)
            .ok_or_else(|| RvError::invalid_data(format!("{what}: offset overflow")))?;
        if end > data_len {
            return Err(RvError::truncated(off as usize, bytes, data_len, what));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::writer::Writer;

    fn header_bytes() -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(b"dex\n039\0");
        w.u32_le(0xAABBCCDD);
        w.bytes(&[7u8; 20]);
        w.u32_le(0x70);
        w.u32_le(0x70);
        w.u32_le(ENDIAN_TAG);
        for _ in 0..17 {
            w.u32_le(0);
        }
        w.into_vec()
    }

    #[test]
    fn parses_header() {
        let h = DexHeader::parse(&header_bytes()).unwrap();
        assert_eq!(h.version, "039");
        assert_eq!(h.checksum, 0xAABBCCDD);
        assert_eq!(h.file_size, 0x70);
        assert_eq!(h.signature, [7u8; 20]);
    }

    #[test]
    fn truncated_and_bad_headers_error() {
        assert!(DexHeader::parse(&[]).is_err());
        assert!(DexHeader::parse(b"dex\n039\0short").is_err());
        let mut bad = header_bytes();
        bad[3] = b'X';
        assert!(DexHeader::parse(&bad).is_err());
        let mut bad2 = header_bytes();
        bad2[4] = b'Z';
        assert!(DexHeader::parse(&bad2).is_err());
    }

    #[test]
    fn every_truncation_errors_or_parses_never_panics() {
        let full = header_bytes();
        for cut in 0..full.len() {
            let _ = DexHeader::parse(&full[..cut]);
        }
    }

    #[test]
    fn section_check_bounds() {
        assert!(DexHeader::check_section(100, 90, 3, 4, "x").is_err());
        assert!(DexHeader::check_section(100, 90, 2, 4, "x").is_ok());
        assert!(DexHeader::check_section(100, 0, 0, 4, "x").is_ok());
        assert!(DexHeader::check_section(100, u32::MAX, u32::MAX, 12, "x").is_err());
    }
}
