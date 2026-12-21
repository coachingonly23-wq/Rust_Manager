use crate::apk::archive::{deflate_stored, write_zip, ZipArchive, ZipWriteEntry};
use crate::error::{Result, RvError};

/// Realign a ZIP/APK so every entry's data starts at a multiple of
/// `alignment` bytes from the archive start (zipalign semantics).
/// Entries are recompressed with stored DEFLATE blocks when they were
/// deflated; decompressed contents are preserved exactly, so this
/// must be run *before* APK signing.
pub fn align_zip(data: &[u8], alignment: usize) -> Result<Vec<u8>> {
    if alignment == 0 {
        return Err(RvError::invalid_argument("alignment must be non-zero"));
    }
    let zip = ZipArchive::parse(data)?;
    let mut entries: Vec<ZipWriteEntry> = Vec::with_capacity(zip.entries().len());
    let mut offset: usize = 0;
    for e in zip.entries() {
        let content = zip.entry_data(e)?;
        let comp_len = match e.method {
            0 => content.len(),
            8 => deflate_stored(&content).len(),
            other => {
                return Err(RvError::unsupported(format!(
                    "cannot align entry '{}' with method {other}",
                    e.name
                )))
            }
        };
        let header_len = 30 + e.name.len();
        let rem = (offset + header_len) % alignment;
        let mut pad = if rem == 0 { 0 } else { alignment - rem };
        // Padding is carried as a valid extra subfield (id 0xFFFF), so
        // it needs at least 4 bytes; bump by one alignment quantum.
        if pad > 0 && pad < 4 {
            pad += alignment;
        }
        let mut local_extra: Vec<u8> = Vec::new();
        if pad > 0 {
            local_extra.extend_from_slice(&0xFFFFu16.to_le_bytes());
            local_extra.extend_from_slice(&((pad - 4) as u16).to_le_bytes());
            local_extra.resize(pad, 0);
        }
        offset += header_len + pad + comp_len;
        entries.push(ZipWriteEntry {
            name: e.name.clone(),
            data: content,
            method: e.method,
            local_extra,
        });
    }
    write_zip(&entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apk::archive::{write_zip, ZipWriteEntry};

    #[test]
    fn alignment_pads_offsets() {
        let entries = vec![
            ZipWriteEntry::stored("a.txt", b"x".to_vec()),
            ZipWriteEntry::deflated("bb.txt", b"hello hello hello".to_vec()),
            ZipWriteEntry::stored("ccc.bin", vec![9u8; 100]),
        ];
        let raw = write_zip(&entries).unwrap();
        let aligned = align_zip(&raw, 4).unwrap();
        let zip = ZipArchive::parse(&aligned).unwrap();
        assert_eq!(zip.entries().len(), 3);
        for e in zip.entries() {
            let off = zip.entry_data_offset(e).unwrap();
            assert_eq!(
                off % 4,
                0,
                "entry {} data offset {off} not 4-aligned",
                e.name
            );
        }
        assert_eq!(zip.read_entry("a.txt").unwrap(), b"x");
        assert_eq!(zip.read_entry("bb.txt").unwrap(), b"hello hello hello");
        assert_eq!(zip.read_entry("ccc.bin").unwrap(), vec![9u8; 100]);
        // 16-byte alignment also honoured
        let aligned16 = align_zip(&raw, 16).unwrap();
        let zip16 = ZipArchive::parse(&aligned16).unwrap();
        for e in zip16.entries() {
            assert_eq!(zip16.entry_data_offset(e).unwrap() % 16, 0, "{}", e.name);
        }
    }

    #[test]
    fn align_errors() {
        assert!(align_zip(b"not a zip........", 4).is_err());
        let raw = write_zip(&[ZipWriteEntry::stored("a", b"x".to_vec())]).unwrap();
        assert!(align_zip(&raw, 0).is_err());
    }
}
