use crate::axml::string_pool::{parse_string_pool, StringPool};
use crate::core::reader::Reader;
use crate::error::{Result, RvError};

pub const CHUNK_TABLE: u16 = 0x0002;
pub const CHUNK_PACKAGE: u16 = 0x0200;
pub const CHUNK_TYPE: u16 = 0x0201;
pub const CHUNK_TYPE_SPEC: u16 = 0x0202;
pub const NO_ENTRY: u32 = 0xFFFF_FFFF;
pub const ENTRY_FLAG_COMPLEX: u16 = 0x0001;

#[derive(Debug, Clone, PartialEq)]
pub struct ResValue {
    pub data_type: u8,
    pub data: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub enum EntryValue {
    Simple(ResValue),
    /// parent reference (name index/id) + (name_ref, value) map entries
    Complex {
        parent: u32,
        map: Vec<(u32, ResValue)>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResourceEntry {
    pub key_idx: u32,
    pub flags: u16,
    pub value: EntryValue,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TypeSpec {
    pub id: u8,
    /// Per-entry flags (one u32 per entry index).
    pub flags: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResourceType {
    pub id: u8,
    /// Raw ResTable_config bytes (config.size bytes from the file).
    pub config: Vec<u8>,
    /// entries[index] is None for NO_ENTRY holes.
    pub entries: Vec<Option<ResourceEntry>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Package {
    pub id: u32,
    pub name: String,
    pub type_id_offset: u32,
    pub type_strings: Vec<String>,
    pub type_strings_utf8: bool,
    pub key_strings: Vec<String>,
    pub key_strings_utf8: bool,
    pub type_specs: Vec<TypeSpec>,
    pub types: Vec<ResourceType>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResourcesTable {
    pub global_strings: Vec<String>,
    pub global_utf8: bool,
    pub packages: Vec<Package>,
}

fn read_res_value(data: &[u8], off: usize) -> Result<ResValue> {
    let r = Reader::new(data);
    let _size = r.u16_le_at(off)?;
    let data_type = if off + 7 < data.len() {
        data[off + 3]
    } else {
        0
    };
    if off + 8 > data.len() {
        return Err(RvError::truncated(off, 8, data.len(), "Res_value"));
    }
    let data_v = r.u32_le_at(off + 4)?;
    Ok(ResValue {
        data_type,
        data: data_v,
    })
}

fn read_string_pool_at(data: &[u8], off: usize) -> Result<(Vec<String>, bool)> {
    let pool = parse_string_pool(data, off)?;
    Ok((pool.strings, pool.utf8))
}

/// Decode a UTF-16LE fixed-size name field (128 code units).
fn decode_fixed_name(data: &[u8], off: usize, units: usize) -> Result<String> {
    let end = off + units * 2;
    if end > data.len() {
        return Err(RvError::truncated(
            off,
            units * 2,
            data.len(),
            "package name",
        ));
    }
    let vals: Vec<u16> = data[off..end]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    let stop = vals.iter().position(|u| *u == 0).unwrap_or(vals.len());
    Ok(String::from_utf16_lossy(&vals[..stop]))
}

fn parse_package(data: &[u8], off: usize, size: usize) -> Result<Package> {
    let r = Reader::new(data);
    let header_size = r.u16_le_at(off + 2)? as usize;
    let id = r.u32_le_at(off + 8)?;
    let name = decode_fixed_name(data, off + 12, 128)?;
    let after_name = off + 12 + 256;
    let type_strings_off = r.u32_le_at(after_name)? as usize;
    let key_strings_off = r.u32_le_at(after_name + 8)? as usize;
    let type_id_offset = if header_size >= 288 {
        r.u32_le_at(after_name + 16).unwrap_or(0)
    } else {
        0
    };
    let pkg_end = off + size;
    let (type_strings, type_strings_utf8) = if type_strings_off == 0 {
        (Vec::new(), false)
    } else {
        read_string_pool_at(data, off + type_strings_off)?
    };
    let (key_strings, key_strings_utf8) = if key_strings_off == 0 {
        (Vec::new(), false)
    } else {
        read_string_pool_at(data, off + key_strings_off)?
    };

    let mut type_specs: Vec<TypeSpec> = Vec::new();
    let mut types: Vec<ResourceType> = Vec::new();
    let mut pos = off + header_size;
    while pos + 8 <= pkg_end {
        let ctype = r.u16_le_at(pos)?;
        let csize = r.u32_le_at(pos + 4)? as usize;
        if csize < 8 || pos + csize > pkg_end {
            return Err(RvError::invalid_data(format!(
                "resource package chunk at {pos} has invalid size {csize}"
            )));
        }
        match ctype {
            0x0001 => {
                // string pools already read via header offsets
            }
            CHUNK_TYPE_SPEC => {
                if csize < 16 {
                    return Err(RvError::invalid_data("ResTable_typeSpec chunk too small"));
                }
                let id_byte = data[pos + 8];
                let entry_count = r.u32_le_at(pos + 12)? as usize;
                let need = 16usize.saturating_add(entry_count.saturating_mul(4));
                if need > csize {
                    return Err(RvError::invalid_data(format!(
                        "typeSpec {} entry flags exceed chunk (need {need}, size {csize})",
                        id_byte
                    )));
                }
                let mut flags = Vec::with_capacity(entry_count.min(65536));
                for i in 0..entry_count {
                    flags.push(r.u32_le_at(pos + 16 + i * 4)?);
                }
                type_specs.push(TypeSpec { id: id_byte, flags });
            }
            CHUNK_TYPE => {
                let rt = parse_type_chunk(data, pos, csize)?;
                types.push(rt);
            }
            _ => {
                // unknown package sub-chunk: skip
            }
        }
        pos += csize;
    }
    Ok(Package {
        id,
        name,
        type_id_offset,
        type_strings,
        type_strings_utf8,
        key_strings,
        key_strings_utf8,
        type_specs,
        types,
    })
}

fn parse_type_chunk(data: &[u8], pos: usize, csize: usize) -> Result<ResourceType> {
    let r = Reader::new(data);
    let id_byte = data[pos + 8];
    let entry_count = r.u32_le_at(pos + 12)? as usize;
    let entries_start = r.u32_le_at(pos + 16)? as usize;
    let config_size = r.u32_le_at(pos + 20)? as usize;
    if config_size < 4 || 20 + config_size > csize {
        return Err(RvError::invalid_data(format!(
            "resource type {} config size {config_size} invalid for chunk size {csize}",
            id_byte
        )));
    }
    if entry_count > 1_000_000 {
        return Err(RvError::invalid_data(format!(
            "resource type {} entry count {entry_count} implausible",
            id_byte
        )));
    }
    let offsets_base = pos + 20 + config_size;
    if offsets_base + entry_count * 4 > pos + csize {
        return Err(RvError::invalid_data(format!(
            "resource type {} offsets exceed chunk",
            id_byte
        )));
    }
    let config = data[pos + 20..pos + 20 + config_size].to_vec();
    let entries_base = pos + entries_start;
    let chunk_end = pos + csize;
    if entries_start > csize {
        return Err(RvError::invalid_data(format!(
            "resource type {} entriesStart {entries_start} beyond chunk",
            id_byte
        )));
    }
    let mut entries: Vec<Option<ResourceEntry>> = Vec::with_capacity(entry_count.min(65536));
    for i in 0..entry_count {
        let off_val = r.u32_le_at(offsets_base + i * 4)?;
        if off_val == NO_ENTRY {
            entries.push(None);
            continue;
        }
        let eoff = entries_base + off_val as usize;
        if eoff + 8 > chunk_end {
            return Err(RvError::truncated(eoff, 8, chunk_end, "ResTable_entry"));
        }
        let _entry_size = r.u16_le_at(eoff)?;
        let flags = r.u16_le_at(eoff + 2)?;
        let key_idx = r.u32_le_at(eoff + 4)?;
        let value = if flags & ENTRY_FLAG_COMPLEX != 0 {
            if eoff + 16 > chunk_end {
                return Err(RvError::truncated(eoff, 16, chunk_end, "ResTable_map"));
            }
            let parent = r.u32_le_at(eoff + 8)?;
            let count = r.u32_le_at(eoff + 12)? as usize;
            if count > 4096 || eoff + 16 + count * 12 > chunk_end {
                return Err(RvError::invalid_data(format!(
                    "ResTable_map count {count} exceeds chunk"
                )));
            }
            let mut map = Vec::with_capacity(count);
            for k in 0..count {
                let moff = eoff + 16 + k * 12;
                let m_name = r.u32_le_at(moff)?;
                let m_value = read_res_value(data, moff + 4)?;
                map.push((m_name, m_value));
            }
            EntryValue::Complex { parent, map }
        } else {
            EntryValue::Simple(read_res_value(data, eoff + 8)?)
        };
        entries.push(Some(ResourceEntry {
            key_idx,
            flags,
            value,
        }));
    }
    Ok(ResourceType {
        id: id_byte,
        config,
        entries,
    })
}

/// Parse a binary resources.arsc file.
pub fn parse(data: &[u8]) -> Result<ResourcesTable> {
    let r = Reader::new(data);
    let typ = r.u16_le_at(0)?;
    if typ != CHUNK_TABLE {
        return Err(RvError::invalid_data(format!(
            "not a resources.arsc: chunk type 0x{typ:04x} != 0x0002"
        )));
    }
    let header_size = r.u16_le_at(2)? as usize;
    let file_size = r.u32_le_at(4)? as usize;
    if file_size > data.len() {
        return Err(RvError::truncated(
            0,
            file_size,
            data.len(),
            "resources.arsc",
        ));
    }
    let end = file_size.min(data.len());
    let package_count = r.u32_le_at(8)? as usize;

    let mut pos = header_size;
    let mut global: Option<(Vec<String>, bool)> = None;
    let mut packages: Vec<Package> = Vec::new();
    while pos + 8 <= end {
        let ctype = r.u16_le_at(pos)?;
        let csize = r.u32_le_at(pos + 4)? as usize;
        if csize < 8 || pos + csize > end {
            return Err(RvError::invalid_data(format!(
                "resources chunk at {pos} has invalid size {csize}"
            )));
        }
        match ctype {
            0x0001 => {
                if global.is_none() {
                    let pool: StringPool = parse_string_pool(data, pos)?;
                    global = Some((pool.strings, pool.utf8));
                }
            }
            CHUNK_PACKAGE => {
                packages.push(parse_package(data, pos, csize)?);
            }
            _ => {}
        }
        pos += csize;
    }
    if packages.len() != package_count {
        // Tolerate: some files have packageCount differing from the
        // chunks actually present after trimming; but inconsistent
        // counts indicate truncation we should surface.
        if packages.len() < package_count {
            return Err(RvError::invalid_data(format!(
                "resources.arsc header declares {package_count} packages, found {}",
                packages.len()
            )));
        }
    }
    let (global_strings, global_utf8) = global.unwrap_or_default();
    Ok(ResourcesTable {
        global_strings,
        global_utf8,
        packages,
    })
}

/// Parse a string pool chunk into a plain StringPool (helper re-export).
pub fn parse_pool(data: &[u8], off: usize) -> Result<StringPool> {
    parse_string_pool(data, off)
}

impl ResourcesTable {
    pub fn summary(&self) -> String {
        let mut total_entries = 0usize;
        for p in &self.packages {
            for t in &p.types {
                total_entries += t.entries.iter().filter(|e| e.is_some()).count();
            }
        }
        format!(
            "{} global strings, {} package(s), {} total entries",
            self.global_strings.len(),
            self.packages.len(),
            total_entries
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::axml::string_pool::encode_string_pool;
    use crate::core::writer::Writer;

    /// Hand-build a minimal arsc: global pool ["hello"], one package
    /// id 0x7f "com.example", type "string" with one entry key "app_name" = "hello".
    fn sample_arsc() -> Vec<u8> {
        fn chunk_header(w: &mut Writer, typ: u16, header: u16, size: u32) {
            w.u16_le(typ);
            w.u16_le(header);
            w.u32_le(size);
        }
        let global = encode_string_pool(&["hello".to_string()], false).unwrap();
        let type_strings = encode_string_pool(&["string".to_string()], false).unwrap();
        let key_strings = encode_string_pool(&["app_name".to_string()], false).unwrap();
        // typeSpec chunk: id=1 entryCount=1 flags=[0]
        let mut spec = Writer::new();
        chunk_header(&mut spec, 0x0202, 16, 20);
        spec.u8(1);
        spec.bytes(&[0, 0, 0]);
        spec.u32_le(1);
        spec.u32_le(0);
        // type chunk: id=1 entryCount=1 config 8 bytes, one simple string entry
        let mut entry = Writer::new();
        entry.u16_le(8);
        entry.u16_le(0);
        entry.u32_le(0); // key idx 0
        entry.u16_le(8);
        entry.u8(0);
        entry.u8(0x03);
        entry.u32_le(0); // string "hello" global idx 0
        let config_size = 8u32;
        let entries_start = 20 + config_size + 4;
        let mut type_chunk = Writer::new();
        chunk_header(
            &mut type_chunk,
            0x0201,
            (20 + config_size) as u16,
            entries_start + entry.len() as u32,
        );
        type_chunk.u8(1);
        type_chunk.bytes(&[0, 0, 0]);
        type_chunk.u32_le(1);
        type_chunk.u32_le(entries_start);
        type_chunk.u32_le(config_size);
        type_chunk.u32_le(0x1234);
        type_chunk.u32_le(0); // offset of entry 0 = 0
        type_chunk.bytes(entry.as_slice());
        // package chunk
        let header_size = 288u32;
        let type_off = header_size;
        let key_off = type_off + type_strings.len() as u32;
        let body_len =
            (key_off + key_strings.len() as u32 + spec.len() as u32 + type_chunk.len() as u32)
                - header_size;
        let mut pkg = Writer::new();
        chunk_header(&mut pkg, 0x0200, header_size as u16, header_size + body_len);
        pkg.u32_le(0x7F);
        for u in "com.example".encode_utf16() {
            pkg.u16_le(u);
        }
        pkg.repeat(0, (128 - "com.example".encode_utf16().count()) * 2);
        pkg.u32_le(type_off);
        pkg.u32_le(0);
        pkg.u32_le(key_off);
        pkg.u32_le(0);
        pkg.u32_le(0); // typeIdOffset
        assert_eq!(pkg.len() as u32, header_size);
        pkg.bytes(&type_strings);
        pkg.bytes(&key_strings);
        pkg.bytes(spec.as_slice());
        pkg.bytes(type_chunk.as_slice());
        let pkg_bytes = pkg.into_vec();
        let mut file = Writer::new();
        chunk_header(
            &mut file,
            0x0002,
            12,
            12 + global.len() as u32 + pkg_bytes.len() as u32,
        );
        file.u32_le(1);
        file.bytes(&global);
        file.bytes(&pkg_bytes);
        file.into_vec()
    }

    #[test]
    fn parse_sample() {
        let table = parse(&sample_arsc()).unwrap();
        assert_eq!(table.global_strings, vec!["hello".to_string()]);
        assert_eq!(table.packages.len(), 1);
        let pkg = &table.packages[0];
        assert_eq!(pkg.id, 0x7F);
        assert_eq!(pkg.name, "com.example");
        assert_eq!(pkg.type_strings, vec!["string".to_string()]);
        assert_eq!(pkg.key_strings, vec!["app_name".to_string()]);
        assert_eq!(pkg.types.len(), 1);
        let e = pkg.types[0].entries[0].as_ref().unwrap();
        assert_eq!(e.key_idx, 0);
        match &e.value {
            EntryValue::Simple(v) => {
                assert_eq!(v.data_type, 0x03);
                assert_eq!(v.data, 0);
            }
            other => panic!("expected simple, got {other:?}"),
        }
    }

    #[test]
    fn malformed_arsc_errors() {
        assert!(parse(b"").is_err());
        assert!(parse(b"not arsc at all......").is_err());
        let good = sample_arsc();
        for cut in 0..good.len() {
            let _ = parse(&good[..cut]);
        }
        assert!(parse(&good).is_ok());
    }
}
