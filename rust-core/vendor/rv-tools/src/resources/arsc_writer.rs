use crate::axml::string_pool::encode_string_pool;
use crate::core::writer::Writer;
use crate::error::{Result, RvError};
use crate::resources::arsc_reader::{
    EntryValue, Package, ResValue, ResourceEntry, ResourceType, ResourcesTable, TypeSpec,
    CHUNK_PACKAGE, CHUNK_TABLE, CHUNK_TYPE, CHUNK_TYPE_SPEC, NO_ENTRY,
};

fn write_res_value(w: &mut Writer, v: &ResValue) {
    w.u16_le(8);
    w.u8(0);
    w.u8(v.data_type);
    w.u32_le(v.data);
}

fn write_entry(w: &mut Writer, e: &ResourceEntry) -> Result<()> {
    match &e.value {
        EntryValue::Simple(v) => {
            w.u16_le(8);
            w.u16_le(e.flags);
            w.u32_le(e.key_idx);
            write_res_value(w, v);
        }
        EntryValue::Complex { parent, map } => {
            w.u16_le(8);
            w.u16_le(e.flags | 0x0001);
            w.u32_le(e.key_idx);
            w.u32_le(*parent);
            w.u32_le(map.len() as u32);
            for (name_ref, v) in map {
                w.u32_le(*name_ref);
                write_res_value(w, v);
            }
        }
    }
    Ok(())
}

fn encode_type_spec(spec: &TypeSpec) -> Vec<u8> {
    let mut w = Writer::new();
    let size = 16 + spec.flags.len() as u32 * 4;
    w.u16_le(CHUNK_TYPE_SPEC);
    w.u16_le(16);
    w.u32_le(size);
    w.u8(spec.id);
    w.bytes(&[0, 0, 0]);
    w.u32_le(spec.flags.len() as u32);
    for f in &spec.flags {
        w.u32_le(*f);
    }
    w.into_vec()
}

fn encode_type(t: &ResourceType) -> Result<Vec<u8>> {
    // Serialize entries first to know offsets.
    let mut entry_data = Writer::new();
    let mut offsets: Vec<u32> = Vec::with_capacity(t.entries.len());
    for e in &t.entries {
        match e {
            None => offsets.push(NO_ENTRY),
            Some(e) => {
                offsets.push(entry_data.len() as u32);
                write_entry(&mut entry_data, e)?;
            }
        }
    }
    let config_size = t.config.len() as u32;
    if config_size < 4 {
        return Err(RvError::invalid_data(format!(
            "resource type {} config is {} bytes (<4)",
            t.id, config_size
        )));
    }
    let mut entries_start = 20 + config_size + offsets.len() as u32 * 4;
    entries_start = (entries_start + 3) & !3;
    let header_size = 20 + config_size;
    let total = entries_start + entry_data.len() as u32;
    let mut w = Writer::new();
    w.u16_le(CHUNK_TYPE);
    w.u16_le(header_size as u16);
    w.u32_le(total);
    w.u8(t.id);
    w.bytes(&[0, 0, 0]);
    w.u32_le(t.entries.len() as u32);
    w.u32_le(entries_start);
    w.bytes(&t.config);
    for off in &offsets {
        w.u32_le(*off);
    }
    w.align(4, 0);
    debug_assert_eq!(w.len() as u32, entries_start);
    w.bytes(entry_data.as_slice());
    Ok(w.into_vec())
}

fn encode_package(pkg: &Package) -> Result<Vec<u8>> {
    let type_pool = encode_string_pool(&pkg.type_strings, pkg.type_strings_utf8)?;
    let key_pool = encode_string_pool(&pkg.key_strings, pkg.key_strings_utf8)?;
    let header_size = 288u32;
    let type_off = header_size;
    let key_off = type_off + type_pool.len() as u32;

    let mut specs_bytes: Vec<u8> = Vec::new();
    for s in &pkg.type_specs {
        specs_bytes.extend_from_slice(&encode_type_spec(s));
    }
    let mut types_bytes: Vec<u8> = Vec::new();
    for t in &pkg.types {
        types_bytes.extend_from_slice(&encode_type(t)?);
    }
    let total = header_size
        + type_pool.len() as u32
        + key_pool.len() as u32
        + specs_bytes.len() as u32
        + types_bytes.len() as u32;

    let mut w = Writer::new();
    w.u16_le(CHUNK_PACKAGE);
    w.u16_le(header_size as u16);
    w.u32_le(total);
    w.u32_le(pkg.id);
    let name_units: Vec<u16> = pkg.name.encode_utf16().collect();
    if name_units.len() > 128 {
        return Err(RvError::invalid_data(format!(
            "package name '{}' exceeds 127 UTF-16 units",
            pkg.name
        )));
    }
    for u in &name_units {
        w.u16_le(*u);
    }
    w.repeat(0, (128 - name_units.len()) * 2);
    w.u32_le(type_off);
    w.u32_le(0); // lastPublicType
    w.u32_le(key_off);
    w.u32_le(0); // lastPublicKey
    w.u32_le(pkg.type_id_offset);
    debug_assert_eq!(w.len() as u32, header_size);
    w.bytes(&type_pool);
    w.bytes(&key_pool);
    w.bytes(&specs_bytes);
    w.bytes(&types_bytes);
    Ok(w.into_vec())
}

/// Encode a parsed resources table back to binary arsc form.
/// Chunk order per package is canonicalized (type pool, key pool,
/// type specs, types); semantics are preserved exactly.
pub fn encode(table: &ResourcesTable) -> Result<Vec<u8>> {
    let global = encode_string_pool(&table.global_strings, table.global_utf8)?;
    let mut pkg_bytes: Vec<u8> = Vec::new();
    for p in &table.packages {
        pkg_bytes.extend_from_slice(&encode_package(p)?);
    }
    let total = 12 + global.len() as u32 + pkg_bytes.len() as u32;
    let mut w = Writer::new();
    w.u16_le(CHUNK_TABLE);
    w.u16_le(12);
    w.u32_le(total);
    w.u32_le(table.packages.len() as u32);
    w.bytes(&global);
    w.bytes(&pkg_bytes);
    Ok(w.into_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::arsc_reader::parse;

    #[test]
    fn writer_roundtrip_preserves_model() {
        // Build a table in code, encode, parse back, compare.
        let table = ResourcesTable {
            global_strings: vec!["hello".to_string(), "world".to_string()],
            global_utf8: false,
            packages: vec![Package {
                id: 0x7F,
                name: "com.example".to_string(),
                type_id_offset: 0,
                type_strings: vec!["string".to_string(), "integer".to_string()],
                type_strings_utf8: false,
                key_strings: vec!["app_name".to_string(), "count".to_string()],
                key_strings_utf8: false,
                type_specs: vec![TypeSpec {
                    id: 1,
                    flags: vec![0, 0],
                }],
                types: vec![ResourceType {
                    id: 1,
                    config: vec![8, 0, 0, 0, 0, 0, 0, 0],
                    entries: vec![
                        Some(ResourceEntry {
                            key_idx: 0,
                            flags: 0,
                            value: EntryValue::Simple(ResValue {
                                data_type: 0x03,
                                data: 1,
                            }),
                        }),
                        None,
                    ],
                }],
            }],
        };
        let bytes = encode(&table).unwrap();
        let back = parse(&bytes).unwrap();
        assert_eq!(back, table);
    }
}
