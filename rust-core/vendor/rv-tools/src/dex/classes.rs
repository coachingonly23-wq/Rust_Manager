use crate::core::reader::Reader;
use crate::dex::header::DexHeader;
use crate::dex::types::parse_type_list;
use crate::dex::values::EncodedValue;
use crate::dex::{parse_encoded_value_at, read_uleb128};
use crate::error::{Result, RvError};

pub const NO_INDEX: u32 = 0xFFFF_FFFF;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassDef {
    pub class_idx: u32,
    pub access_flags: u32,
    pub superclass_idx: Option<u32>,
    pub interfaces: Vec<u16>, // type indices (resolved lazily too)
    pub interfaces_off: u32,
    pub source_file_idx: Option<u32>,
    pub annotations_off: u32,
    pub class_data_off: u32,
    pub static_values_off: u32,
}

/// Parse `class_defs` (32 bytes each), resolving interfaces lists.
pub fn parse_class_defs(data: &[u8], header: &DexHeader) -> Result<Vec<ClassDef>> {
    DexHeader::check_section(
        data.len(),
        header.class_defs_off,
        header.class_defs_size,
        32,
        "class_defs",
    )?;
    let r = Reader::new(data);
    let mut out = Vec::with_capacity(header.class_defs_size as usize);
    for i in 0..header.class_defs_size as usize {
        let b = header.class_defs_off as usize + i * 32;
        let class_idx = r.u32_le_at(b)?;
        let access_flags = r.u32_le_at(b + 4)?;
        let superclass_raw = r.u32_le_at(b + 8)?;
        let interfaces_off = r.u32_le_at(b + 12)?;
        let source_raw = r.u32_le_at(b + 16)?;
        let annotations_off = r.u32_le_at(b + 20)?;
        let class_data_off = r.u32_le_at(b + 24)?;
        let static_values_off = r.u32_le_at(b + 28)?;
        let interfaces = parse_type_list(data, interfaces_off)?;
        out.push(ClassDef {
            class_idx,
            access_flags,
            superclass_idx: if superclass_raw == NO_INDEX {
                None
            } else {
                Some(superclass_raw)
            },
            interfaces,
            interfaces_off,
            source_file_idx: if source_raw == NO_INDEX {
                None
            } else {
                Some(source_raw)
            },
            annotations_off,
            class_data_off,
            static_values_off,
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedField {
    pub field_idx: u32,
    pub access_flags: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedMethod {
    pub method_idx: u32,
    pub access_flags: u32,
    pub code_off: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClassData {
    pub static_fields: Vec<EncodedField>,
    pub instance_fields: Vec<EncodedField>,
    pub direct_methods: Vec<EncodedMethod>,
    pub virtual_methods: Vec<EncodedMethod>,
}

fn read_encoded_fields(data: &[u8], pos: &mut usize, count: usize) -> Result<Vec<EncodedField>> {
    let mut idx: u32 = 0;
    let mut out = Vec::with_capacity(count.min(4096));
    for i in 0..count {
        let diff = read_uleb128(data, pos)? as u32;
        if i == 0 {
            idx = diff;
        } else {
            idx = idx
                .checked_add(diff)
                .ok_or_else(|| RvError::invalid_data("encoded_field index overflow"))?;
        }
        let access_flags = read_uleb128(data, pos)? as u32;
        out.push(EncodedField {
            field_idx: idx,
            access_flags,
        });
    }
    Ok(out)
}

fn read_encoded_methods(data: &[u8], pos: &mut usize, count: usize) -> Result<Vec<EncodedMethod>> {
    let mut idx: u32 = 0;
    let mut out = Vec::with_capacity(count.min(4096));
    for i in 0..count {
        let diff = read_uleb128(data, pos)? as u32;
        if i == 0 {
            idx = diff;
        } else {
            idx = idx
                .checked_add(diff)
                .ok_or_else(|| RvError::invalid_data("encoded_method index overflow"))?;
        }
        let access_flags = read_uleb128(data, pos)? as u32;
        let code_off = read_uleb128(data, pos)? as u32;
        out.push(EncodedMethod {
            method_idx: idx,
            access_flags,
            code_off,
        });
    }
    Ok(out)
}

/// Parse a `class_data_item` at `off` (`0` -> empty class data).
pub fn parse_class_data(data: &[u8], off: u32) -> Result<ClassData> {
    if off == 0 {
        return Ok(ClassData::default());
    }
    let mut pos = off as usize;
    if pos >= data.len() {
        return Err(RvError::truncated(pos, 1, data.len(), "class_data_item"));
    }
    let static_fields_size = read_uleb128(data, &mut pos)? as usize;
    let instance_fields_size = read_uleb128(data, &mut pos)? as usize;
    let direct_methods_size = read_uleb128(data, &mut pos)? as usize;
    let virtual_methods_size = read_uleb128(data, &mut pos)? as usize;
    for sz in [
        static_fields_size,
        instance_fields_size,
        direct_methods_size,
        virtual_methods_size,
    ] {
        if sz > data.len() {
            return Err(RvError::invalid_data(format!(
                "class_data section count {sz} exceeds remaining input"
            )));
        }
    }
    let static_fields = read_encoded_fields(data, &mut pos, static_fields_size)?;
    let instance_fields = read_encoded_fields(data, &mut pos, instance_fields_size)?;
    let direct_methods = read_encoded_methods(data, &mut pos, direct_methods_size)?;
    let virtual_methods = read_encoded_methods(data, &mut pos, virtual_methods_size)?;
    Ok(ClassData {
        static_fields,
        instance_fields,
        direct_methods,
        virtual_methods,
    })
}

/// Parse an `encoded_array_item` at `off` (static field initializers).
/// Returns the values; `off == 0` -> empty.
pub fn parse_static_values(data: &[u8], off: u32) -> Result<Vec<EncodedValue>> {
    if off == 0 {
        return Ok(Vec::new());
    }
    let mut pos = off as usize;
    if pos >= data.len() {
        return Err(RvError::truncated(pos, 1, data.len(), "encoded_array_item"));
    }
    let size = read_uleb128(data, &mut pos)? as usize;
    if size > data.len() {
        return Err(RvError::invalid_data(
            "encoded_array_item size exceeds remaining input",
        ));
    }
    let mut out = Vec::with_capacity(size.min(4096));
    for _ in 0..size {
        out.push(parse_encoded_value_at(data, &mut pos)?);
    }
    Ok(out)
}

/// Method-context access flags (0x40 = bridge, 0x80 = varargs here).
pub fn method_access_flags_to_string(flags: u32) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if flags & 0x0001 != 0 {
        parts.push("public");
    }
    if flags & 0x0002 != 0 {
        parts.push("private");
    }
    if flags & 0x0004 != 0 {
        parts.push("protected");
    }
    if flags & 0x0008 != 0 {
        parts.push("static");
    }
    if flags & 0x0010 != 0 {
        parts.push("final");
    }
    if flags & 0x0020 != 0 {
        parts.push("synchronized");
    }
    if flags & 0x0040 != 0 {
        parts.push("bridge");
    }
    if flags & 0x0080 != 0 {
        parts.push("varargs");
    }
    if flags & 0x0100 != 0 {
        parts.push("native");
    }
    if flags & 0x0400 != 0 {
        parts.push("abstract");
    }
    if flags & 0x0800 != 0 {
        parts.push("strictfp");
    }
    if flags & 0x1000 != 0 {
        parts.push("synthetic");
    }
    if flags & 0x10000 != 0 {
        parts.push("constructor");
    }
    if flags & 0x20000 != 0 {
        parts.push("declared_synchronized");
    }
    parts.join(" ")
}

pub fn access_flags_to_string(flags: u32) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if flags & 0x0001 != 0 {
        parts.push("public");
    }
    if flags & 0x0002 != 0 {
        parts.push("private");
    }
    if flags & 0x0004 != 0 {
        parts.push("protected");
    }
    if flags & 0x0008 != 0 {
        parts.push("static");
    }
    if flags & 0x0010 != 0 {
        parts.push("final");
    }
    if flags & 0x0020 != 0 {
        parts.push("synchronized");
    }
    if flags & 0x0040 != 0 {
        parts.push("volatile");
    }
    if flags & 0x0080 != 0 {
        parts.push("transient");
    }
    if flags & 0x0100 != 0 {
        parts.push("native");
    }
    if flags & 0x0200 != 0 {
        parts.push("interface");
    }
    if flags & 0x0400 != 0 {
        parts.push("abstract");
    }
    if flags & 0x1000 != 0 {
        parts.push("synthetic");
    }
    if flags & 0x2000 != 0 {
        parts.push("annotation");
    }
    if flags & 0x4000 != 0 {
        parts.push("enum");
    }
    if flags & 0x10000 != 0 {
        parts.push("constructor");
    }
    if flags & 0x20000 != 0 {
        parts.push("declared_synchronized");
    }
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn class_data_deltas() {
        // sizes: static1 instance1 direct1 virtual1
        // static field idx 10 acc 9 ; instance idx 12 (diff2) acc 1
        // direct method idx 7 acc 1 code_off 300 (uleb AC 02)
        // virtual method idx 9 (diff2) acc 1 code 0
        let mut data: Vec<u8> = vec![0xFF]; // prefix so offset is non-zero
        data.extend_from_slice(&[
            1, 1, 1, 1, // sizes
            10, 9, // static (first in its list: absolute idx 10)
            12, 1, // instance (first in its list: absolute idx 12)
            7, 1, 0xAC, 0x02, // direct method idx7 acc1 code300
            9, 1, 0, // virtual (first in its list: absolute idx 9)
        ]);
        let cd = parse_class_data(&data, 1).unwrap();
        assert_eq!(cd.static_fields[0].field_idx, 10);
        assert_eq!(cd.instance_fields[0].field_idx, 12);
        assert_eq!(cd.direct_methods[0].method_idx, 7);
        assert_eq!(cd.direct_methods[0].code_off, 300);
        assert_eq!(cd.virtual_methods[0].method_idx, 9);
        assert!(parse_class_data(&data[..3], 1).is_err());
        assert!(parse_class_data(&data, 9999).is_err());
        assert!(parse_class_data(&[], 0).is_ok()); // off 0 -> empty
    }

    #[test]
    fn access_flags_render() {
        assert_eq!(access_flags_to_string(0x1), "public");
        assert_eq!(access_flags_to_string(0x9), "public static");
        assert_eq!(access_flags_to_string(0), "");
        assert!(access_flags_to_string(0x10001).contains("constructor"));
    }

    #[test]
    fn static_values() {
        // encoded_array: size2, int 42, string idx3
        let data: Vec<u8> = vec![2, 0x04, 42, 0x17, 3];
        let v = parse_static_values(&data, 0).unwrap();
        assert!(v.is_empty()); // off 0 means none - use off 1 via prefix trick below
        let mut prefixed = vec![0u8];
        prefixed.extend_from_slice(&data);
        let v = parse_static_values(&prefixed, 1).unwrap();
        assert_eq!(v.len(), 2);
        assert!(parse_static_values(&data[..2], 0).is_ok()); // off0 in this call
        assert!(parse_static_values(&prefixed[..3], 1).is_err()); // truncated array
    }
}
