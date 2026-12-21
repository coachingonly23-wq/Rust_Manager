pub mod annotations;
pub mod classes;
pub mod code;
pub mod debug;
pub mod fields;
pub mod header;
pub mod methods;
pub mod protos;
pub mod strings;
pub mod types;
pub mod values;

use crate::error::{Result, RvError};

/// Read an unsigned LEB128 (max 5 bytes for 32-bit quantities, we allow
/// up to 10 bytes and reject overflow beyond u64). Advances `pos`.
pub fn read_uleb128(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    loop {
        if *pos >= data.len() {
            return Err(RvError::truncated(*pos, 1, data.len(), "uleb128"));
        }
        let byte = data[*pos];
        *pos += 1;
        if shift >= 64 {
            return Err(RvError::invalid_data("uleb128 too long (>64 bits)"));
        }
        result |= ((byte & 0x7F) as u64) << shift;
        if byte & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
        if shift > 63 {
            return Err(RvError::invalid_data("uleb128 too long"));
        }
    }
}

/// Read a signed LEB128. Advances `pos`.
pub fn read_sleb128(data: &[u8], pos: &mut usize) -> Result<i64> {
    let mut result: i64 = 0;
    let mut shift = 0u32;
    loop {
        if *pos >= data.len() {
            return Err(RvError::truncated(*pos, 1, data.len(), "sleb128"));
        }
        let byte = data[*pos];
        *pos += 1;
        if shift >= 64 {
            return Err(RvError::invalid_data("sleb128 too long (>64 bits)"));
        }
        result |= ((byte & 0x7F) as i64) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 64 && (byte & 0x40) != 0 {
                result |= -1i64 << shift;
            }
            return Ok(result);
        }
        if shift > 63 {
            return Err(RvError::invalid_data("sleb128 too long"));
        }
    }
}

/// Read a `uleb128p1` value: result = uleb128 - 1 (so 0 encodes -1/NO_INDEX).
pub fn read_uleb128p1(data: &[u8], pos: &mut usize) -> Result<i64> {
    let v = read_uleb128(data, pos)?;
    Ok(v as i64 - 1)
}

/// Convenience wrapper used by classes.rs.
pub fn parse_encoded_value_at(data: &[u8], pos: &mut usize) -> Result<values::EncodedValue> {
    values::parse_encoded_value(data, pos)
}

/// A fully parsed DEX file.
#[derive(Debug)]
pub struct DexFile {
    pub header: header::DexHeader,
    pub strings: Vec<String>,
    pub types: Vec<String>,
    pub protos: Vec<protos::ProtoId>,
    pub fields: Vec<fields::FieldId>,
    pub methods: Vec<methods::MethodId>,
    pub class_defs: Vec<classes::ClassDef>,
    raw: Vec<u8>,
}

impl DexFile {
    /// Parse a DEX file from raw bytes. All section bounds are checked;
    /// malformed/truncated input is an `Err`, never a panic.
    pub fn parse(data: &[u8]) -> Result<Self> {
        let header = header::DexHeader::parse(data)?;
        // Header file_size may exceed the buffer for truncated files:
        // section checks below will surface that as Truncated errors.
        let strings = strings::parse_strings(data, &header)?;
        let types = types::parse_types(data, &header, &strings)?;
        let protos = protos::parse_protos(data, &header)?;
        let fields = fields::parse_fields(data, &header)?;
        let methods = methods::parse_methods(data, &header)?;
        let class_defs = classes::parse_class_defs(data, &header)?;
        Ok(DexFile {
            header,
            strings,
            types,
            protos,
            fields,
            methods,
            class_defs,
            raw: data.to_vec(),
        })
    }

    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    pub fn string(&self, idx: u32) -> Result<&str> {
        self.strings
            .get(idx as usize)
            .map(|s| s.as_str())
            .ok_or_else(|| {
                RvError::invalid_data(format!(
                    "string index {idx} out of range ({} strings)",
                    self.strings.len()
                ))
            })
    }

    pub fn type_name(&self, idx: u32) -> Result<&str> {
        self.types
            .get(idx as usize)
            .map(|s| s.as_str())
            .ok_or_else(|| {
                RvError::invalid_data(format!(
                    "type index {idx} out of range ({} types)",
                    self.types.len()
                ))
            })
    }

    /// Class data for class-def index `i` (empty when class_data_off == 0).
    pub fn class_data(&self, i: usize) -> Result<classes::ClassData> {
        let def = self.class_defs.get(i).ok_or_else(|| {
            RvError::invalid_data(format!(
                "class_def index {i} out of range ({} classes)",
                self.class_defs.len()
            ))
        })?;
        classes::parse_class_data(&self.raw, def.class_data_off)
    }

    /// Parse the code_item for an encoded method (0 -> error).
    pub fn code_for(&self, method: &classes::EncodedMethod) -> Result<code::CodeItem> {
        code::parse_code_item(&self.raw, method.code_off)
    }

    /// Debug info for a code item (empty when debug_info_off == 0).
    pub fn debug_for(&self, code: &code::CodeItem) -> Result<debug::DebugInfo> {
        debug::parse_debug_info(&self.raw, code.debug_info_off)
    }

    /// Annotations directory for a class def index.
    pub fn annotations_for(&self, i: usize) -> Result<annotations::AnnotationsDirectory> {
        let def = self
            .class_defs
            .get(i)
            .ok_or_else(|| RvError::invalid_data(format!("class_def index {i} out of range")))?;
        annotations::parse_annotations_directory(&self.raw, def.annotations_off)
    }

    /// Static initial values for a class def index.
    pub fn static_values_for(&self, i: usize) -> Result<Vec<values::EncodedValue>> {
        let def = self
            .class_defs
            .get(i)
            .ok_or_else(|| RvError::invalid_data(format!("class_def index {i} out of range")))?;
        classes::parse_static_values(&self.raw, def.static_values_off)
    }

    pub fn summary(&self) -> String {
        format!(
            "dex version {}: {} strings, {} types, {} protos, {} fields, {} methods, {} classes",
            self.header.version,
            self.strings.len(),
            self.types.len(),
            self.protos.len(),
            self.fields.len(),
            self.methods.len(),
            self.class_defs.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uleb_roundtrip_and_bounds() {
        let mut p = 0;
        assert_eq!(read_uleb128(&[0xE5, 0x8E, 0x26], &mut p).unwrap(), 624485);
        let mut p = 0;
        assert_eq!(read_sleb128(&[0x7F], &mut p).unwrap(), -1);
        let mut p = 0;
        assert_eq!(read_sleb128(&[0x80, 0x7F], &mut p).unwrap(), -128);
        let mut p = 0;
        assert_eq!(read_uleb128p1(&[0x00], &mut p).unwrap(), -1);
        let mut p = 0;
        assert!(read_uleb128(&[0x80], &mut p).is_err());
        let mut p = 0;
        assert!(read_uleb128(&[], &mut p).is_err());
        // absurdly long leb: 12 continuation bytes then terminator
        let long = [0xFFu8; 12];
        let mut p = 0;
        assert!(read_uleb128(&long, &mut p).is_err());
        let mut p = 0;
        assert!(read_sleb128(&long, &mut p).is_err());
    }
}
