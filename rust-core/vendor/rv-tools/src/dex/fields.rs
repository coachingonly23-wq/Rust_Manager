use crate::core::reader::Reader;
use crate::dex::header::DexHeader;
use crate::error::{Result, RvError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldId {
    pub class_idx: u16,
    pub type_idx: u16,
    pub name_idx: u32,
}

/// Parse `field_ids` (8 bytes each).
pub fn parse_fields(data: &[u8], header: &DexHeader) -> Result<Vec<FieldId>> {
    DexHeader::check_section(
        data.len(),
        header.field_ids_off,
        header.field_ids_size,
        8,
        "field_ids",
    )?;
    let r = Reader::new(data);
    let mut out = Vec::with_capacity(header.field_ids_size as usize);
    for i in 0..header.field_ids_size as usize {
        let base = header.field_ids_off as usize + i * 8;
        out.push(FieldId {
            class_idx: r.u16_le_at(base)?,
            type_idx: r.u16_le_at(base + 2)?,
            name_idx: r.u32_le_at(base + 4)?,
        });
    }
    Ok(out)
}

/// Resolve a field id to `Lowner;->name:type` descriptors.
pub fn field_display(f: &FieldId, types: &[String], strings: &[String]) -> Result<String> {
    let owner = types.get(f.class_idx as usize).ok_or_else(|| {
        RvError::invalid_data(format!("field class_idx {} out of range", f.class_idx))
    })?;
    let ty = types.get(f.type_idx as usize).ok_or_else(|| {
        RvError::invalid_data(format!("field type_idx {} out of range", f.type_idx))
    })?;
    let name = strings.get(f.name_idx as usize).ok_or_else(|| {
        RvError::invalid_data(format!("field name_idx {} out of range", f.name_idx))
    })?;
    Ok(format!("{owner}->{name}:{ty}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display() {
        let f = FieldId {
            class_idx: 0,
            type_idx: 1,
            name_idx: 0,
        };
        let types = vec!["LTest;".to_string(), "I".to_string()];
        let strings = vec!["count".to_string()];
        assert_eq!(
            field_display(&f, &types, &strings).unwrap(),
            "LTest;->count:I"
        );
        assert!(field_display(&f, &types, &[]).is_err());
    }
}
