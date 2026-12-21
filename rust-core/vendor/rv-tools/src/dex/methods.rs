use crate::core::reader::Reader;
use crate::dex::header::DexHeader;
use crate::error::{Result, RvError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodId {
    pub class_idx: u16,
    pub proto_idx: u16,
    pub name_idx: u32,
}

/// Parse `method_ids` (8 bytes each).
pub fn parse_methods(data: &[u8], header: &DexHeader) -> Result<Vec<MethodId>> {
    DexHeader::check_section(
        data.len(),
        header.method_ids_off,
        header.method_ids_size,
        8,
        "method_ids",
    )?;
    let r = Reader::new(data);
    let mut out = Vec::with_capacity(header.method_ids_size as usize);
    for i in 0..header.method_ids_size as usize {
        let base = header.method_ids_off as usize + i * 8;
        out.push(MethodId {
            class_idx: r.u16_le_at(base)?,
            proto_idx: r.u16_le_at(base + 2)?,
            name_idx: r.u32_le_at(base + 4)?,
        });
    }
    Ok(out)
}

/// `Lowner;->name(proto)ret` display.
pub fn method_display(
    m: &MethodId,
    types: &[String],
    strings: &[String],
    protos: &[crate::dex::protos::ProtoId],
) -> Result<String> {
    let owner = types.get(m.class_idx as usize).ok_or_else(|| {
        RvError::invalid_data(format!("method class_idx {} out of range", m.class_idx))
    })?;
    let name = strings.get(m.name_idx as usize).ok_or_else(|| {
        RvError::invalid_data(format!("method name_idx {} out of range", m.name_idx))
    })?;
    let proto = protos.get(m.proto_idx as usize).ok_or_else(|| {
        RvError::invalid_data(format!("method proto_idx {} out of range", m.proto_idx))
    })?;
    let sig = crate::dex::protos::proto_display(proto, types)?;
    Ok(format!("{owner}->{name}{sig}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dex::protos::ProtoId;

    #[test]
    fn display() {
        let m = MethodId {
            class_idx: 0,
            proto_idx: 0,
            name_idx: 0,
        };
        let types = vec!["LTest;".to_string(), "V".to_string()];
        let strings = vec!["<init>".to_string()];
        let protos = vec![ProtoId {
            shorty_idx: 0,
            return_type_idx: 1,
            parameters: vec![],
        }];
        assert_eq!(
            method_display(&m, &types, &strings, &protos).unwrap(),
            "LTest;-><init>()V"
        );
    }
}
