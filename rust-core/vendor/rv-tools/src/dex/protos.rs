use crate::core::reader::Reader;
use crate::dex::header::DexHeader;
use crate::dex::types::parse_type_list;
use crate::error::{Result, RvError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtoId {
    pub shorty_idx: u32,
    pub return_type_idx: u32,
    pub parameters: Vec<u16>, // type indices
}

/// Parse `proto_ids` (12 bytes each).
pub fn parse_protos(data: &[u8], header: &DexHeader) -> Result<Vec<ProtoId>> {
    DexHeader::check_section(
        data.len(),
        header.proto_ids_off,
        header.proto_ids_size,
        12,
        "proto_ids",
    )?;
    let r = Reader::new(data);
    let mut out = Vec::with_capacity(header.proto_ids_size as usize);
    for i in 0..header.proto_ids_size as usize {
        let base = header.proto_ids_off as usize + i * 12;
        let shorty_idx = r.u32_le_at(base)?;
        let return_type_idx = r.u32_le_at(base + 4)?;
        let parameters_off = r.u32_le_at(base + 8)?;
        let parameters = parse_type_list(data, parameters_off)?;
        out.push(ProtoId {
            shorty_idx,
            return_type_idx,
            parameters,
        });
    }
    Ok(out)
}

/// Human-readable form like `(I[J)Ljava/lang/String;` (descriptors).
pub fn proto_display(proto: &ProtoId, types: &[String]) -> Result<String> {
    let ret = types.get(proto.return_type_idx as usize).ok_or_else(|| {
        RvError::invalid_data(format!(
            "proto return_type_idx {} out of range",
            proto.return_type_idx
        ))
    })?;
    let mut s = String::from("(");
    for (i, p) in proto.parameters.iter().enumerate() {
        match types.get(*p as usize) {
            Some(t) => s.push_str(t),
            None => {
                return Err(RvError::invalid_data(format!(
                    "proto parameter {i} type_idx {p} out of range"
                )))
            }
        }
    }
    s.push(')');
    s.push_str(ret);
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_form() {
        let types: Vec<String> = ["V", "I", "[J", "Ljava/lang/String;"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let p = ProtoId {
            shorty_idx: 0,
            return_type_idx: 3,
            parameters: vec![1, 2],
        };
        assert_eq!(
            proto_display(&p, &types).unwrap(),
            "(I[J)Ljava/lang/String;"
        );
        let bad = ProtoId {
            shorty_idx: 0,
            return_type_idx: 99,
            parameters: vec![],
        };
        assert!(proto_display(&bad, &types).is_err());
    }
}
