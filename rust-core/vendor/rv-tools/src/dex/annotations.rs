use crate::core::reader::Reader;
use crate::dex::values::{parse_encoded_annotation, EncodedAnnotation};
use crate::error::{Result, RvError};

/// One parsed `annotation_item`.
#[derive(Debug, Clone, PartialEq)]
pub struct AnnotationItem {
    pub visibility: u8,
    pub annotation: EncodedAnnotation,
}

/// Parse an `annotation_item` at `off`: visibility byte followed by an
/// `encoded_annotation`. Trailing padding to a 4-byte boundary is
/// ignored by callers.
pub fn parse_annotation_item(data: &[u8], off: usize) -> Result<AnnotationItem> {
    if off >= data.len() {
        return Err(RvError::truncated(off, 1, data.len(), "annotation_item"));
    }
    let visibility = data[off];
    let mut pos = off + 1;
    let annotation = parse_encoded_annotation(data, &mut pos)?;
    Ok(AnnotationItem {
        visibility,
        annotation,
    })
}

/// Parse an `annotation_set_item` at `off`: size u32, then offsets.
pub fn parse_annotation_set(data: &[u8], off: u32) -> Result<Vec<AnnotationItem>> {
    if off == 0 {
        return Ok(Vec::new());
    }
    let r = Reader::new(data);
    let base = off as usize;
    let size = r.u32_le_at(base)? as usize;
    if size > 1_000_000 {
        return Err(RvError::invalid_data(format!(
            "annotation_set size {size} implausible"
        )));
    }
    let mut out = Vec::with_capacity(size.min(1024));
    for i in 0..size {
        let item_off = r.u32_le_at(base + 4 + i * 4)? as usize;
        out.push(parse_annotation_item(data, item_off)?);
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldAnnotation {
    pub field_idx: u32,
    pub annotations_off: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodAnnotation {
    pub method_idx: u32,
    pub annotations_off: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParameterAnnotation {
    pub method_idx: u32,
    pub annotations_off: u32,
}

/// Parsed `annotations_directory_item`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnotationsDirectory {
    pub class_annotations_off: u32,
    pub fields: Vec<FieldAnnotation>,
    pub methods: Vec<MethodAnnotation>,
    pub parameters: Vec<ParameterAnnotation>,
}

/// Parse an annotations directory at `off`. `off == 0` -> empty directory.
pub fn parse_annotations_directory(data: &[u8], off: u32) -> Result<AnnotationsDirectory> {
    if off == 0 {
        return Ok(AnnotationsDirectory {
            class_annotations_off: 0,
            fields: Vec::new(),
            methods: Vec::new(),
            parameters: Vec::new(),
        });
    }
    let r = Reader::new(data);
    let base = off as usize;
    let class_annotations_off = r.u32_le_at(base)?;
    let fields_size = r.u32_le_at(base + 4)? as usize;
    let methods_size = r.u32_le_at(base + 8)? as usize;
    let parameters_size = r.u32_le_at(base + 12)? as usize;
    for (what, sz) in [
        ("field_annotations", fields_size),
        ("method_annotations", methods_size),
        ("parameter_annotations", parameters_size),
    ] {
        if sz > 1_000_000 {
            return Err(RvError::invalid_data(format!(
                "annotations_directory {what} size {sz} implausible"
            )));
        }
    }
    let mut pos = base + 16;
    let mut fields = Vec::with_capacity(fields_size.min(1024));
    for _ in 0..fields_size {
        let field_idx = r.u32_le_at(pos)?;
        let annotations_off = r.u32_le_at(pos + 4)?;
        fields.push(FieldAnnotation {
            field_idx,
            annotations_off,
        });
        pos += 8;
    }
    let mut methods = Vec::with_capacity(methods_size.min(1024));
    for _ in 0..methods_size {
        let method_idx = r.u32_le_at(pos)?;
        let annotations_off = r.u32_le_at(pos + 4)?;
        methods.push(MethodAnnotation {
            method_idx,
            annotations_off,
        });
        pos += 8;
    }
    let mut parameters = Vec::with_capacity(parameters_size.min(1024));
    for _ in 0..parameters_size {
        let method_idx = r.u32_le_at(pos)?;
        let annotations_off = r.u32_le_at(pos + 4)?;
        parameters.push(ParameterAnnotation {
            method_idx,
            annotations_off,
        });
        pos += 8;
    }
    Ok(AnnotationsDirectory {
        class_annotations_off,
        fields,
        methods,
        parameters,
    })
}

/// Parse an `annotation_set_ref_list` (parameter annotations):
/// size u32, then `size` offsets (0 = no annotations for that param).
pub fn parse_annotation_set_ref_list(data: &[u8], off: u32) -> Result<Vec<u32>> {
    if off == 0 {
        return Ok(Vec::new());
    }
    let r = Reader::new(data);
    let base = off as usize;
    let size = r.u32_le_at(base)? as usize;
    if size > 1_000_000 {
        return Err(RvError::invalid_data(format!(
            "annotation_set_ref_list size {size} implausible"
        )));
    }
    let mut out = Vec::with_capacity(size.min(1024));
    for i in 0..size {
        out.push(r.u32_le_at(base + 4 + i * 4)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::writer::Writer;

    #[test]
    fn directory_and_set_roundtrip_bytes() {
        // Build a tiny annotations directory + a set with one annotation.
        let mut w = Writer::new();
        // annotation_item at offset 0: visibility 1, encoded_annotation
        // type_idx=9, size=1, elem name=3 -> boolean true (0x3f)
        w.u8(1);
        w.u8(9);
        w.u8(1);
        w.u8(3);
        w.u8(0x3F);
        w.align(4, 0);
        let set_off = w.len() as u32; // 8
        w.u32_le(1);
        w.u32_le(0);
        let dir_off = w.len() as u32;
        w.u32_le(set_off); // class annotations
        w.u32_le(1); // fields size
        w.u32_le(0); // methods
        w.u32_le(0); // params
        w.u32_le(42); // field_idx
        w.u32_le(set_off);
        let data = w.into_vec();

        let dir = parse_annotations_directory(&data, dir_off).unwrap();
        assert_eq!(dir.class_annotations_off, set_off);
        assert_eq!(dir.fields.len(), 1);
        assert_eq!(dir.fields[0].field_idx, 42);

        let set = parse_annotation_set(&data, set_off).unwrap();
        assert_eq!(set.len(), 1);
        assert_eq!(set[0].visibility, 1);
        assert_eq!(set[0].annotation.type_idx, 9);
        assert_eq!(set[0].annotation.elements.len(), 1);
        assert!(parse_annotations_directory(&data, 0)
            .unwrap()
            .fields
            .is_empty());
    }

    #[test]
    fn truncated_annotations_error() {
        assert!(parse_annotation_item(&[], 0).is_err());
        // prefixed so the set is at offset 1 (0 = "no annotations")
        assert!(parse_annotation_set(&[0xFF, 1, 0], 1).is_err()); // size <4 bytes read
        let mut w = Writer::new();
        w.u8(0xFF); // prefix so the set is at offset 1
        w.u32_le(3);
        w.u32_le(999);
        let data = w.into_vec();
        assert!(parse_annotation_set(&data, 1).is_err());
        for cut in 0..data.len() {
            let _ = parse_annotations_directory(&data[..cut], 0);
        }
    }
}
