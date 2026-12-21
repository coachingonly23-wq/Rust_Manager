use crate::axml::string_pool::{parse_string_pool, StringPool, NO_INDEX};
use crate::core::reader::Reader;
use crate::error::{Result, RvError};

pub const CHUNK_XML: u16 = 0x0003;
pub const CHUNK_RESOURCE_MAP: u16 = 0x0180;
pub const CHUNK_NS_START: u16 = 0x0100;
pub const CHUNK_NS_END: u16 = 0x0101;
pub const CHUNK_ELEMENT_START: u16 = 0x0102;
pub const CHUNK_ELEMENT_END: u16 = 0x0103;
pub const CHUNK_TEXT: u16 = 0x0104;
pub const CHUNK_CDATA: u16 = 0x0105;

#[derive(Debug, Clone, PartialEq)]
pub struct Attribute {
    pub ns_uri: Option<String>,
    pub prefix: Option<String>,
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    Element(Element),
    Text(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Element {
    pub name: String,
    pub ns_uri: Option<String>,
    pub prefix: Option<String>,
    /// Namespace declarations introduced on this element (prefix, uri).
    pub namespace_decls: Vec<(String, String)>,
    pub attributes: Vec<Attribute>,
    pub children: Vec<Node>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct XmlDocument {
    pub root: Element,
    /// Resource IDs from the resource-map chunk, when present.
    pub resource_ids: Vec<u32>,
}

fn pool_get(pool: &StringPool, idx: u32) -> Result<String> {
    if idx == NO_INDEX {
        return Err(RvError::invalid_data("string pool index is NO_INDEX"));
    }
    pool.strings.get(idx as usize).cloned().ok_or_else(|| {
        RvError::invalid_data(format!(
            "string pool index {idx} out of range ({} strings)",
            pool.strings.len()
        ))
    })
}

fn format_float(v: f32) -> String {
    if v == v.trunc() && v.abs() < 1e15 {
        format!("{}", v as i64)
    } else {
        format!("{v}")
    }
}

fn complex_value(data: u32) -> f64 {
    // Res_value complex: signed 24-bit mantissa in bits 31..8, radix in
    // bits 5..4. Radix 0 (8 fractional bits) is the layout aapt uses
    // for ordinary values; higher radixes scale by further 2^-8 steps.
    let mantissa = (data as i32 >> 8) as f64;
    let radix = (data >> 4) & 0x3;
    let multiplier = match radix {
        0 => 1.0 / 256.0,
        1 => 1.0 / 65536.0,
        2 => 1.0 / 16_777_216.0,
        _ => 1.0 / 4_294_967_296.0,
    };
    mantissa * multiplier
}

fn format_dimension(data: u32) -> String {
    let unit = match data & 0xF {
        0 => "px",
        1 => "dp",
        2 => "sp",
        3 => "pt",
        4 => "in",
        5 => "mm",
        _ => "px",
    };
    let v = complex_value(data);
    if v == v.trunc() && v.abs() < 1e15 {
        format!("{}{unit}", v as i64)
    } else {
        format!("{v}{unit}")
    }
}

fn format_fraction(data: u32) -> String {
    let unit = if data & 0xF == 1 { "%p" } else { "%" };
    let v = complex_value(data) * 100.0;
    if v == v.trunc() && v.abs() < 1e15 {
        format!("{}{unit}", v as i64)
    } else {
        format!("{v}{unit}")
    }
}

/// Resolve a Res_value (raw index + typed value) to its text form.
pub fn resolve_value(pool: &StringPool, raw_idx: u32, data_type: u8, data: u32) -> Result<String> {
    if raw_idx != NO_INDEX {
        return pool_get(pool, raw_idx);
    }
    Ok(match data_type {
        0x00 => "@null".to_string(),
        0x01 => format!("@0x{data:08x}"),
        0x02 => format!("?0x{data:08x}"),
        0x03 => pool_get(pool, data)?,
        0x04 => format_float(f32::from_bits(data)),
        0x05 => format_dimension(data),
        0x06 => format_fraction(data),
        0x10 => (data as i32).to_string(),
        0x11 => format!("0x{data:x}"),
        0x12 => {
            if data != 0 {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        0x1C => format!("#{:08x}", data),             // ARGB8
        0x1D => format!("#{:06x}", data & 0xFF_FFFF), // RGB8
        0x1E => {
            // ARGB4: each nibble doubled
            let a = ((data >> 12) & 0xF) * 17;
            let r = ((data >> 8) & 0xF) * 17;
            let g = ((data >> 4) & 0xF) * 17;
            let b = (data & 0xF) * 17;
            format!("#{a:02x}{r:02x}{g:02x}{b:02x}")
        }
        0x1F => {
            let r = ((data >> 8) & 0xF) * 17;
            let g = ((data >> 4) & 0xF) * 17;
            let b = (data & 0xF) * 17;
            format!("#{r:02x}{g:02x}{b:02x}")
        }
        other => format!("0x{data:x}/*type=0x{other:02x}*/"),
    })
}

/// Decode a binary Android XML (AXML) document.
pub fn decode(data: &[u8]) -> Result<XmlDocument> {
    let r = Reader::new(data);
    let typ = r.u16_le_at(0)?;
    if typ != CHUNK_XML {
        return Err(RvError::invalid_data(format!(
            "not a binary XML file: chunk type 0x{typ:04x} != 0x0003 (ResXMLTree)"
        )));
    }
    let header_size = r.u16_le_at(2)? as usize;
    let file_size = r.u32_le_at(4)? as usize;
    if file_size > data.len() {
        return Err(RvError::truncated(
            0,
            file_size,
            data.len(),
            "binary XML file",
        ));
    }
    let end = file_size.min(data.len());

    let mut pool: Option<StringPool> = None;
    let mut resource_ids: Vec<u32> = Vec::new();
    let mut stack: Vec<Element> = Vec::new();
    let mut root: Option<Element> = None;
    let mut active_ns: Vec<(String, String)> = Vec::new();
    let mut pending_decls: Vec<(String, String)> = Vec::new();

    let mut pos = header_size;
    while pos + 8 <= end {
        let ctype = r.u16_le_at(pos)?;
        let _c_header = r.u16_le_at(pos + 2)? as usize;
        let csize = r.u32_le_at(pos + 4)? as usize;
        if csize < 8 || pos + csize > end {
            return Err(RvError::invalid_data(format!(
                "binary XML chunk at {pos} has invalid size {csize}"
            )));
        }
        match ctype {
            0x0001 => {
                pool = Some(parse_string_pool(data, pos)?);
            }
            CHUNK_RESOURCE_MAP => {
                let count = (csize.saturating_sub(8)) / 4;
                for i in 0..count {
                    resource_ids.push(r.u32_le_at(pos + 8 + i * 4)?);
                }
            }
            CHUNK_NS_START => {
                let p = pool
                    .as_ref()
                    .ok_or_else(|| RvError::invalid_data("namespace chunk before string pool"))?;
                let prefix_idx = r.u32_le_at(pos + 16)?;
                let uri_idx = r.u32_le_at(pos + 20)?;
                let decl = (pool_get(p, prefix_idx)?, pool_get(p, uri_idx)?);
                active_ns.push(decl.clone());
                pending_decls.push(decl);
            }
            CHUNK_NS_END => {
                let p = pool
                    .as_ref()
                    .ok_or_else(|| RvError::invalid_data("namespace end before string pool"))?;
                let prefix_idx = r.u32_le_at(pos + 16)?;
                let uri_idx = r.u32_le_at(pos + 20)?;
                let decl = (pool_get(p, prefix_idx)?, pool_get(p, uri_idx)?);
                if let Some(idx) = active_ns.iter().rposition(|d| *d == decl) {
                    active_ns.remove(idx);
                }
            }
            CHUNK_ELEMENT_START => {
                let p = pool
                    .as_ref()
                    .ok_or_else(|| RvError::invalid_data("element chunk before string pool"))?;
                let ext = pos + 16;
                let ns_idx = r.u32_le_at(ext)?;
                let name_idx = r.u32_le_at(ext + 4)?;
                let attr_start = r.u16_le_at(ext + 8)? as usize;
                let attr_size = r.u16_le_at(ext + 10)? as usize;
                let attr_count = r.u16_le_at(ext + 12)? as usize;
                let name = pool_get(p, name_idx)?;
                let ns_uri = if ns_idx == NO_INDEX {
                    None
                } else {
                    Some(pool_get(p, ns_idx)?)
                };
                let prefix = ns_uri.as_ref().and_then(|uri| {
                    active_ns
                        .iter()
                        .rev()
                        .find(|(_, u)| u == uri)
                        .map(|(pfx, _)| pfx.clone())
                });
                let attr_base = ext + attr_start;
                let mut attributes = Vec::with_capacity(attr_count.min(4096));
                if attr_size < 20 && attr_count > 0 {
                    return Err(RvError::invalid_data(format!(
                        "element '{name}' attributeSize {attr_size} < 20"
                    )));
                }
                for i in 0..attr_count {
                    let ao = attr_base + i * attr_size;
                    if ao + 20 > pos + csize {
                        return Err(RvError::truncated(
                            ao,
                            20,
                            pos + csize,
                            "binary XML attribute",
                        ));
                    }
                    let a_ns = r.u32_le_at(ao)?;
                    let a_name = r.u32_le_at(ao + 4)?;
                    let a_raw = r.u32_le_at(ao + 8)?;
                    let a_type = data[ao + 15];
                    let a_data = r.u32_le_at(ao + 16)?;
                    let a_ns_uri = if a_ns == NO_INDEX {
                        None
                    } else {
                        Some(pool_get(p, a_ns)?)
                    };
                    let a_prefix = a_ns_uri.as_ref().and_then(|uri| {
                        active_ns
                            .iter()
                            .rev()
                            .find(|(_, u)| u == uri)
                            .map(|(pfx, _)| pfx.clone())
                    });
                    attributes.push(Attribute {
                        ns_uri: a_ns_uri,
                        prefix: a_prefix,
                        name: pool_get(p, a_name)?,
                        value: resolve_value(p, a_raw, a_type, a_data)?,
                    });
                }
                stack.push(Element {
                    name,
                    ns_uri,
                    prefix,
                    namespace_decls: std::mem::take(&mut pending_decls),
                    attributes,
                    children: Vec::new(),
                });
            }
            CHUNK_ELEMENT_END => {
                let finished = stack.pop().ok_or_else(|| {
                    RvError::invalid_data("element end chunk without a matching start")
                })?;
                let p = pool
                    .as_ref()
                    .ok_or_else(|| RvError::invalid_data("element end chunk before string pool"))?;
                let name_idx = r.u32_le_at(pos + 20)?;
                let end_name = pool_get(p, name_idx)?;
                if end_name != finished.name {
                    return Err(RvError::invalid_data(format!(
                        "element end name '{end_name}' does not match start '{}'",
                        finished.name
                    )));
                }
                match stack.last_mut() {
                    Some(parent) => parent.children.push(Node::Element(finished)),
                    None => {
                        if root.is_some() {
                            return Err(RvError::invalid_data(
                                "binary XML has multiple root elements",
                            ));
                        }
                        root = Some(finished);
                    }
                }
            }
            CHUNK_TEXT | CHUNK_CDATA => {
                let p = pool
                    .as_ref()
                    .ok_or_else(|| RvError::invalid_data("text chunk before string pool"))?;
                let text_idx = r.u32_le_at(pos + 16)?;
                let text = pool_get(p, text_idx)?;
                match stack.last_mut() {
                    Some(parent) => parent.children.push(Node::Text(text)),
                    None => {
                        return Err(RvError::invalid_data("text chunk outside the root element"))
                    }
                }
            }
            _ => {
                // Unknown chunk: skip by size.
            }
        }
        pos += csize;
    }
    if !stack.is_empty() {
        return Err(RvError::invalid_data(format!(
            "binary XML ended with {} unclosed element(s)",
            stack.len()
        )));
    }
    let root = root.ok_or_else(|| RvError::invalid_data("binary XML has no root element"))?;
    Ok(XmlDocument { root, resource_ids })
}

pub fn escape_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

pub fn escape_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
    out
}

fn write_element(el: &Element, indent: usize, out: &mut String) {
    let pad = "  ".repeat(indent);
    out.push_str(&pad);
    out.push('<');
    if let Some(pfx) = &el.prefix {
        out.push_str(pfx);
        out.push(':');
    }
    out.push_str(&el.name);
    for (pfx, uri) in &el.namespace_decls {
        out.push_str(&format!(" xmlns:{pfx}=\"{}\"", escape_attr(uri)));
    }
    for a in &el.attributes {
        out.push(' ');
        if let Some(pfx) = &a.prefix {
            out.push_str(pfx);
            out.push(':');
        }
        out.push_str(&a.name);
        out.push_str(&format!("=\"{}\"", escape_attr(&a.value)));
    }
    if el.children.is_empty() {
        out.push_str(" />\n");
        return;
    }
    let only_text = el.children.iter().all(|c| matches!(c, Node::Text(_)));
    if only_text {
        out.push('>');
        for c in &el.children {
            if let Node::Text(t) = c {
                out.push_str(&escape_text(t));
            }
        }
        out.push_str("</");
        if let Some(pfx) = &el.prefix {
            out.push_str(pfx);
            out.push(':');
        }
        out.push_str(&el.name);
        out.push_str(">\n");
        return;
    }
    out.push_str(">\n");
    for child in &el.children {
        match child {
            Node::Text(t) => {
                if !t.trim().is_empty() {
                    out.push_str(&format!("{}{}\n", "  ".repeat(indent + 1), escape_text(t)));
                }
            }
            Node::Element(e) => write_element(e, indent + 1, out),
        }
    }
    out.push_str(&pad);
    out.push_str("</");
    if let Some(pfx) = &el.prefix {
        out.push_str(pfx);
        out.push(':');
    }
    out.push_str(&el.name);
    out.push_str(">\n");
}

impl XmlDocument {
    pub fn to_text(&self) -> String {
        let mut s = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
        write_element(&self.root, 0, &mut s);
        s
    }

    pub fn count_elements(&self) -> usize {
        fn count(el: &Element) -> usize {
            1 + el
                .children
                .iter()
                .map(|c| match c {
                    Node::Element(e) => count(e),
                    Node::Text(_) => 0,
                })
                .sum::<usize>()
        }
        count(&self.root)
    }

    pub fn find_child<'a>(&'a self, name: &str) -> Option<&'a Element> {
        self.root.children.iter().find_map(|c| match c {
            Node::Element(e) if e.name == name => Some(e),
            _ => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::axml::string_pool::encode_string_pool;
    use crate::core::writer::Writer;

    fn sample_axml() -> Vec<u8> {
        // strings: 0=manifest 1=http://schemas.android.com/apk/res/android
        // 2=android 3=package 4=com.example.test 5=uses-sdk 6=minSdkVersion
        let strings: Vec<String> = std::iter::once("manifest")
            .chain([
                "http://schemas.android.com/apk/res/android",
                "android",
                "package",
                "com.example.test",
                "uses-sdk",
                "minSdkVersion",
            ])
            .map(|s| s.to_string())
            .collect();
        let pool = encode_string_pool(&strings, false).unwrap();
        let mut w = Writer::new();
        // file header patched later; remember body
        w.bytes(&pool);
        // resource map: one id
        w.u16_le(0x0180);
        w.u16_le(8);
        w.u32_le(12);
        w.u32_le(0x0101_0000);
        // ns start: prefix=2 uri=1
        w.u16_le(0x0100);
        w.u16_le(16);
        w.u32_le(24);
        w.u32_le(1);
        w.u32_le(0xFFFF_FFFF);
        w.u32_le(2);
        w.u32_le(1);
        // element start: manifest, 1 attr package="com.example.test" string typed
        let mut attrs = Writer::new();
        attrs.u32_le(0xFFFF_FFFF); // ns none
        attrs.u32_le(3); // name package
        attrs.u32_le(4); // raw value idx
        attrs.u16_le(8);
        attrs.u8(0);
        attrs.u8(0x03);
        attrs.u32_le(4);
        w.u16_le(0x0102);
        w.u16_le(36);
        w.u32_le(36 + attrs.len() as u32);
        w.u32_le(1);
        w.u32_le(0xFFFF_FFFF);
        w.u32_le(0xFFFF_FFFF); // ns
        w.u32_le(0); // name
        w.u16_le(20);
        w.u16_le(20);
        w.u16_le(1);
        w.u16_le(0xFFFF);
        w.u16_le(0);
        w.u16_le(0);
        w.bytes(attrs.as_slice());
        // child uses-sdk with one int attr
        let mut attrs2 = Writer::new();
        attrs2.u32_le(1); // ns uri idx
        attrs2.u32_le(6); // minSdkVersion
        attrs2.u32_le(0xFFFF_FFFF);
        attrs2.u16_le(8);
        attrs2.u8(0);
        attrs2.u8(0x10);
        attrs2.u32_le(24);
        w.u16_le(0x0102);
        w.u16_le(36);
        w.u32_le(36 + attrs2.len() as u32);
        w.u32_le(2);
        w.u32_le(0xFFFF_FFFF);
        w.u32_le(0xFFFF_FFFF);
        w.u32_le(5);
        w.u16_le(20);
        w.u16_le(20);
        w.u16_le(1);
        w.u16_le(0xFFFF);
        w.u16_le(0);
        w.u16_le(0);
        w.bytes(attrs2.as_slice());
        // end uses-sdk
        w.u16_le(0x0103);
        w.u16_le(16);
        w.u32_le(24);
        w.u32_le(3);
        w.u32_le(0xFFFF_FFFF);
        w.u32_le(0xFFFF_FFFF);
        w.u32_le(5);
        // end manifest
        w.u16_le(0x0103);
        w.u16_le(16);
        w.u32_le(24);
        w.u32_le(4);
        w.u32_le(0xFFFF_FFFF);
        w.u32_le(0xFFFF_FFFF);
        w.u32_le(0);
        // ns end
        w.u16_le(0x0101);
        w.u16_le(16);
        w.u32_le(24);
        w.u32_le(5);
        w.u32_le(0xFFFF_FFFF);
        w.u32_le(2);
        w.u32_le(1);
        let body = w.into_vec();
        let mut file = Writer::new();
        file.u16_le(0x0003);
        file.u16_le(8);
        file.u32_le((8 + body.len()) as u32);
        file.bytes(&body);
        file.into_vec()
    }

    #[test]
    fn decode_sample() {
        let doc = decode(&sample_axml()).unwrap();
        assert_eq!(doc.root.name, "manifest");
        assert_eq!(doc.root.attributes[0].name, "package");
        assert_eq!(doc.root.attributes[0].value, "com.example.test");
        let sdk = doc.find_child("uses-sdk").unwrap();
        assert_eq!(sdk.attributes[0].value, "24");
        assert_eq!(sdk.attributes[0].prefix.as_deref(), Some("android"));
        let text = doc.to_text();
        assert!(text.contains("xmlns:android="), "{text}");
        assert!(text.contains("package=\"com.example.test\""), "{text}");
        assert!(text.contains("android:minSdkVersion=\"24\""), "{text}");
        assert_eq!(doc.resource_ids, vec![0x0101_0000]);
    }

    #[test]
    fn resolve_typed_values() {
        let pool = StringPool {
            strings: vec!["s".to_string()],
            utf8: false,
        };
        assert_eq!(resolve_value(&pool, 0, 0x10, 42).unwrap(), "s"); // raw wins
        assert_eq!(resolve_value(&pool, NO_INDEX, 0x10, 42).unwrap(), "42");
        assert_eq!(resolve_value(&pool, NO_INDEX, 0x11, 0xFF).unwrap(), "0xff");
        assert_eq!(resolve_value(&pool, NO_INDEX, 0x12, 1).unwrap(), "true");
        assert_eq!(resolve_value(&pool, NO_INDEX, 0x12, 0).unwrap(), "false");
        assert_eq!(
            resolve_value(&pool, NO_INDEX, 0x01, 0x7f0f0005).unwrap(),
            "@0x7f0f0005"
        );
        // 16dp: mantissa 16*256=4096 in bits 31..8, radix 0, unit 1 (dp)
        assert_eq!(
            resolve_value(&pool, NO_INDEX, 0x05, (4096 << 8) | 1).unwrap(),
            "16dp"
        );
        assert_eq!(resolve_value(&pool, NO_INDEX, 0x03, 0).unwrap(), "s");
        assert!(resolve_value(&pool, NO_INDEX, 0x03, 99).is_err());
    }

    #[test]
    fn malformed_axml_errors() {
        assert!(decode(b"").is_err());
        assert!(decode(b"\x03\x00\x08\x00").is_err());
        assert!(decode(b"not xml at all........").is_err());
        let good = sample_axml();
        for cut in 0..good.len() {
            let _ = decode(&good[..cut]);
        }
        // mismatch end name
        let mut bad = good.clone();
        let pos = bad.len() - 30;
        bad[pos] = 0xFF;
        let _ = decode(&bad);
    }
}
