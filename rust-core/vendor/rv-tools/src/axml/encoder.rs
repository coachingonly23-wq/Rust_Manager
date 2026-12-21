use crate::axml::decoder::{Attribute, Element, Node, XmlDocument};
use crate::axml::string_pool::{encode_string_pool, NO_INDEX};
use crate::core::writer::Writer;
use crate::error::{Result, RvError};
use std::collections::HashMap;

/// Encode an XML document tree to binary AXML.
///
/// Typed-value inference (documented heuristics, mirroring how aapt
/// re-reads text XML): `@0x...` -> reference, `?...` -> attribute
/// reference, `true`/`false` -> boolean, canonical decimal integers
/// -> INT_DEC, `0x...` -> INT_HEX; everything else is a string-pool
/// string. Dimensions/floats in text XML therefore round-trip as
/// strings (their text is preserved exactly).
pub fn encode(doc: &XmlDocument) -> Result<Vec<u8>> {
    let mut strings: Vec<String> = Vec::new();
    let mut index: HashMap<String, u32> = HashMap::new();

    // First pass: collect strings in document order and validate the
    // typed-value encodings we will emit.
    fn collect(el: &Element, strings: &mut Vec<String>, index: &mut HashMap<String, u32>) {
        fn add(s: &str, strings: &mut Vec<String>, index: &mut HashMap<String, u32>) -> u32 {
            if let Some(i) = index.get(s) {
                *i
            } else {
                let i = strings.len() as u32;
                strings.push(s.to_string());
                index.insert(s.to_string(), i);
                i
            }
        }
        for (pfx, uri) in &el.namespace_decls {
            add(pfx, strings, index);
            add(uri, strings, index);
        }
        if let Some(pfx) = &el.prefix {
            add(pfx, strings, index);
        }
        if let Some(uri) = &el.ns_uri {
            add(uri, strings, index);
        }
        add(&el.name, strings, index);
        for a in &el.attributes {
            if let Some(pfx) = &a.prefix {
                add(pfx, strings, index);
            }
            if let Some(uri) = &a.ns_uri {
                add(uri, strings, index);
            }
            add(&a.name, strings, index);
            if let TypedEncode::String(s) = infer_typed(&a.value) {
                add(&s, strings, index);
            }
        }
        for c in &el.children {
            match c {
                Node::Text(t) => {
                    add(t, strings, index);
                }
                Node::Element(e) => collect(e, strings, index),
            }
        }
    }
    collect(&doc.root, &mut strings, &mut index);

    let pool_bytes = encode_string_pool(&strings, false)?;

    let mut body = Writer::new();
    body.bytes(&pool_bytes);
    if let Some(rmap) = resource_map_chunk(&strings) {
        body.bytes(&rmap);
    }
    encode_element(&doc.root, &mut body, &index, &[])?;

    let mut file = Writer::new();
    file.u16_le(0x0003);
    file.u16_le(8);
    file.u32_le((8 + body.len()) as u32);
    file.bytes(body.as_slice());
    Ok(file.into_vec())
}

/// Well-known android.R.attr resource IDs by attribute name.
/// (Values verified against aapt2 output in real APK manifests;
/// tools such as apksigner locate attributes like minSdkVersion
/// through the resource-map chunk, so omitting it breaks them.)
const ANDROID_ATTR_IDS: &[(&str, u32)] = &[
    ("theme", 0x0101_0000),
    ("label", 0x0101_0001),
    ("icon", 0x0101_0002),
    ("name", 0x0101_0003),
    ("permission", 0x0101_0006),
    ("protectionLevel", 0x0101_0009),
    ("enabled", 0x0101_000E),
    ("exported", 0x0101_0010),
    ("taskAffinity", 0x0101_0012),
    ("stateNotNeeded", 0x0101_0016),
    ("excludeFromRecents", 0x0101_0017),
    ("authorities", 0x0101_0018),
    ("initOrder", 0x0101_001A),
    ("grantUriPermissions", 0x0101_001B),
    ("launchMode", 0x0101_001D),
    ("screenOrientation", 0x0101_001E),
    ("configChanges", 0x0101_001F),
    ("value", 0x0101_0024),
    ("resource", 0x0101_0025),
    ("mimeType", 0x0101_0026),
    ("scheme", 0x0101_0027),
    ("path", 0x0101_002A),
    ("minSdkVersion", 0x0101_020C),
    ("versionCode", 0x0101_021B),
    ("versionName", 0x0101_021C),
    ("targetSdkVersion", 0x0101_0270),
    ("allowBackup", 0x0101_0280),
    ("required", 0x0101_028E),
    ("hardwareAccelerated", 0x0101_02D3),
    ("supportsRtl", 0x0101_03AF),
    ("extractNativeLibs", 0x0101_04EA),
    ("directBootAware", 0x0101_0505),
    ("roundIcon", 0x0101_052C),
    ("appCategory", 0x0101_0545),
    ("compileSdkVersion", 0x0101_0572),
    ("compileSdkVersionCodename", 0x0101_0573),
    ("appComponentFactory", 0x0101_057A),
    ("requiredSplitTypes", 0x0101_064E),
    ("splitTypes", 0x0101_064F),
    ("enableOnBackInvokedCallback", 0x0101_066C),
    ("hasCode", 0x0101_000C),
];

fn resource_map_chunk(strings: &[String]) -> Option<Vec<u8>> {
    let mut ids: Vec<u32> = Vec::new();
    let mut last = 0usize;
    for (i, s) in strings.iter().enumerate() {
        if let Some((_, id)) = ANDROID_ATTR_IDS
            .iter()
            .find(|(name, _)| *name == s.as_str())
        {
            if ids.len() <= i {
                ids.resize(i + 1, 0);
            }
            ids[i] = *id;
            last = i + 1;
        }
    }
    if last == 0 {
        return None;
    }
    ids.truncate(last);
    let mut w = Writer::new();
    w.u16_le(0x0180);
    w.u16_le(8);
    w.u32_le((8 + ids.len() * 4) as u32);
    for id in ids {
        w.u32_le(id);
    }
    Some(w.into_vec())
}

#[derive(Debug, Clone, PartialEq)]
enum TypedEncode {
    String(String),
    Reference(u32),
    AttrReference(u32),
    Boolean(bool),
    IntDec(i32),
    IntHex(u32),
}

fn infer_typed(value: &str) -> TypedEncode {
    if let Some(hex) = value
        .strip_prefix("@0x")
        .or_else(|| value.strip_prefix("@0X"))
    {
        if let Ok(v) = u32::from_str_radix(hex, 16) {
            return TypedEncode::Reference(v);
        }
    }
    if value.starts_with('?') {
        let rest = value.trim_start_matches('?');
        let hex = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X"));
        if let Some(hex) = hex {
            if let Ok(v) = u32::from_str_radix(hex, 16) {
                return TypedEncode::AttrReference(v);
            }
        }
    }
    match value {
        "true" => return TypedEncode::Boolean(true),
        "false" => return TypedEncode::Boolean(false),
        _ => {}
    }
    if is_canonical_decimal(value) {
        if let Ok(v) = value.parse::<i32>() {
            return TypedEncode::IntDec(v);
        }
    }
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        if !hex.is_empty() {
            if let Ok(v) = u32::from_str_radix(hex, 16) {
                // INT_HEX data is a signed 32-bit pattern in files;
                // keep the unsigned bit pattern.
                return TypedEncode::IntHex(v);
            }
        }
    }
    TypedEncode::String(value.to_string())
}

fn is_canonical_decimal(s: &str) -> bool {
    let body = s.strip_prefix('-').unwrap_or(s);
    if body.is_empty() || !body.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    // Reject leading zeros ("007") so such strings stay strings.
    !(body.len() > 1 && body.starts_with('0'))
}

fn encode_element(
    el: &Element,
    w: &mut Writer,
    index: &HashMap<String, u32>,
    active_ns: &[(String, String)],
) -> Result<()> {
    let idx_of = |s: &str| index.get(s).copied().unwrap_or(NO_INDEX);
    let mut ns_stack: Vec<(String, String)> = active_ns.to_vec();
    // namespace start chunks for declarations on this element
    for (pfx, uri) in &el.namespace_decls {
        // chunk: header(8) + line/comment(8) + prefix/uri(8) = 24
        let mut c = Writer::new();
        c.u16_le(0x0100);
        c.u16_le(16);
        c.u32_le(24);
        c.u32_le(0);
        c.u32_le(NO_INDEX);
        c.u32_le(idx_of(pfx));
        c.u32_le(idx_of(uri));
        w.bytes(c.as_slice());
        ns_stack.push((pfx.clone(), uri.clone()));
    }
    // element start
    {
        let mut attrs = Writer::new();
        for a in &el.attributes {
            let ns_idx = match &a.ns_uri {
                Some(uri) => idx_of(uri),
                None => NO_INDEX,
            };
            attrs.u32_le(ns_idx);
            attrs.u32_le(idx_of(&a.name));
            let (raw, dtype, data) = match infer_typed(&a.value) {
                TypedEncode::String(s) => {
                    let i = idx_of(&s);
                    (i, 0x03u8, i)
                }
                TypedEncode::Reference(v) => (NO_INDEX, 0x01, v),
                TypedEncode::AttrReference(v) => (NO_INDEX, 0x02, v),
                TypedEncode::Boolean(b) => (NO_INDEX, 0x12, if b { 1 } else { 0 }),
                TypedEncode::IntDec(v) => (NO_INDEX, 0x10, v as u32),
                TypedEncode::IntHex(v) => (NO_INDEX, 0x11, v),
            };
            attrs.u32_le(raw);
            attrs.u16_le(8);
            attrs.u8(0);
            attrs.u8(dtype);
            attrs.u32_le(data);
        }
        let chunk_size = 36 + attrs.len() as u32;
        w.u16_le(0x0102);
        w.u16_le(16); // headerSize = ResXMLTree_node only; attrExt follows
        w.u32_le(chunk_size);
        w.u32_le(0); // line number
        w.u32_le(NO_INDEX); // comment
        w.u32_le(match &el.ns_uri {
            Some(uri) => idx_of(uri),
            None => NO_INDEX,
        });
        w.u32_le(idx_of(&el.name));
        w.u16_le(20); // attributeStart
        w.u16_le(20); // attributeSize
        w.u16_le(el.attributes.len() as u16);
        w.u16_le(0xFFFF);
        w.u16_le(0);
        w.u16_le(0);
        w.bytes(attrs.as_slice());
    }
    for child in &el.children {
        match child {
            Node::Text(t) => {
                w.u16_le(0x0104);
                w.u16_le(16);
                w.u32_le(20);
                w.u32_le(0);
                w.u32_le(NO_INDEX);
                w.u32_le(idx_of(t));
            }
            Node::Element(e) => encode_element(e, w, index, &ns_stack)?,
        }
    }
    // element end
    w.u16_le(0x0103);
    w.u16_le(16);
    w.u32_le(24);
    w.u32_le(0);
    w.u32_le(NO_INDEX);
    w.u32_le(match &el.ns_uri {
        Some(uri) => idx_of(uri),
        None => NO_INDEX,
    });
    w.u32_le(idx_of(&el.name));
    // namespace end chunks
    for (pfx, uri) in &el.namespace_decls {
        w.u16_le(0x0101);
        w.u16_le(16);
        w.u32_le(24);
        w.u32_le(0);
        w.u32_le(NO_INDEX);
        w.u32_le(idx_of(pfx));
        w.u32_le(idx_of(uri));
    }
    Ok(())
}

// ------------------------------------------------------------------ XML text

struct XmlParser {
    chars: Vec<char>,
    pos: usize,
}

impl XmlParser {
    fn err(&self, msg: impl Into<String>) -> RvError {
        RvError::parse(self.pos, msg.into())
    }
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn bump(&mut self) -> Option<char> {
        let c = self.peek();
        if c.is_some() {
            self.pos += 1;
        }
        c
    }
    fn starts_with(&self, s: &str) -> bool {
        let sc: Vec<char> = s.chars().collect();
        self.chars[self.pos..].starts_with(&sc)
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(c) if c.is_whitespace()) {
            self.pos += 1;
        }
    }
    fn read_name(&mut self) -> Result<String> {
        let mut name = String::new();
        while let Some(c) = self.peek() {
            if c.is_whitespace() || c == '/' || c == '>' || c == '=' || c == '?' || c == '<' {
                break;
            }
            name.push(c);
            self.pos += 1;
        }
        if name.is_empty() {
            return Err(self.err("expected XML name"));
        }
        Ok(name)
    }
    fn decode_entities(&self, text: &str) -> Result<String> {
        if !text.contains('&') {
            return Ok(text.to_string());
        }
        let mut out = String::new();
        let chars: Vec<char> = text.chars().collect();
        let mut i = 0usize;
        while i < chars.len() {
            if chars[i] == '&' {
                let semi = chars[i..]
                    .iter()
                    .position(|c| *c == ';')
                    .map(|p| i + p)
                    .ok_or_else(|| self.err("unterminated XML entity"))?;
                let ent: String = chars[i + 1..semi].iter().collect();
                let rep = match ent.as_str() {
                    "amp" => "&",
                    "lt" => "<",
                    "gt" => ">",
                    "quot" => "\"",
                    "apos" => "'",
                    _ => {
                        if let Some(hex) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X"))
                        {
                            let cp = u32::from_str_radix(hex, 16).map_err(|_| {
                                self.err(format!("invalid character reference &{ent};"))
                            })?;
                            return Ok({
                                out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                                // continue loop by rebuilding remainder
                                let rest: String = chars[semi + 1..].iter().collect();
                                let mut full = out;
                                full.push_str(&self.decode_entities(&rest)?);
                                full
                            });
                        }
                        if let Some(dec) = ent.strip_prefix('#') {
                            let cp: u32 = dec.parse().map_err(|_| {
                                self.err(format!("invalid character reference &{ent};"))
                            })?;
                            out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                            i = semi + 1;
                            continue;
                        }
                        return Err(self.err(format!("unknown XML entity &{ent};")));
                    }
                };
                out.push_str(rep);
                i = semi + 1;
            } else {
                out.push(chars[i]);
                i += 1;
            }
        }
        Ok(out)
    }

    fn parse_quoted(&mut self) -> Result<String> {
        let quote = self
            .bump()
            .ok_or_else(|| self.err("expected quoted attribute value"))?;
        if quote != '"' && quote != '\'' {
            return Err(self.err("attribute value must be quoted"));
        }
        let mut val = String::new();
        loop {
            match self.bump() {
                None => return Err(self.err("unterminated attribute value")),
                Some(c) if c == quote => break,
                Some(c) => {
                    val.push(c);
                    if c == '<' {
                        return Err(self.err("'<' not allowed in attribute value"));
                    }
                }
            }
        }
        self.decode_entities(&val)
    }

    fn parse_element(&mut self, parent_ns: &[(String, String)]) -> Result<Element> {
        // at '<'
        self.bump();
        let raw_name = self.read_name()?;
        let mut attrs_raw: Vec<(String, String)> = Vec::new();
        let self_closing = loop {
            self.skip_ws();
            match self.peek() {
                Some('/') => {
                    self.bump();
                    if self.bump() != Some('>') {
                        return Err(self.err("expected '>' after '/' in empty element"));
                    }
                    break true;
                }
                Some('>') => {
                    self.bump();
                    break false;
                }
                Some(_) => {
                    let aname = self.read_name()?;
                    self.skip_ws();
                    if self.bump() != Some('=') {
                        return Err(self.err(format!("expected '=' after attribute '{aname}'")));
                    }
                    self.skip_ws();
                    let aval = self.parse_quoted()?;
                    attrs_raw.push((aname, aval));
                }
                None => return Err(self.err("unterminated element start tag")),
            }
        };
        // namespaces declared here
        let mut ns_stack: Vec<(String, String)> = parent_ns.to_vec();
        let mut decls_here: Vec<(String, String)> = Vec::new();
        for (aname, aval) in &attrs_raw {
            if let Some(pfx) = aname.strip_prefix("xmlns:") {
                decls_here.push((pfx.to_string(), aval.clone()));
                ns_stack.push((pfx.to_string(), aval.clone()));
            }
        }
        let (prefix, name) = split_qname(&raw_name);
        let ns_uri = prefix.as_ref().and_then(|pfx| {
            ns_stack
                .iter()
                .rev()
                .find(|(p, _)| p == pfx)
                .map(|(_, u)| u.clone())
        });
        let mut attributes = Vec::new();
        for (aname, aval) in &attrs_raw {
            if aname == "xmlns" || aname.starts_with("xmlns:") {
                continue;
            }
            let (apfx, aname_local) = split_qname(aname);
            let auri = apfx.as_ref().and_then(|pfx| {
                ns_stack
                    .iter()
                    .rev()
                    .find(|(p, _)| p == pfx)
                    .map(|(_, u)| u.clone())
            });
            attributes.push(Attribute {
                ns_uri: auri,
                prefix: apfx,
                name: aname_local,
                value: aval.clone(),
            });
        }
        let mut el = Element {
            name,
            ns_uri,
            prefix,
            namespace_decls: decls_here,
            attributes,
            children: Vec::new(),
        };
        if self_closing {
            return Ok(el);
        }
        loop {
            if self.starts_with("</") {
                self.pos += 2;
                let end_name = self.read_name()?;
                self.skip_ws();
                if self.bump() != Some('>') {
                    return Err(self.err("expected '>' in element end tag"));
                }
                if end_name != raw_name {
                    return Err(
                        self.err(format!("end tag </{end_name}> does not match <{raw_name}>"))
                    );
                }
                break;
            } else if self.starts_with("<!--") {
                self.skip_comment()?;
            } else if self.starts_with("<![CDATA[") {
                self.pos += 9;
                let start = self.pos;
                let mut end = start;
                while end + 2 < self.chars.len()
                    && !(self.chars[end] == ']'
                        && self.chars[end + 1] == ']'
                        && self.chars[end + 2] == '>')
                {
                    end += 1;
                }
                if end + 2 >= self.chars.len() {
                    return Err(self.err("unterminated CDATA section"));
                }
                let text: String = self.chars[start..end].iter().collect();
                self.pos = end + 3;
                if !text.is_empty() {
                    el.children.push(Node::Text(text));
                }
            } else if self.peek() == Some('<') {
                let child = self.parse_element(&ns_stack)?;
                el.children.push(Node::Element(child));
            } else if self.peek().is_some() {
                let start = self.pos;
                while let Some(c) = self.peek() {
                    if c == '<' {
                        break;
                    }
                    self.pos += 1;
                }
                let raw_text: String = self.chars[start..self.pos].iter().collect();
                let text = self.decode_entities(&raw_text)?;
                if !text.trim().is_empty() {
                    el.children.push(Node::Text(text));
                }
            } else {
                return Err(self.err("unterminated element"));
            }
        }
        Ok(el)
    }

    fn skip_comment(&mut self) -> Result<()> {
        // at "<!--"
        self.pos += 4;
        loop {
            if self.pos + 2 >= self.chars.len() {
                return Err(self.err("unterminated XML comment"));
            }
            if self.starts_with("-->") {
                self.pos += 3;
                return Ok(());
            }
            self.pos += 1;
        }
    }

    fn skip_processing_instruction(&mut self) -> Result<()> {
        // at "<?"
        self.pos += 2;
        loop {
            if self.pos + 1 >= self.chars.len() {
                return Err(self.err("unterminated processing instruction"));
            }
            if self.starts_with("?>") {
                self.pos += 2;
                return Ok(());
            }
            self.pos += 1;
        }
    }
}

fn split_qname(qname: &str) -> (Option<String>, String) {
    match qname.split_once(':') {
        Some((pfx, local)) => (Some(pfx.to_string()), local.to_string()),
        None => (None, qname.to_string()),
    }
}

/// Parse XML text (the subset produced by the AXML decoder, plus
/// general well-formed simple XML) into a document tree.
pub fn parse_xml_text(text: &str) -> Result<XmlDocument> {
    let mut p = XmlParser {
        chars: text.chars().collect(),
        pos: 0,
    };
    let root = loop {
        p.skip_ws();
        if p.starts_with("<?") {
            p.skip_processing_instruction()?;
        } else if p.starts_with("<!--") {
            p.skip_comment()?;
        } else if p.starts_with("<!DOCTYPE") || p.starts_with("<!doctype") {
            // skip to closing '>' (no internal subset support needed here)
            while let Some(c) = p.bump() {
                if c == '>' {
                    break;
                }
            }
        } else if p.peek() == Some('<') {
            break p.parse_element(&[])?;
        } else if p.peek().is_none() {
            return Err(p.err("empty XML document"));
        } else {
            return Err(p.err("expected '<' at start of XML document"));
        }
    };
    Ok(XmlDocument {
        root,
        resource_ids: Vec::new(),
    })
}

/// Parse XML text and encode it directly to binary AXML.
pub fn encode_xml_text(text: &str) -> Result<Vec<u8>> {
    encode(&parse_xml_text(text)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::axml::decoder::decode;

    #[test]
    fn infer_typed_cases() {
        assert_eq!(
            infer_typed("@0x7f0f0005"),
            TypedEncode::Reference(0x7f0f0005)
        );
        assert_eq!(infer_typed("true"), TypedEncode::Boolean(true));
        assert_eq!(infer_typed("false"), TypedEncode::Boolean(false));
        assert_eq!(infer_typed("42"), TypedEncode::IntDec(42));
        assert_eq!(infer_typed("-3"), TypedEncode::IntDec(-3));
        assert_eq!(infer_typed("007"), TypedEncode::String("007".into()));
        assert_eq!(infer_typed("0x1f"), TypedEncode::IntHex(0x1f));
        assert_eq!(infer_typed("16dp"), TypedEncode::String("16dp".into()));
        assert_eq!(
            infer_typed("com.example"),
            TypedEncode::String("com.example".into())
        );
    }

    #[test]
    fn encode_decode_roundtrip_text() {
        let xml = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
                   <manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" package=\"com.example.test\" android:versionCode=\"42\">\n\
                   \x20 <uses-sdk android:minSdkVersion=\"24\" />\n\
                   \x20 <application android:label=\"My App\" android:debuggable=\"true\" />\n\
                   </manifest>\n";
        let bytes = encode_xml_text(xml).unwrap();
        let doc = decode(&bytes).unwrap();
        let text = doc.to_text();
        assert!(text.contains("package=\"com.example.test\""), "{text}");
        assert!(text.contains("android:versionCode=\"42\""), "{text}");
        assert!(text.contains("android:minSdkVersion=\"24\""), "{text}");
        assert!(text.contains("android:debuggable=\"true\""), "{text}");
        assert!(text.contains("xmlns:android="), "{text}");
        // second round trip is text-stable
        let bytes2 = encode_xml_text(&text).unwrap();
        let text2 = decode(&bytes2).unwrap().to_text();
        assert_eq!(text, text2);
    }

    #[test]
    fn text_nodes_and_entities() {
        let xml = "<a><b>hello &amp; &lt;world&gt;</b><c /></a>";
        let doc = parse_xml_text(xml).unwrap();
        let bytes = encode(&doc).unwrap();
        let back = decode(&bytes).unwrap().to_text();
        assert!(back.contains("hello &amp; &lt;world&gt;"), "{back}");
    }

    #[test]
    fn malformed_xml_errors() {
        assert!(parse_xml_text("").is_err());
        assert!(parse_xml_text("<a><b></a>").is_err());
        assert!(parse_xml_text("<a x=1></a>").is_err());
        assert!(parse_xml_text("<a>&bogus;</a>").is_err());
        assert!(parse_xml_text("<a>").is_err());
        assert!(parse_xml_text("plain text").is_err());
    }
}
