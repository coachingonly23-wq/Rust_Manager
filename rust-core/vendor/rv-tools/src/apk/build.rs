use crate::apk::archive::{write_zip, ZipWriteEntry};
use crate::core::writer::Writer;
use crate::dex::DexFile;
use crate::error::{Result, RvError};
use crate::signer::sha1::sha1;
use crate::smali::assembler::{assemble_with_labels, AssembleOptions, RefResolver};
use crate::smali::parser::{
    AnnotationValue, BodyItem, DebugEventKind, Operand, Payload, SmaliAnnotation, SmaliFile,
    SmaliMethod,
};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

const NO_INDEX: u32 = 0xFFFF_FFFF;

// ------------------------------------------------------------ small helpers

fn access_bit(token: &str) -> Option<u32> {
    Some(match token {
        "public" => 0x1,
        "private" => 0x2,
        "protected" => 0x4,
        "static" => 0x8,
        "final" => 0x10,
        "synchronized" => 0x20,
        "volatile" | "bridge" => 0x40,
        "transient" | "varargs" => 0x80,
        "native" => 0x100,
        "interface" => 0x200,
        "abstract" => 0x400,
        "strictfp" => 0x800,
        "synthetic" => 0x1000,
        "annotation" => 0x2000,
        "enum" => 0x4000,
        "constructor" => 0x10000,
        "declared_synchronized" => 0x20000,
        _ => return None,
    })
}

fn flags_from_tokens(tokens: &[String], what: &str) -> Result<u32> {
    let mut flags = 0u32;
    for t in tokens {
        let bit = access_bit(t).ok_or_else(|| {
            RvError::invalid_data(format!("unknown access token '{t}' in {what}"))
        })?;
        flags |= bit;
    }
    Ok(flags)
}

fn write_uleb128(w: &mut Writer, mut v: u64) {
    loop {
        let b = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            w.u8(b);
            break;
        }
        w.u8(b | 0x80);
    }
}

fn write_sleb128(w: &mut Writer, mut v: i64) {
    loop {
        let b = (v & 0x7F) as u8;
        v >>= 7;
        let sign_bit = b & 0x40 != 0;
        if (v == 0 && !sign_bit) || (v == -1 && sign_bit) {
            w.u8(b);
            break;
        }
        w.u8(b | 0x80);
    }
}

fn uleb_len(mut v: u64) -> usize {
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

fn align4(pos: usize) -> usize {
    (pos + 3) & !3
}

/// Split a proto descriptor string "(params)ret" into params and ret.
pub fn split_proto_desc(proto: &str) -> Result<(Vec<String>, String)> {
    let chars: Vec<char> = proto.chars().collect();
    if chars.first() != Some(&'(') {
        return Err(RvError::invalid_data(format!(
            "proto descriptor '{proto}' does not start with '('"
        )));
    }
    let mut i = 1usize;
    let mut params = Vec::new();
    while i < chars.len() && chars[i] != ')' {
        let start = i;
        if chars[i] == 'L' {
            while i < chars.len() && chars[i] != ';' {
                i += 1;
            }
            if i >= chars.len() {
                return Err(RvError::invalid_data(format!(
                    "unterminated type in proto '{proto}'"
                )));
            }
            i += 1;
        } else if chars[i] == '[' {
            while i < chars.len() && chars[i] == '[' {
                i += 1;
            }
            if i < chars.len() && chars[i] == 'L' {
                while i < chars.len() && chars[i] != ';' {
                    i += 1;
                }
                if i >= chars.len() {
                    return Err(RvError::invalid_data(format!(
                        "unterminated array type in proto '{proto}'"
                    )));
                }
                i += 1;
            } else if i < chars.len() {
                i += 1;
            } else {
                return Err(RvError::invalid_data(format!(
                    "unterminated array type in proto '{proto}'"
                )));
            }
        } else {
            i += 1;
        }
        params.push(chars[start..i].iter().collect::<String>());
    }
    if i >= chars.len() {
        return Err(RvError::invalid_data(format!(
            "proto descriptor '{proto}' has no ')'"
        )));
    }
    i += 1; // ')'
    let ret: String = chars[i..].iter().collect();
    if ret.is_empty() {
        return Err(RvError::invalid_data(format!(
            "proto descriptor '{proto}' has no return type"
        )));
    }
    Ok((params, ret))
}

fn proto_display(params: &[String], ret: &str) -> String {
    format!("({}){}", params.join(""), ret)
}

fn shorty_desc(params: &[String], ret: &str) -> String {
    fn shorty_of(t: &str) -> char {
        match t.chars().next() {
            Some('L') | Some('[') => 'L',
            Some(c) => c,
            None => 'V',
        }
    }
    let mut s = String::new();
    s.push(shorty_of(ret));
    for p in params {
        s.push(shorty_of(p));
    }
    s
}

fn type_words(desc: &str) -> u32 {
    match desc {
        "J" | "D" => 2,
        _ => 1,
    }
}

// ------------------------------------------------------------ builder model

#[derive(Debug, Clone)]
struct FieldBuilt {
    name: String,
    ty: String,
    access: u32,
    is_static: bool,
    field_idx: u32,
    annotations: Vec<crate::smali::parser::SmaliAnnotation>,
    initial: Option<crate::smali::parser::AnnotationValue>,
}

#[derive(Debug, Clone)]
struct MethodBuilt {
    name: String,
    params: Vec<String>,
    ret: String,
    access: u32,
    has_code: bool,
    body: Vec<BodyItem>,
    tries: Vec<crate::smali::parser::SmaliTry>,
    registers: Option<u32>,
    method_idx: u32,
    assembled_units: Vec<u16>,
    ins_size: u16,
    outs_size: u16,
    try_items: Vec<(u32, u16, usize)>, // start, count, handler index
    handlers: Vec<Handler>,
    handler_blob: Vec<u8>,
    handler_offsets: Vec<usize>,
    param_names: Vec<Option<String>>,
    param_annotations: Vec<Vec<crate::smali::parser::SmaliAnnotation>>,
    annotations: Vec<crate::smali::parser::SmaliAnnotation>,
    debug_events: Vec<crate::smali::parser::DebugDirective>,
    item_addrs: Vec<u32>,
    param_base: u32,
    debug_bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
struct Handler {
    pairs: Vec<(u32, u32)>, // (type_idx, address)
    catch_all: Option<u32>,
}

#[derive(Debug, Clone)]
struct ClassBuilt {
    desc: String,
    super_desc: Option<String>,
    interfaces: Vec<String>,
    source: Option<String>,
    access: u32,
    fields: Vec<FieldBuilt>,
    methods: Vec<MethodBuilt>,
    class_annotations: Vec<crate::smali::parser::SmaliAnnotation>,
}

struct BuilderResolver<'a> {
    strings: &'a HashMap<String, u32>,
    types: &'a HashMap<String, u32>,
    fields: &'a HashMap<(String, String, String), u32>,
    methods: &'a HashMap<(String, String, String), u32>,
    protos: &'a HashMap<String, u32>,
}

impl RefResolver for BuilderResolver<'_> {
    fn string_idx(&self, s: &str) -> Result<u32> {
        self.strings
            .get(s)
            .copied()
            .ok_or_else(|| RvError::invalid_data(format!("string '{s}' not collected")))
    }
    fn type_idx(&self, desc: &str) -> Result<u32> {
        self.types
            .get(desc)
            .copied()
            .ok_or_else(|| RvError::invalid_data(format!("type '{desc}' not collected")))
    }
    fn field_idx(&self, owner: &str, name: &str, ty: &str) -> Result<u32> {
        self.fields
            .get(&(owner.to_string(), name.to_string(), ty.to_string()))
            .copied()
            .ok_or_else(|| {
                RvError::invalid_data(format!("field {owner}->{name}:{ty} not collected"))
            })
    }
    fn method_idx(&self, owner: &str, name: &str, proto: &str) -> Result<u32> {
        self.methods
            .get(&(owner.to_string(), name.to_string(), proto.to_string()))
            .copied()
            .ok_or_else(|| {
                RvError::invalid_data(format!("method {owner}->{name}{proto} not collected"))
            })
    }
    fn proto_idx(&self, proto: &str) -> Result<u32> {
        self.protos
            .get(proto)
            .copied()
            .ok_or_else(|| RvError::invalid_data(format!("proto '{proto}' not collected")))
    }
}

fn collect_operand(
    op: &Operand,
    strings: &mut HashSet<String>,
    types: &mut HashSet<String>,
    protos: &mut HashSet<(Vec<String>, String)>,
    fields: &mut HashSet<(String, String, String)>,
    methods: &mut HashSet<(String, String, String)>,
) -> Result<()> {
    fn add_type(t: &str, strings: &mut HashSet<String>, types: &mut HashSet<String>) {
        strings.insert(t.to_string());
        types.insert(t.to_string());
    }
    fn add_proto(
        params: &[String],
        ret: &str,
        strings: &mut HashSet<String>,
        types: &mut HashSet<String>,
        protos: &mut HashSet<(Vec<String>, String)>,
    ) {
        for p in params {
            add_type(p, strings, types);
        }
        add_type(ret, strings, types);
        strings.insert(shorty_desc(params, ret));
        protos.insert((params.to_vec(), ret.to_string()));
    }
    match op {
        Operand::Str(s) => {
            strings.insert(s.clone());
        }
        Operand::Type(t) => add_type(t, strings, types),
        Operand::Field { owner, name, ty } => {
            add_type(owner, strings, types);
            add_type(ty, strings, types);
            strings.insert(name.clone());
            fields.insert((owner.clone(), name.clone(), ty.clone()));
        }
        Operand::Method { owner, name, proto } => {
            add_type(owner, strings, types);
            strings.insert(name.clone());
            let (params, ret) = split_proto_desc(proto)?;
            add_proto(&params, &ret, strings, types, protos);
            methods.insert((owner.clone(), name.clone(), proto.clone()));
        }
        Operand::Proto(p) => {
            let (params, ret) = split_proto_desc(p)?;
            add_proto(&params, &ret, strings, types, protos);
        }
        _ => {}
    }
    Ok(())
}

fn collect_annotation_value(
    v: &AnnotationValue,
    strings: &mut HashSet<String>,
    types: &mut HashSet<String>,
    protos: &mut HashSet<(Vec<String>, String)>,
    fields: &mut HashSet<(String, String, String)>,
    methods: &mut HashSet<(String, String, String)>,
) -> Result<()> {
    fn add_type(t: &str, strings: &mut HashSet<String>, types: &mut HashSet<String>) {
        strings.insert(t.to_string());
        types.insert(t.to_string());
    }
    match v {
        AnnotationValue::Lit(_) => {}
        AnnotationValue::Str(s) => {
            strings.insert(s.clone());
        }
        AnnotationValue::Type(t) => add_type(t, strings, types),
        AnnotationValue::FieldRef { owner, name, ty } => {
            add_type(owner, strings, types);
            add_type(ty, strings, types);
            strings.insert(name.clone());
            fields.insert((owner.clone(), name.clone(), ty.clone()));
        }
        AnnotationValue::MethodRef { owner, name, proto } => {
            add_type(owner, strings, types);
            strings.insert(name.clone());
            let (params, ret) = split_proto_desc(proto)?;
            for p in &params {
                add_type(p, strings, types);
            }
            add_type(&ret, strings, types);
            strings.insert(shorty_desc(&params, &ret));
            protos.insert((params, ret));
            methods.insert((owner.clone(), name.clone(), proto.clone()));
        }
        AnnotationValue::Array(items) => {
            for it in items {
                collect_annotation_value(it, strings, types, protos, fields, methods)?;
            }
        }
        AnnotationValue::Annotation(ann) => {
            collect_annotation(ann, strings, types, protos, fields, methods)?;
        }
    }
    Ok(())
}

fn collect_annotation(
    ann: &SmaliAnnotation,
    strings: &mut HashSet<String>,
    types: &mut HashSet<String>,
    protos: &mut HashSet<(Vec<String>, String)>,
    fields: &mut HashSet<(String, String, String)>,
    methods: &mut HashSet<(String, String, String)>,
) -> Result<()> {
    strings.insert(ann.type_desc.clone());
    types.insert(ann.type_desc.clone());
    for (name, v) in &ann.elements {
        strings.insert(name.clone());
        collect_annotation_value(v, strings, types, protos, fields, methods)?;
    }
    Ok(())
}

fn encode_handler_blob(handlers: &[Handler]) -> Vec<u8> {
    let mut w = Writer::new();
    write_uleb128(&mut w, handlers.len() as u64);
    for h in handlers {
        let size: i64 = if h.catch_all.is_some() {
            -(h.pairs.len() as i64)
        } else {
            h.pairs.len() as i64
        };
        write_sleb128(&mut w, size);
        for (type_idx, addr) in &h.pairs {
            write_uleb128(&mut w, *type_idx as u64);
            write_uleb128(&mut w, *addr as u64);
        }
        if size <= 0 {
            write_uleb128(&mut w, h.catch_all.unwrap_or(0) as u64);
        }
    }
    w.into_vec()
}

fn handler_blob_offsets(handlers: &[Handler]) -> Vec<usize> {
    // Offset of each handler entry from the start of the blob.
    let mut offsets = Vec::with_capacity(handlers.len());
    let mut pos = uleb_len(handlers.len() as u64);
    for h in handlers {
        offsets.push(pos);
        let mut tmp = Writer::new();
        let size: i64 = if h.catch_all.is_some() {
            -(h.pairs.len() as i64)
        } else {
            h.pairs.len() as i64
        };
        write_sleb128(&mut tmp, size);
        for (type_idx, addr) in &h.pairs {
            write_uleb128(&mut tmp, *type_idx as u64);
            write_uleb128(&mut tmp, *addr as u64);
        }
        if size <= 0 {
            write_uleb128(&mut tmp, h.catch_all.unwrap_or(0) as u64);
        }
        pos += tmp.len();
    }
    offsets
}

struct AnnEncCtx<'a> {
    resolver: &'a BuilderResolver<'a>,
    classes: &'a [ClassBuilt],
}

fn lookup_field<'a>(classes: &'a [ClassBuilt], owner: &str, name: &str) -> Option<&'a FieldBuilt> {
    classes
        .iter()
        .find(|c| c.desc == owner)
        .and_then(|c| c.fields.iter().find(|f| f.name == name))
}

fn encode_signed_value(v: i64, ty: u8) -> Vec<u8> {
    let bytes = v.to_le_bytes();
    let mut len = 8usize;
    while len > 1 {
        let last = bytes[len - 1];
        let prev = bytes[len - 2];
        if (last == 0 && (prev & 0x80) == 0) || (last == 0xFF && (prev & 0x80) != 0) {
            len -= 1;
        } else {
            break;
        }
    }
    let mut out = vec![(((len - 1) as u8) << 5) | ty];
    out.extend_from_slice(&bytes[..len]);
    out
}

fn encode_unsigned_value(v: u32, ty: u8) -> Vec<u8> {
    let bytes = v.to_le_bytes();
    let mut len = 4usize;
    while len > 1 && bytes[len - 1] == 0 {
        len -= 1;
    }
    let mut out = vec![(((len - 1) as u8) << 5) | ty];
    out.extend_from_slice(&bytes[..len]);
    out
}

fn encode_float_value(bits: u32) -> Vec<u8> {
    let be = bits.to_be_bytes();
    let last_nonzero = be.iter().rposition(|b| *b != 0).unwrap_or(0);
    let n = last_nonzero + 1;
    let low = bits >> (8 * (4 - n));
    let mut out = vec![(((n - 1) as u8) << 5) | 0x10];
    out.extend_from_slice(&low.to_le_bytes()[..n]);
    out
}

fn encode_double_value(bits: u64) -> Vec<u8> {
    let be = bits.to_be_bytes();
    let last_nonzero = be.iter().rposition(|b| *b != 0).unwrap_or(0);
    let n = last_nonzero + 1;
    let low = bits >> (8 * (8 - n));
    let mut out = vec![(((n - 1) as u8) << 5) | 0x11];
    out.extend_from_slice(&low.to_le_bytes()[..n]);
    out
}

fn parse_f32_raw(raw: &str) -> Result<f32> {
    let s = raw.strip_suffix(['f', 'F']).unwrap_or(raw);
    s.parse::<f32>()
        .map_err(|_| RvError::invalid_data(format!("invalid float literal '{raw}'")))
}

fn parse_f64_raw(raw: &str) -> Result<f64> {
    let s = raw.strip_suffix(['d', 'D']).unwrap_or(raw);
    s.parse::<f64>()
        .map_err(|_| RvError::invalid_data(format!("invalid double literal '{raw}'")))
}

fn encode_lit_value(raw: &str, expected: Option<&str>, ctx: &AnnEncCtx) -> Result<Vec<u8>> {
    let _ = ctx;
    if raw == "null" {
        return Ok(vec![0x1E]);
    }
    if let Some(exp) = expected {
        match exp {
            "Z" => {
                let v = raw == "true"
                    || crate::smali::lexer::parse_int_literal(raw)
                        .map(|n| n != 0)
                        .unwrap_or(false);
                return Ok(vec![(((v as u8) << 5) | 0x1F) as u8]);
            }
            "B" => {
                let v = crate::smali::lexer::parse_int_literal(raw)?;
                return Ok(vec![0x00, v as i8 as u8]);
            }
            "S" => {
                let v = crate::smali::lexer::parse_int_literal(raw)?;
                return Ok(encode_signed_value(v, 0x02));
            }
            "C" => {
                let v = crate::smali::lexer::parse_int_literal(raw)?;
                return Ok(encode_unsigned_value(v as u32, 0x03));
            }
            "I" => {
                let v = crate::smali::lexer::parse_int_literal(raw)?;
                return Ok(encode_signed_value(v, 0x04));
            }
            "J" => {
                let v = crate::smali::lexer::parse_int_literal(raw)?;
                return Ok(encode_signed_value(v, 0x06));
            }
            "F" => {
                let f = parse_f32_raw(raw)?;
                return Ok(encode_float_value(f.to_bits()));
            }
            "D" => {
                let f = parse_f64_raw(raw)?;
                return Ok(encode_double_value(f.to_bits()));
            }
            // Disassembler renders method-handle/type indices as hex
            // literals; recover the reference value kinds here.
            "Ljava/lang/invoke/MethodHandle;" => {
                let v = crate::smali::lexer::parse_int_literal(raw)?;
                return Ok(encode_unsigned_value(v as u32, 0x16));
            }
            "Ljava/lang/invoke/MethodType;" => {
                let v = crate::smali::lexer::parse_int_literal(raw)?;
                return Ok(encode_unsigned_value(v as u32, 0x15));
            }
            _ => {}
        }
    }
    // Heuristic inference from the literal form.
    match raw {
        "true" => return Ok(vec![(1u8 << 5) | 0x1F]),
        "false" => return Ok(vec![0x1F]),
        _ => {}
    }
    let lower = raw.to_lowercase();
    let is_hex = lower.starts_with("0x") || lower.starts_with("-0x");
    if !is_hex {
        if raw.ends_with(['f', 'F']) {
            return Ok(encode_float_value(parse_f32_raw(raw)?.to_bits()));
        }
        if raw.ends_with(['d', 'D']) {
            return Ok(encode_double_value(parse_f64_raw(raw)?.to_bits()));
        }
    }
    if (raw.ends_with('L') || raw.ends_with('l'))
        && crate::smali::lexer::parse_int_literal(raw).is_ok()
    {
        let v = crate::smali::lexer::parse_int_literal(raw)?;
        return Ok(encode_signed_value(v, 0x06));
    }
    match crate::smali::lexer::parse_int_literal(raw) {
        Ok(v) => Ok(encode_signed_value(v, 0x04)),
        Err(_) => {
            let f = parse_f64_raw(raw)?;
            Ok(encode_double_value(f.to_bits()))
        }
    }
}

fn encode_annotation_value(
    v: &AnnotationValue,
    expected: Option<&str>,
    ctx: &AnnEncCtx,
) -> Result<Vec<u8>> {
    Ok(match v {
        AnnotationValue::Lit(raw) => encode_lit_value(raw, expected, ctx)?,
        AnnotationValue::Str(s) => encode_unsigned_value(ctx.resolver.string_idx(s)?, 0x17),
        AnnotationValue::Type(t) => encode_unsigned_value(ctx.resolver.type_idx(t)?, 0x18),
        AnnotationValue::FieldRef { owner, name, ty } => {
            let idx = ctx.resolver.field_idx(owner, name, ty)?;
            let is_enum = lookup_field(ctx.classes, owner, name)
                .map(|f| f.access & 0x4000 != 0)
                .unwrap_or(false);
            encode_unsigned_value(idx, if is_enum { 0x1B } else { 0x19 })
        }
        AnnotationValue::MethodRef { owner, name, proto } => {
            encode_unsigned_value(ctx.resolver.method_idx(owner, name, proto)?, 0x1A)
        }
        AnnotationValue::Array(items) => {
            let comp = expected.and_then(|e| e.strip_prefix('['));
            let mut out = vec![0x1C];
            let mut tmp = Writer::new();
            write_uleb128(&mut tmp, items.len() as u64);
            out.extend_from_slice(tmp.as_slice());
            for it in items {
                out.extend_from_slice(&encode_annotation_value(it, comp, ctx)?);
            }
            out
        }
        AnnotationValue::Annotation(nested) => {
            let mut out = vec![0x1D];
            out.extend_from_slice(&encode_encoded_annotation(nested, ctx)?);
            out
        }
    })
}

fn encode_encoded_annotation(ann: &SmaliAnnotation, ctx: &AnnEncCtx) -> Result<Vec<u8>> {
    let type_idx = ctx.resolver.type_idx(&ann.type_desc)?;
    let mut elems: Vec<(u32, &String, &AnnotationValue)> = Vec::new();
    for (name, value) in &ann.elements {
        elems.push((ctx.resolver.string_idx(name)?, name, value));
    }
    elems.sort_by_key(|e| e.0);
    let mut w = Writer::new();
    write_uleb128(&mut w, type_idx as u64);
    write_uleb128(&mut w, elems.len() as u64);
    for (_, name, value) in elems {
        write_uleb128(&mut w, ctx.resolver.string_idx(name)? as u64);
        let expected = lookup_field(ctx.classes, &ann.type_desc, name).map(|f| f.ty.as_str());
        w.bytes(&encode_annotation_value(value, expected, ctx)?);
    }
    Ok(w.into_vec())
}

fn annotation_item_bytes(ann: &SmaliAnnotation, ctx: &AnnEncCtx) -> Result<Vec<u8>> {
    let vis: u8 = match ann.visibility.as_str() {
        "build" => 0,
        "runtime" => 1,
        "system" => 2,
        other => {
            return Err(RvError::invalid_data(format!(
                "unknown annotation visibility '{other}'"
            )))
        }
    };
    let mut out = vec![vis];
    out.extend_from_slice(&encode_encoded_annotation(ann, ctx)?);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    Ok(out)
}

fn aligned_param_names(m: &MethodBuilt) -> Vec<Option<String>> {
    let mut names = m.param_names.clone();
    if m.access & 0x8 == 0 && names.len() == m.params.len() + 1 {
        names.remove(0);
    }
    names.resize(m.params.len(), None);
    names.truncate(m.params.len());
    names
}

fn aligned_param_annotations(m: &MethodBuilt) -> Vec<Vec<SmaliAnnotation>> {
    let mut lists = m.param_annotations.clone();
    if m.access & 0x8 == 0 && lists.len() == m.params.len() + 1 {
        lists.remove(0);
    }
    lists.resize_with(m.params.len(), Vec::new);
    lists.truncate(m.params.len());
    lists
}

fn resolve_reg_raw(raw: &str, param_base: u32) -> Result<u32> {
    if let Some(n) = raw.strip_prefix('v') {
        n.parse::<u32>()
            .map_err(|_| RvError::invalid_data(format!("bad register '{raw}' in debug data")))
    } else if let Some(n) = raw.strip_prefix('p') {
        let n: u32 = n
            .parse()
            .map_err(|_| RvError::invalid_data(format!("bad register '{raw}' in debug data")))?;
        param_base
            .checked_add(n)
            .ok_or_else(|| RvError::invalid_data("param register overflow in debug data"))
    } else {
        Err(RvError::invalid_data(format!(
            "bad register '{raw}' in debug data"
        )))
    }
}

fn encode_debug_info(
    m: &MethodBuilt,
    string_map: &HashMap<String, u32>,
    type_map: &HashMap<String, u32>,
) -> Result<Vec<u8>> {
    let aligned_names = aligned_param_names(m);
    let any_name = aligned_names.iter().any(|n| n.is_some());
    if m.debug_events.is_empty() && !any_name {
        return Ok(Vec::new());
    }
    let line_start: u32 = m
        .debug_events
        .iter()
        .find_map(|e| match &e.kind {
            DebugEventKind::Line(n) => Some(*n),
            _ => None,
        })
        .unwrap_or(1);
    let mut w = Writer::new();
    write_uleb128(&mut w, line_start as u64);
    write_uleb128(&mut w, aligned_names.len() as u64);
    for n in &aligned_names {
        match n {
            Some(s) => {
                let idx = string_map.get(s).copied().ok_or_else(|| {
                    RvError::invalid_data(format!("debug param name '{s}' not in string pool"))
                })?;
                write_uleb128(&mut w, idx as u64 + 1);
            }
            None => write_uleb128(&mut w, 0),
        }
    }
    let addr_for = |at_item: usize| -> u32 {
        if at_item < m.item_addrs.len() {
            m.item_addrs[at_item]
        } else {
            m.assembled_units.len() as u32
        }
    };
    let mut events: Vec<&crate::smali::parser::DebugDirective> = m.debug_events.iter().collect();
    events.sort_by_key(|e| e.at_item);
    let mut cur_addr: u32 = 0;
    let mut cur_line: i64 = line_start as i64;
    let advance_pc = |w: &mut Writer, cur_addr: &mut u32, target: u32| -> Result<()> {
        if target < *cur_addr {
            return Err(RvError::invalid_data(
                "debug events out of order (address goes backwards)",
            ));
        }
        if target > *cur_addr {
            w.u8(0x01);
            write_uleb128(w, (target - *cur_addr) as u64);
            *cur_addr = target;
        }
        Ok(())
    };
    for ev in events {
        let target = addr_for(ev.at_item);
        match &ev.kind {
            DebugEventKind::Line(n) => {
                advance_pc(&mut w, &mut cur_addr, target)?;
                if *n as i64 != cur_line {
                    w.u8(0x02);
                    write_sleb128(&mut w, *n as i64 - cur_line);
                    cur_line = *n as i64;
                }
                w.u8(0x0E); // special opcode: pc += 0, line += 0 (emit position)
            }
            DebugEventKind::StartLocal { reg, name, ty, sig } => {
                advance_pc(&mut w, &mut cur_addr, target)?;
                let regnum = resolve_reg_raw(reg, m.param_base)?;
                w.u8(if sig.is_some() { 0x04 } else { 0x03 });
                write_uleb128(&mut w, regnum as u64);
                match name {
                    Some(s) => {
                        let idx = string_map.get(s).copied().ok_or_else(|| {
                            RvError::invalid_data(format!(
                                "debug local name '{s}' not in string pool"
                            ))
                        })?;
                        write_uleb128(&mut w, idx as u64 + 1);
                    }
                    None => write_uleb128(&mut w, 0),
                }
                match ty {
                    Some(t) => {
                        let idx = type_map.get(t).copied().ok_or_else(|| {
                            RvError::invalid_data(format!(
                                "debug local type '{t}' not in type pool"
                            ))
                        })?;
                        write_uleb128(&mut w, idx as u64 + 1);
                    }
                    None => write_uleb128(&mut w, 0),
                }
                if let Some(s) = sig {
                    let idx = string_map.get(s).copied().ok_or_else(|| {
                        RvError::invalid_data(format!(
                            "debug local signature '{s}' not in string pool"
                        ))
                    })?;
                    write_uleb128(&mut w, idx as u64 + 1);
                }
            }
            DebugEventKind::EndLocal { reg } => {
                advance_pc(&mut w, &mut cur_addr, target)?;
                w.u8(0x05);
                write_uleb128(&mut w, resolve_reg_raw(reg, m.param_base)? as u64);
            }
            DebugEventKind::RestartLocal { reg } => {
                advance_pc(&mut w, &mut cur_addr, target)?;
                w.u8(0x06);
                write_uleb128(&mut w, resolve_reg_raw(reg, m.param_base)? as u64);
            }
            DebugEventKind::Prologue => {
                advance_pc(&mut w, &mut cur_addr, target)?;
                w.u8(0x07);
            }
            DebugEventKind::Epilogue => {
                advance_pc(&mut w, &mut cur_addr, target)?;
                w.u8(0x08);
            }
            DebugEventKind::SetFile(s) => {
                advance_pc(&mut w, &mut cur_addr, target)?;
                let idx = string_map.get(s).copied().ok_or_else(|| {
                    RvError::invalid_data(format!("debug file name '{s}' not in string pool"))
                })?;
                w.u8(0x09);
                write_uleb128(&mut w, idx as u64 + 1);
            }
        }
        cur_addr = target;
    }
    w.u8(0x00); // DBG_END_SEQUENCE
    Ok(w.into_vec())
}

fn assign_aligned(cursor: &mut usize, bytes: &[u8], store: &mut Vec<(u32, Vec<u8>)>) -> u32 {
    *cursor = align4(*cursor);
    let off = *cursor as u32;
    *cursor += bytes.len();
    store.push((off, bytes.to_vec()));
    off
}

/// Build a complete `.dex` file from parsed smali classes.
pub fn build_dex(files: &[SmaliFile]) -> Result<Vec<u8>> {
    if files.is_empty() {
        return Err(RvError::invalid_argument(
            "cannot build a DEX with no classes",
        ));
    }
    // ---- prelim class model
    let mut classes: Vec<ClassBuilt> = Vec::new();
    let mut seen_classes: HashSet<String> = HashSet::new();
    for f in files {
        if f.class_desc.is_empty() {
            return Err(RvError::invalid_data("smali file without .class directive"));
        }
        if !seen_classes.insert(f.class_desc.clone()) {
            return Err(RvError::invalid_data(format!(
                "duplicate class definition for {}",
                f.class_desc
            )));
        }
        let mut methods: Vec<MethodBuilt> = Vec::new();
        for m in &f.methods {
            methods.push(method_from_smali(m)?);
        }
        let mut fields_built: Vec<FieldBuilt> = Vec::new();
        for fld in &f.fields {
            let access = flags_from_tokens(&fld.access, &format!(".field {}", fld.name))?;
            fields_built.push(FieldBuilt {
                name: fld.name.clone(),
                ty: fld.ty.clone(),
                access,
                is_static: access & 0x8 != 0,
                field_idx: 0,
                annotations: fld.annotations.clone(),
                initial: fld.initial.clone(),
            });
        }
        let class_access = flags_from_tokens(&f.class_access, &format!(".class {}", f.class_desc))?;
        classes.push(ClassBuilt {
            desc: f.class_desc.clone(),
            super_desc: f.super_desc.clone(),
            interfaces: f.interfaces.clone(),
            source: f.source.clone(),
            access: class_access,
            fields: fields_built,
            methods,
            class_annotations: f.class_annotations.clone(),
        });
    }

    // ---- collect pools
    let mut strings_set: HashSet<String> = HashSet::new();
    let mut types_set: HashSet<String> = HashSet::new();
    let mut protos_set: HashSet<(Vec<String>, String)> = HashSet::new();
    let mut fields_set: HashSet<(String, String, String)> = HashSet::new();
    let mut methods_set: HashSet<(String, String, String)> = HashSet::new();
    let add_type = |t: &str, strings: &mut HashSet<String>, types: &mut HashSet<String>| {
        strings.insert(t.to_string());
        types.insert(t.to_string());
    };
    for c in &classes {
        add_type(&c.desc, &mut strings_set, &mut types_set);
        if let Some(s) = &c.super_desc {
            add_type(s, &mut strings_set, &mut types_set);
        }
        for i in &c.interfaces {
            add_type(i, &mut strings_set, &mut types_set);
        }
        if let Some(src) = &c.source {
            strings_set.insert(src.clone());
        }
        for ann in &c.class_annotations {
            collect_annotation(
                ann,
                &mut strings_set,
                &mut types_set,
                &mut protos_set,
                &mut fields_set,
                &mut methods_set,
            )?;
        }
        for fld in &c.fields {
            add_type(&fld.ty, &mut strings_set, &mut types_set);
            strings_set.insert(fld.name.clone());
            fields_set.insert((c.desc.clone(), fld.name.clone(), fld.ty.clone()));
            for ann in &fld.annotations {
                collect_annotation(
                    ann,
                    &mut strings_set,
                    &mut types_set,
                    &mut protos_set,
                    &mut fields_set,
                    &mut methods_set,
                )?;
            }
            if let Some(init) = &fld.initial {
                if !fld.is_static {
                    return Err(RvError::invalid_data(format!(
                        "field {}.{}: initializer on a non-static field",
                        c.desc, fld.name
                    )));
                }
                collect_annotation_value(
                    init,
                    &mut strings_set,
                    &mut types_set,
                    &mut protos_set,
                    &mut fields_set,
                    &mut methods_set,
                )?;
            }
        }
        for m in &c.methods {
            strings_set.insert(m.name.clone());
            for p in &m.params {
                add_type(p, &mut strings_set, &mut types_set);
            }
            add_type(&m.ret, &mut strings_set, &mut types_set);
            strings_set.insert(shorty_desc(&m.params, &m.ret));
            protos_set.insert((m.params.clone(), m.ret.clone()));
            methods_set.insert((
                c.desc.clone(),
                m.name.clone(),
                proto_display(&m.params, &m.ret),
            ));
            for item in &m.body {
                match item {
                    BodyItem::Insn(insn) => {
                        for op in &insn.operands {
                            collect_operand(
                                op,
                                &mut strings_set,
                                &mut types_set,
                                &mut protos_set,
                                &mut fields_set,
                                &mut methods_set,
                            )?;
                        }
                    }
                    BodyItem::Payload(Payload::Packed { .. }) => {}
                    _ => {}
                }
            }
            for t in &m.tries {
                for ct in &t.catches {
                    if let Some(ty) = &ct.type_desc {
                        add_type(ty, &mut strings_set, &mut types_set);
                    }
                }
            }
            for ann in &m.annotations {
                collect_annotation(
                    ann,
                    &mut strings_set,
                    &mut types_set,
                    &mut protos_set,
                    &mut fields_set,
                    &mut methods_set,
                )?;
            }
            for plist in &m.param_annotations {
                for ann in plist {
                    collect_annotation(
                        ann,
                        &mut strings_set,
                        &mut types_set,
                        &mut protos_set,
                        &mut fields_set,
                        &mut methods_set,
                    )?;
                }
            }
            for s in m.param_names.iter().flatten() {
                strings_set.insert(s.clone());
            }
            for ev in &m.debug_events {
                match &ev.kind {
                    DebugEventKind::StartLocal { name, ty, sig, .. } => {
                        if let Some(s) = name {
                            strings_set.insert(s.clone());
                        }
                        if let Some(s) = sig {
                            strings_set.insert(s.clone());
                        }
                        if let Some(t) = ty {
                            add_type(t, &mut strings_set, &mut types_set);
                        }
                    }
                    DebugEventKind::SetFile(s) => {
                        strings_set.insert(s.clone());
                    }
                    _ => {}
                }
            }
        }
    }

    // ---- sorted pools
    let mut strings: Vec<String> = strings_set.into_iter().collect();
    strings.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    let string_map: HashMap<String, u32> = strings
        .iter()
        .enumerate()
        .map(|(i, s)| (s.clone(), i as u32))
        .collect();

    let mut types: Vec<String> = types_set.into_iter().collect();
    types.sort_by_key(|t| string_map.get(t).copied().unwrap_or(0));
    if types.len() > 65535 {
        return Err(RvError::unsupported(format!(
            "DEX type count {} exceeds 65535",
            types.len()
        )));
    }
    let type_map: HashMap<String, u32> = types
        .iter()
        .enumerate()
        .map(|(i, s)| (s.clone(), i as u32))
        .collect();

    let mut protos: Vec<(Vec<String>, String)> = protos_set.into_iter().collect();
    protos.sort_by(|a, b| {
        let ra = type_map.get(&a.1).copied().unwrap_or(0);
        let rb = type_map.get(&b.1).copied().unwrap_or(0);
        let pa: Vec<u32> =
            a.0.iter()
                .map(|p| type_map.get(p).copied().unwrap_or(0))
                .collect();
        let pb: Vec<u32> =
            b.0.iter()
                .map(|p| type_map.get(p).copied().unwrap_or(0))
                .collect();
        ra.cmp(&rb).then_with(|| pa.cmp(&pb))
    });
    if protos.len() > 65535 {
        return Err(RvError::unsupported(format!(
            "DEX proto count {} exceeds 65535",
            protos.len()
        )));
    }
    let proto_map: HashMap<String, u32> = protos
        .iter()
        .enumerate()
        .map(|(i, (params, ret))| (proto_display(params, ret), i as u32))
        .collect();

    let mut fields_vec: Vec<(String, String, String)> = fields_set.into_iter().collect();
    fields_vec.sort_by(|a, b| {
        let ka = (
            type_map.get(&a.0).copied().unwrap_or(0),
            string_map.get(&a.1).copied().unwrap_or(0),
            type_map.get(&a.2).copied().unwrap_or(0),
        );
        let kb = (
            type_map.get(&b.0).copied().unwrap_or(0),
            string_map.get(&b.1).copied().unwrap_or(0),
            type_map.get(&b.2).copied().unwrap_or(0),
        );
        ka.cmp(&kb)
    });
    let field_map: HashMap<(String, String, String), u32> = fields_vec
        .iter()
        .enumerate()
        .map(|(i, f)| (f.clone(), i as u32))
        .collect();

    let mut methods_vec: Vec<(String, String, String)> = methods_set.into_iter().collect();
    methods_vec.sort_by(|a, b| {
        let ka = (
            type_map.get(&a.0).copied().unwrap_or(0),
            string_map.get(&a.1).copied().unwrap_or(0),
            proto_map.get(&a.2).copied().unwrap_or(0),
        );
        let kb = (
            type_map.get(&b.0).copied().unwrap_or(0),
            string_map.get(&b.1).copied().unwrap_or(0),
            proto_map.get(&b.2).copied().unwrap_or(0),
        );
        ka.cmp(&kb)
    });
    let method_map: HashMap<(String, String, String), u32> = methods_vec
        .iter()
        .enumerate()
        .map(|(i, m)| (m.clone(), i as u32))
        .collect();

    // ---- assign indices, assemble code
    let resolver = BuilderResolver {
        strings: &string_map,
        types: &type_map,
        fields: &field_map,
        methods: &method_map,
        protos: &proto_map,
    };
    for c in &mut classes {
        for f in &mut c.fields {
            f.field_idx = *field_map
                .get(&(c.desc.clone(), f.name.clone(), f.ty.clone()))
                .unwrap_or(&0);
        }
        let desc_clone = c.desc.clone();
        for m in &mut c.methods {
            m.method_idx = *method_map
                .get(&(
                    desc_clone.clone(),
                    m.name.clone(),
                    proto_display(&m.params, &m.ret),
                ))
                .unwrap_or(&0);
            if m.has_code {
                assemble_method_code(&desc_clone, m, &resolver, &type_map, &string_map)?;
            }
        }
    }

    // ---- class order (superclasses/interfaces first)
    let class_order = topo_class_order(&classes)?;

    // ---- layout
    let string_ids_off = 0x70u32;
    let type_ids_off = string_ids_off + strings.len() as u32 * 4;
    let proto_ids_off = type_ids_off + types.len() as u32 * 4;
    let field_ids_off = proto_ids_off + protos.len() as u32 * 12;
    let method_ids_off = field_ids_off + fields_vec.len() as u32 * 8;
    let class_defs_off = method_ids_off + methods_vec.len() as u32 * 8;
    let data_start = class_defs_off + classes.len() as u32 * 32;

    let mut cursor = data_start as usize;
    let mut string_data_offsets: Vec<u32> = Vec::with_capacity(strings.len());
    for s in &strings {
        string_data_offsets.push(cursor as u32);
        cursor += uleb_len(s.encode_utf16().count() as u64)
            + crate::dex::strings::encode_mutf8(s).len()
            + 1;
    }
    // type lists (dedup)
    let mut type_list_offsets: HashMap<Vec<String>, u32> = HashMap::new();
    let mut type_lists_in_order: Vec<(Vec<String>, u32)> = Vec::new();
    let add_type_list = |list: &[String],
                         cursor: &mut usize,
                         map: &mut HashMap<Vec<String>, u32>,
                         order: &mut Vec<(Vec<String>, u32)>|
     -> u32 {
        if list.is_empty() {
            return 0;
        }
        if let Some(off) = map.get(list) {
            return *off;
        }
        *cursor = align4(*cursor);
        let off = *cursor as u32;
        map.insert(list.to_vec(), off);
        order.push((list.to_vec(), off));
        *cursor += 4 + list.len() * 2;
        off
    };
    for (params, _) in &protos {
        if !params.is_empty() {
            add_type_list(
                params,
                &mut cursor,
                &mut type_list_offsets,
                &mut type_lists_in_order,
            );
        }
    }
    for ci in &class_order {
        let ifaces = classes[*ci].interfaces.clone();
        if !ifaces.is_empty() {
            add_type_list(
                &ifaces,
                &mut cursor,
                &mut type_list_offsets,
                &mut type_lists_in_order,
            );
        }
    }
    // code items
    let mut code_offsets: HashMap<(usize, usize), u32> = HashMap::new();
    let mut code_count = 0usize;
    let mut first_code_off: u32 = 0;
    for ci in &class_order {
        let class = &classes[*ci];
        for (mi, m) in class.methods.iter().enumerate() {
            if !m.has_code {
                continue;
            }
            cursor = align4(cursor);
            let off = cursor as u32;
            if code_count == 0 {
                first_code_off = off;
            }
            code_offsets.insert((*ci, mi), off);
            code_count += 1;
            let units_len = m.assembled_units.len();
            let mut size = 16 + units_len * 2;
            if !m.try_items.is_empty() && units_len % 2 == 1 {
                size += 2;
            }
            size += m.try_items.len() * 8 + m.handler_blob.len();
            cursor += size;
        }
    }
    // debug info items
    let mut debug_offsets: HashMap<(usize, usize), u32> = HashMap::new();
    let mut debug_in_order: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut first_debug_off: u32 = 0;
    for ci in &class_order {
        let class = &classes[*ci];
        for (mi, m) in class.methods.iter().enumerate() {
            if m.has_code && !m.debug_bytes.is_empty() {
                let off = cursor as u32;
                if debug_in_order.is_empty() {
                    first_debug_off = off;
                }
                debug_offsets.insert((*ci, mi), off);
                cursor += m.debug_bytes.len();
                debug_in_order.push((off, m.debug_bytes.clone()));
            }
        }
    }
    // annotations: items (deduped), sets, set-ref-lists, directories.
    // Allocation order matches write order: all items first, then all
    // sets, then ref lists, then directories.
    let ann_ctx = AnnEncCtx {
        resolver: &resolver,
        classes: &classes,
    };
    let mut ann_items_in_order: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut ann_sets_in_order: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut ann_reflists_in_order: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut ann_directories_in_order: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut ann_directory_offsets: HashMap<usize, u32> = HashMap::new();
    let mut ann_item_dedup: HashMap<Vec<u8>, u32> = HashMap::new();
    fn collect_item_offsets(
        anns: &[SmaliAnnotation],
        ctx: &AnnEncCtx,
        cursor: &mut usize,
        items: &mut Vec<(u32, Vec<u8>)>,
        dedup: &mut HashMap<Vec<u8>, u32>,
    ) -> Result<Vec<u32>> {
        let mut offs = Vec::with_capacity(anns.len());
        for ann in anns {
            let bytes = annotation_item_bytes(ann, ctx)?;
            let off = match dedup.get(&bytes) {
                Some(o) => *o,
                None => {
                    *cursor = align4(*cursor);
                    let o = *cursor as u32;
                    *cursor += bytes.len();
                    dedup.insert(bytes.clone(), o);
                    items.push((o, bytes));
                    o
                }
            };
            offs.push(off);
        }
        Ok(offs)
    }
    fn make_set_from_offs(offs: &[u32], cursor: &mut usize, sets: &mut Vec<(u32, Vec<u8>)>) -> u32 {
        let mut w = Writer::new();
        w.u32_le(offs.len() as u32);
        for o in offs {
            w.u32_le(*o);
        }
        assign_aligned(cursor, w.as_slice(), sets)
    }
    // Phase A: items
    let mut class_item_offs: HashMap<usize, Vec<u32>> = HashMap::new();
    let mut field_item_offs: HashMap<(usize, usize), Vec<u32>> = HashMap::new();
    let mut method_item_offs: HashMap<(usize, usize), Vec<u32>> = HashMap::new();
    let mut param_item_offs: HashMap<(usize, usize, usize), Vec<u32>> = HashMap::new();
    for ci in &class_order {
        let class = &classes[*ci];
        if !class.class_annotations.is_empty() {
            let offs = collect_item_offsets(
                &class.class_annotations,
                &ann_ctx,
                &mut cursor,
                &mut ann_items_in_order,
                &mut ann_item_dedup,
            )?;
            class_item_offs.insert(*ci, offs);
        }
        for (fi, fld) in class.fields.iter().enumerate() {
            if !fld.annotations.is_empty() {
                let offs = collect_item_offsets(
                    &fld.annotations,
                    &ann_ctx,
                    &mut cursor,
                    &mut ann_items_in_order,
                    &mut ann_item_dedup,
                )?;
                field_item_offs.insert((*ci, fi), offs);
            }
        }
        for (mi, m) in class.methods.iter().enumerate() {
            if !m.annotations.is_empty() {
                let offs = collect_item_offsets(
                    &m.annotations,
                    &ann_ctx,
                    &mut cursor,
                    &mut ann_items_in_order,
                    &mut ann_item_dedup,
                )?;
                method_item_offs.insert((*ci, mi), offs);
            }
            let aligned = aligned_param_annotations(m);
            for (pi, plist) in aligned.iter().enumerate() {
                if !plist.is_empty() {
                    let offs = collect_item_offsets(
                        plist,
                        &ann_ctx,
                        &mut cursor,
                        &mut ann_items_in_order,
                        &mut ann_item_dedup,
                    )?;
                    param_item_offs.insert((*ci, mi, pi), offs);
                }
            }
        }
    }
    // Phase B: sets
    let mut class_set_offs: HashMap<usize, u32> = HashMap::new();
    let mut field_set_offs: HashMap<(usize, usize), u32> = HashMap::new();
    let mut method_set_offs: HashMap<(usize, usize), u32> = HashMap::new();
    let mut param_set_offs: HashMap<(usize, usize, usize), u32> = HashMap::new();
    for ci in &class_order {
        if let Some(offs) = class_item_offs.get(ci) {
            let o = make_set_from_offs(offs, &mut cursor, &mut ann_sets_in_order);
            class_set_offs.insert(*ci, o);
        }
        let class = &classes[*ci];
        for (fi, _) in class.fields.iter().enumerate() {
            if let Some(offs) = field_item_offs.get(&(*ci, fi)) {
                let o = make_set_from_offs(offs, &mut cursor, &mut ann_sets_in_order);
                field_set_offs.insert((*ci, fi), o);
            }
        }
        for (mi, method) in class.methods.iter().enumerate() {
            if let Some(offs) = method_item_offs.get(&(*ci, mi)) {
                let o = make_set_from_offs(offs, &mut cursor, &mut ann_sets_in_order);
                method_set_offs.insert((*ci, mi), o);
            }
            let aligned = aligned_param_annotations(method);
            for (pi, _) in aligned.iter().enumerate() {
                if let Some(offs) = param_item_offs.get(&(*ci, mi, pi)) {
                    let o = make_set_from_offs(offs, &mut cursor, &mut ann_sets_in_order);
                    param_set_offs.insert((*ci, mi, pi), o);
                }
            }
        }
    }
    // Phase C: parameter annotation ref lists
    let mut reflist_offs: HashMap<(usize, usize), u32> = HashMap::new();
    for ci in &class_order {
        let class = &classes[*ci];
        for (mi, m) in class.methods.iter().enumerate() {
            let aligned = aligned_param_annotations(m);
            if aligned.iter().any(|l| !l.is_empty()) {
                let mut reflist = Writer::new();
                reflist.u32_le(aligned.len() as u32);
                for pi in 0..aligned.len() {
                    reflist.u32_le(param_set_offs.get(&(*ci, mi, pi)).copied().unwrap_or(0));
                }
                let bytes = reflist.into_vec();
                let off = assign_aligned(&mut cursor, &bytes, &mut ann_reflists_in_order);
                reflist_offs.insert((*ci, mi), off);
            }
        }
    }
    // Phase D: directories
    for ci in &class_order {
        let class = &classes[*ci];
        let class_set_off = class_set_offs.get(ci).copied().unwrap_or(0);
        let mut field_entries: Vec<(u32, u32)> = Vec::new();
        for (fi, fld) in class.fields.iter().enumerate() {
            if let Some(off) = field_set_offs.get(&(*ci, fi)) {
                field_entries.push((fld.field_idx, *off));
            }
        }
        field_entries.sort_by_key(|e| e.0);
        let mut method_entries: Vec<(u32, u32)> = Vec::new();
        let mut param_entries: Vec<(u32, u32)> = Vec::new();
        for (mi, m) in class.methods.iter().enumerate() {
            if let Some(off) = method_set_offs.get(&(*ci, mi)) {
                method_entries.push((m.method_idx, *off));
            }
            if let Some(off) = reflist_offs.get(&(*ci, mi)) {
                param_entries.push((m.method_idx, *off));
            }
        }
        method_entries.sort_by_key(|e| e.0);
        param_entries.sort_by_key(|e| e.0);
        if class_set_off != 0
            || !field_entries.is_empty()
            || !method_entries.is_empty()
            || !param_entries.is_empty()
        {
            let mut dir = Writer::new();
            dir.u32_le(class_set_off);
            dir.u32_le(field_entries.len() as u32);
            dir.u32_le(method_entries.len() as u32);
            dir.u32_le(param_entries.len() as u32);
            for (idx, off) in &field_entries {
                dir.u32_le(*idx);
                dir.u32_le(*off);
            }
            for (idx, off) in &method_entries {
                dir.u32_le(*idx);
                dir.u32_le(*off);
            }
            for (idx, off) in &param_entries {
                dir.u32_le(*idx);
                dir.u32_le(*off);
            }
            let dir_bytes = dir.into_vec();
            let dir_off = assign_aligned(&mut cursor, &dir_bytes, &mut ann_directories_in_order);
            ann_directory_offsets.insert(*ci, dir_off);
        }
    }
    let first_ann_item_off = ann_items_in_order.first().map(|e| e.0).unwrap_or(0);
    let first_ann_set_off = ann_sets_in_order.first().map(|e| e.0).unwrap_or(0);
    let first_ann_reflist_off = ann_reflists_in_order.first().map(|e| e.0).unwrap_or(0);
    let first_ann_dir_off = ann_directories_in_order.first().map(|e| e.0).unwrap_or(0);
    // class data
    let mut class_data_offsets: HashMap<usize, u32> = HashMap::new();
    let mut class_data_blobs: HashMap<usize, Vec<u8>> = HashMap::new();
    let mut first_class_data_off: u32 = 0;
    let mut classes_with_data = 0u32;
    for ci in &class_order {
        let class = &classes[*ci];
        if class.fields.is_empty() && class.methods.is_empty() {
            continue;
        }
        let blob = encode_class_data(class, ci, &code_offsets)?;
        let off = cursor as u32;
        if classes_with_data == 0 {
            first_class_data_off = off;
        }
        classes_with_data += 1;
        class_data_offsets.insert(*ci, off);
        cursor += blob.len();
        class_data_blobs.insert(*ci, blob);
    }
    // static values (encoded_array_item per class): values aligned
    // with static fields sorted by field_idx, trailing nulls trimmed.
    let mut static_values_offsets: HashMap<usize, u32> = HashMap::new();
    let mut static_values_blobs: HashMap<usize, Vec<u8>> = HashMap::new();
    let mut first_static_values_off: u32 = 0;
    let mut static_values_count = 0u32;
    for ci in &class_order {
        let class = &classes[*ci];
        let mut statics: Vec<&FieldBuilt> = class.fields.iter().filter(|f| f.is_static).collect();
        statics.sort_by_key(|f| f.field_idx);
        let last = statics
            .iter()
            .rposition(|f| f.initial.is_some())
            .unwrap_or(usize::MAX);
        if last == usize::MAX {
            continue;
        }
        let mut blob = Writer::new();
        write_uleb128(&mut blob, (last + 1) as u64);
        for f in &statics[..=last] {
            match &f.initial {
                Some(init) => {
                    let bytes = encode_annotation_value(init, Some(&f.ty), &ann_ctx)?;
                    blob.bytes(&bytes);
                }
                None => blob.bytes(&[0x1E]), // VALUE_NULL placeholder
            }
        }
        let bytes = blob.into_vec();
        if static_values_count == 0 {
            first_static_values_off = cursor as u32;
        }
        static_values_count += 1;
        static_values_offsets.insert(*ci, cursor as u32);
        cursor += bytes.len();
        static_values_blobs.insert(*ci, bytes);
    }
    cursor = align4(cursor);
    let map_off = cursor as u32;
    // map entries
    let mut map_entries: Vec<(u16, u32, u32)> = Vec::new(); // (type, size, offset)
    map_entries.push((0x0000, 1, 0));
    if !strings.is_empty() {
        map_entries.push((0x0001, strings.len() as u32, string_ids_off));
    }
    if !types.is_empty() {
        map_entries.push((0x0002, types.len() as u32, type_ids_off));
    }
    if !protos.is_empty() {
        map_entries.push((0x0003, protos.len() as u32, proto_ids_off));
    }
    if !fields_vec.is_empty() {
        map_entries.push((0x0004, fields_vec.len() as u32, field_ids_off));
    }
    if !methods_vec.is_empty() {
        map_entries.push((0x0005, methods_vec.len() as u32, method_ids_off));
    }
    map_entries.push((0x0006, classes.len() as u32, class_defs_off));
    map_entries.push((0x1000, 1, map_off));
    if !type_lists_in_order.is_empty() {
        map_entries.push((
            0x1001,
            type_lists_in_order.len() as u32,
            type_lists_in_order[0].1,
        ));
    }
    if classes_with_data > 0 {
        map_entries.push((0x2000, classes_with_data, first_class_data_off));
    }
    if code_count > 0 {
        map_entries.push((0x2001, code_count as u32, first_code_off));
    }
    if !debug_in_order.is_empty() {
        map_entries.push((0x2003, debug_in_order.len() as u32, first_debug_off));
    }
    if !ann_reflists_in_order.is_empty() {
        map_entries.push((
            0x1002,
            ann_reflists_in_order.len() as u32,
            first_ann_reflist_off,
        ));
    }
    if !ann_sets_in_order.is_empty() {
        map_entries.push((0x1003, ann_sets_in_order.len() as u32, first_ann_set_off));
    }
    if !ann_items_in_order.is_empty() {
        map_entries.push((0x2004, ann_items_in_order.len() as u32, first_ann_item_off));
    }
    if !ann_directories_in_order.is_empty() {
        map_entries.push((
            0x2006,
            ann_directories_in_order.len() as u32,
            first_ann_dir_off,
        ));
    }
    if static_values_count > 0 {
        map_entries.push((0x2005, static_values_count, first_static_values_off));
    }
    if !strings.is_empty() {
        map_entries.push((0x2002, strings.len() as u32, string_data_offsets[0]));
    }
    map_entries.sort_by_key(|e| e.2);
    let file_size = map_off + 4 + map_entries.len() as u32 * 12;

    // ---- write
    let mut w = Writer::new();
    w.bytes(b"dex\n039\0");
    w.u32_le(0); // checksum (patched)
    w.bytes(&[0u8; 20]); // signature (patched)
    w.u32_le(file_size);
    w.u32_le(0x70);
    w.u32_le(0x1234_5678);
    w.u32_le(0);
    w.u32_le(0);
    w.u32_le(map_off);
    w.u32_le(strings.len() as u32);
    w.u32_le(string_ids_off);
    w.u32_le(types.len() as u32);
    w.u32_le(type_ids_off);
    w.u32_le(protos.len() as u32);
    w.u32_le(proto_ids_off);
    w.u32_le(fields_vec.len() as u32);
    w.u32_le(if fields_vec.is_empty() {
        0
    } else {
        field_ids_off
    });
    w.u32_le(methods_vec.len() as u32);
    w.u32_le(method_ids_off);
    w.u32_le(classes.len() as u32);
    w.u32_le(class_defs_off);
    w.u32_le(0); // data_size (patched)
    w.u32_le(data_start);
    debug_assert_eq!(w.len(), 0x70);
    for off in &string_data_offsets {
        w.u32_le(*off);
    }
    for t in &types {
        w.u32_le(string_map[t]);
    }
    for (params, ret) in &protos {
        w.u32_le(string_map[&shorty_desc(params, ret)]);
        w.u32_le(type_map[ret]);
        let poff = if params.is_empty() {
            0
        } else {
            type_list_offsets[params]
        };
        w.u32_le(poff);
    }
    for (owner, name, ty) in &fields_vec {
        w.u16_le(type_map[owner] as u16);
        w.u16_le(type_map[ty] as u16);
        w.u32_le(string_map[name]);
    }
    for (owner, name, proto) in &methods_vec {
        w.u16_le(type_map[owner] as u16);
        w.u16_le(proto_map[proto] as u16);
        w.u32_le(string_map[name]);
    }
    for ci in &class_order {
        let c = &classes[*ci];
        w.u32_le(type_map[&c.desc]);
        w.u32_le(c.access);
        w.u32_le(match &c.super_desc {
            Some(s) => type_map[s],
            None => NO_INDEX,
        });
        w.u32_le(if c.interfaces.is_empty() {
            0
        } else {
            type_list_offsets[&c.interfaces]
        });
        w.u32_le(match &c.source {
            Some(s) => string_map[s],
            None => NO_INDEX,
        });
        w.u32_le(ann_directory_offsets.get(ci).copied().unwrap_or(0));
        w.u32_le(class_data_offsets.get(ci).copied().unwrap_or(0));
        w.u32_le(static_values_offsets.get(ci).copied().unwrap_or(0));
    }
    debug_assert_eq!(w.len() as u32, data_start);
    for s in &strings {
        write_uleb128(&mut w, s.encode_utf16().count() as u64);
        w.bytes(&crate::dex::strings::encode_mutf8(s));
        w.u8(0);
    }
    for (list, _off) in &type_lists_in_order {
        w.align(4, 0);
        w.u32_le(list.len() as u32);
        for t in list {
            w.u16_le(type_map[t] as u16);
        }
    }
    for ci in &class_order {
        let class = &classes[*ci];
        for (mi, m) in class.methods.iter().enumerate() {
            if !m.has_code {
                continue;
            }
            w.align(4, 0);
            debug_assert_eq!(w.len(), code_offsets[&(*ci, mi)] as usize);
            let regs = m.registers.ok_or_else(|| {
                RvError::invalid_data(format!(
                    "method {}.{} has code but no registers",
                    class.desc, m.name
                ))
            })?;
            w.u16_le(regs as u16);
            w.u16_le(m.ins_size);
            w.u16_le(m.outs_size);
            w.u16_le(m.try_items.len() as u16);
            w.u32_le(debug_offsets.get(&(*ci, mi)).copied().unwrap_or(0));
            w.u32_le(m.assembled_units.len() as u32);
            for u in &m.assembled_units {
                w.u16_le(*u);
            }
            if !m.try_items.is_empty() && m.assembled_units.len() % 2 == 1 {
                w.u16_le(0);
            }
            for (start, count, handler_idx) in &m.try_items {
                w.u32_le(*start);
                w.u16_le(*count);
                w.u16_le(m.handler_offsets[*handler_idx] as u16);
            }
            w.bytes(&m.handler_blob);
        }
    }
    for (off, bytes) in &debug_in_order {
        debug_assert_eq!(w.len(), *off as usize);
        w.bytes(bytes);
    }
    for (off, bytes) in &ann_items_in_order {
        w.align(4, 0);
        debug_assert_eq!(w.len(), *off as usize);
        w.bytes(bytes);
    }
    for (off, bytes) in &ann_sets_in_order {
        w.align(4, 0);
        debug_assert_eq!(w.len(), *off as usize);
        w.bytes(bytes);
    }
    for (off, bytes) in &ann_reflists_in_order {
        w.align(4, 0);
        debug_assert_eq!(w.len(), *off as usize);
        w.bytes(bytes);
    }
    for (off, bytes) in &ann_directories_in_order {
        w.align(4, 0);
        debug_assert_eq!(w.len(), *off as usize);
        w.bytes(bytes);
    }
    for ci in &class_order {
        if let Some(blob) = class_data_blobs.get(ci) {
            debug_assert_eq!(w.len(), class_data_offsets[ci] as usize);
            w.bytes(blob);
        }
    }
    for ci in &class_order {
        if let Some(blob) = static_values_blobs.get(ci) {
            debug_assert_eq!(w.len(), static_values_offsets[ci] as usize);
            w.bytes(blob);
        }
    }
    w.align(4, 0);
    debug_assert_eq!(w.len() as u32, map_off);
    w.u32_le(map_entries.len() as u32);
    for (t, sz, off) in &map_entries {
        w.u16_le(*t);
        w.u16_le(0);
        w.u32_le(*sz);
        w.u32_le(*off);
    }
    let mut bytes = w.into_vec();
    if bytes.len() as u32 != file_size {
        return Err(RvError::invalid_data(format!(
            "built DEX size {} != planned {file_size}",
            bytes.len()
        )));
    }
    let data_size = file_size - data_start;
    bytes[104..108].copy_from_slice(&data_size.to_le_bytes());
    let sig = sha1(&bytes[32..]);
    bytes[12..32].copy_from_slice(&sig);
    let checksum = crate::apk::archive::adler32(&bytes[12..]);
    bytes[8..12].copy_from_slice(&checksum.to_le_bytes());
    Ok(bytes)
}

fn method_from_smali(m: &SmaliMethod) -> Result<MethodBuilt> {
    let mut access = flags_from_tokens(&m.access, &format!(".method {}()", m.name))?;
    if m.name == "<init>" || m.name == "<clinit>" {
        access |= 0x10000;
    }
    let has_code = access & 0x0400 == 0 && access & 0x0100 == 0;
    Ok(MethodBuilt {
        name: m.name.clone(),
        params: m.params.clone(),
        ret: m.ret.clone(),
        access,
        has_code,
        body: m.body.clone(),
        tries: m.tries.clone(),
        registers: m.registers,
        method_idx: 0,
        assembled_units: Vec::new(),
        ins_size: 0,
        outs_size: 0,
        try_items: Vec::new(),
        handlers: Vec::new(),
        handler_blob: Vec::new(),
        handler_offsets: Vec::new(),
        param_names: m.param_names.clone(),
        param_annotations: m.param_annotations.clone(),
        annotations: m.annotations.clone(),
        debug_events: m.debug_events.clone(),
        item_addrs: Vec::new(),
        param_base: 0,
        debug_bytes: Vec::new(),
    })
}

fn assemble_method_code(
    class_desc: &str,
    m: &mut MethodBuilt,
    resolver: &BuilderResolver,
    type_map: &HashMap<String, u32>,
    string_map: &HashMap<String, u32>,
) -> Result<()> {
    let registers = m.registers.ok_or_else(|| {
        RvError::invalid_data(format!(
            "method {} {}{} has code but no .registers directive",
            class_desc,
            m.name,
            proto_display(&m.params, &m.ret)
        ))
    })?;
    if registers > 65535 {
        return Err(RvError::invalid_data(format!(
            "method {}.{} registers {registers} exceeds u16",
            class_desc, m.name
        )));
    }
    let has_this = m.access & 0x8 == 0;
    let mut ins_words: u32 = if has_this { 1 } else { 0 };
    for p in &m.params {
        ins_words += type_words(p);
    }
    if ins_words > registers {
        return Err(RvError::invalid_data(format!(
            "method {}.{} ins_size {ins_words} exceeds registers {registers}",
            class_desc, m.name
        )));
    }
    // outs size: max invoke/filled-new-array word count in the body.
    let mut outs: u32 = 0;
    for item in &m.body {
        if let BodyItem::Insn(insn) = item {
            if (0x6E..=0x78).contains(&insn.opcode)
                || insn.opcode == 0xFA
                || insn.opcode == 0xFB
                || insn.opcode == 0xFC
                || insn.opcode == 0xFD
                || insn.opcode == 0x24
                || insn.opcode == 0x25
            {
                for op in &insn.operands {
                    match op {
                        Operand::RegList(rs) => outs = outs.max(rs.len() as u32),
                        Operand::RegRange { count, .. } => outs = outs.max(*count),
                        _ => {}
                    }
                }
            }
        }
    }
    let param_base = registers - ins_words;
    let assembled = assemble_with_labels(
        &m.body,
        resolver,
        AssembleOptions {
            param_reg_base: Some(param_base),
        },
    )
    .map_err(|e| match e {
        RvError::Parse { message, .. } => RvError::invalid_data(format!(
            "assembling {}.{}{}: {message}",
            class_desc,
            m.name,
            proto_display(&m.params, &m.ret)
        )),
        other => other,
    })?;
    m.item_addrs = assembled.item_addrs.clone();
    m.param_base = param_base;
    m.assembled_units = assembled.units;
    m.ins_size = ins_words as u16;
    m.outs_size = outs.min(65535) as u16;

    // tries
    let mut try_items: Vec<(u32, u16, usize)> = Vec::new();
    let mut handlers: Vec<Handler> = Vec::new();
    let mut ranges: Vec<(u32, u32, String, String)> = Vec::new(); // for overlap check, filled below
    #[allow(clippy::type_complexity)]
    let mut sorted_tries: Vec<(u32, u32, Vec<(u32, u32)>, Option<u32>)> = Vec::new();
    for t in &m.tries {
        let start = *assembled.labels.get(&t.start_label).ok_or_else(|| {
            RvError::invalid_data(format!(
                "try start label ':{}' undefined in {}.{}",
                t.start_label, class_desc, m.name
            ))
        })?;
        let end = *assembled.labels.get(&t.end_label).ok_or_else(|| {
            RvError::invalid_data(format!(
                "try end label ':{}' undefined in {}.{}",
                t.end_label, class_desc, m.name
            ))
        })?;
        if end < start {
            return Err(RvError::invalid_data(format!(
                "try range :{}..:{} is backwards in {}.{}",
                t.start_label, t.end_label, class_desc, m.name
            )));
        }
        let count = end - start;
        if count > 65535 {
            return Err(RvError::invalid_data(format!(
                "try range length {count} exceeds u16 in {}.{}",
                class_desc, m.name
            )));
        }
        let mut pairs: Vec<(u32, u32)> = Vec::new();
        let mut catch_all: Option<u32> = None;
        // Each typed catch pair carries its own handler address in
        // DEX, so distinct addresses per type are fine.
        for ct in &t.catches {
            let addr = *assembled.labels.get(&ct.label).ok_or_else(|| {
                RvError::invalid_data(format!(
                    "catch handler label ':{}' undefined in {}.{}",
                    ct.label, class_desc, m.name
                ))
            })?;
            match &ct.type_desc {
                Some(ty) => {
                    let tidx = type_map.get(ty).copied().ok_or_else(|| {
                        RvError::invalid_data(format!("catch type '{ty}' not collected"))
                    })?;
                    if !pairs.contains(&(tidx, addr)) {
                        pairs.push((tidx, addr));
                    }
                }
                None => {
                    if let Some(prev) = catch_all {
                        if prev != addr {
                            return Err(RvError::invalid_data(format!(
                                "multiple distinct catch-all handlers for one try range in {}.{}",
                                class_desc, m.name
                            )));
                        }
                    }
                    catch_all = Some(addr);
                }
            }
        }
        ranges.push((start, end, t.start_label.clone(), t.end_label.clone()));
        sorted_tries.push((start, count, pairs, catch_all));
    }
    sorted_tries.sort_by_key(|t| t.0);
    let mut prev_end: Option<u32> = None;
    for (start, count, pairs, catch_all) in &sorted_tries {
        if let Some(pe) = prev_end {
            if *start < pe {
                return Err(RvError::invalid_data(format!(
                    "overlapping try ranges in {}.{}",
                    class_desc, m.name
                )));
            }
        }
        prev_end = Some(start + *count);
        let handler = Handler {
            pairs: pairs.clone(),
            catch_all: *catch_all,
        };
        let hidx = match handlers.iter().position(|h| *h == handler) {
            Some(i) => i,
            None => {
                handlers.push(handler);
                handlers.len() - 1
            }
        };
        try_items.push((*start, *count as u16, hidx));
    }
    let _ = ranges;
    m.handler_offsets = handler_blob_offsets(&handlers);
    m.handler_blob = encode_handler_blob(&handlers);
    m.handlers = handlers;
    m.try_items = try_items;
    m.debug_bytes = encode_debug_info(m, string_map, type_map)?;
    Ok(())
}

fn topo_class_order(classes: &[ClassBuilt]) -> Result<Vec<usize>> {
    let mut by_desc: HashMap<String, usize> = HashMap::new();
    for (i, c) in classes.iter().enumerate() {
        by_desc.insert(c.desc.clone(), i);
    }
    let mut done: HashSet<usize> = HashSet::new();
    let mut order: Vec<usize> = Vec::new();
    while order.len() < classes.len() {
        let mut progressed = false;
        for (i, c) in classes.iter().enumerate() {
            if done.contains(&i) {
                continue;
            }
            let mut deps_ready = true;
            let check_dep = |desc: &str, done: &HashSet<usize>| -> bool {
                match by_desc.get(desc) {
                    Some(dep) => done.contains(dep),
                    None => true, // external supertype: no constraint
                }
            };
            if let Some(s) = &c.super_desc {
                if !check_dep(s, &done) {
                    deps_ready = false;
                }
            }
            for iface in &c.interfaces {
                if !check_dep(iface, &done) {
                    deps_ready = false;
                }
            }
            if deps_ready {
                done.insert(i);
                order.push(i);
                progressed = true;
            }
        }
        if !progressed {
            return Err(RvError::invalid_data(
                "class hierarchy has a cycle (superclass/interface cycle)",
            ));
        }
    }
    Ok(order)
}

fn encode_class_data(
    class: &ClassBuilt,
    class_input_idx: &usize,
    code_offsets: &HashMap<(usize, usize), u32>,
) -> Result<Vec<u8>> {
    let mut static_fields: Vec<&FieldBuilt> = class.fields.iter().filter(|f| f.is_static).collect();
    let mut instance_fields: Vec<&FieldBuilt> =
        class.fields.iter().filter(|f| !f.is_static).collect();
    static_fields.sort_by_key(|f| f.field_idx);
    instance_fields.sort_by_key(|f| f.field_idx);
    let is_direct =
        |m: &MethodBuilt| m.access & 0x8 != 0 || m.access & 0x2 != 0 || m.access & 0x10000 != 0;
    let mut direct: Vec<(usize, &MethodBuilt)> = Vec::new();
    let mut virtual_: Vec<(usize, &MethodBuilt)> = Vec::new();
    for (mi, m) in class.methods.iter().enumerate() {
        if is_direct(m) {
            direct.push((mi, m));
        } else {
            virtual_.push((mi, m));
        }
    }
    direct.sort_by_key(|(_, m)| m.method_idx);
    virtual_.sort_by_key(|(_, m)| m.method_idx);

    let mut w = Writer::new();
    write_uleb128(&mut w, static_fields.len() as u64);
    write_uleb128(&mut w, instance_fields.len() as u64);
    write_uleb128(&mut w, direct.len() as u64);
    write_uleb128(&mut w, virtual_.len() as u64);
    fn write_fields(w: &mut Writer, fields: &[&FieldBuilt]) -> Result<()> {
        let mut prev: Option<u32> = None;
        for f in fields {
            let diff = match prev {
                None => f.field_idx,
                Some(p) => {
                    if f.field_idx <= p {
                        return Err(RvError::invalid_data(format!(
                            "duplicate/out-of-order field index {} in class data",
                            f.field_idx
                        )));
                    }
                    f.field_idx - p
                }
            };
            write_uleb128(w, diff as u64);
            write_uleb128(w, f.access as u64);
            prev = Some(f.field_idx);
        }
        Ok(())
    }
    write_fields(&mut w, &static_fields)?;
    write_fields(&mut w, &instance_fields)?;
    fn write_methods(
        w: &mut Writer,
        methods: &[(usize, &MethodBuilt)],
        class_idx: &usize,
        code_offsets: &HashMap<(usize, usize), u32>,
    ) -> Result<()> {
        let mut prev: Option<u32> = None;
        for (mi, m) in methods {
            let diff = match prev {
                None => m.method_idx,
                Some(p) => {
                    if m.method_idx <= p {
                        return Err(RvError::invalid_data(format!(
                            "duplicate/out-of-order method index {} in class data",
                            m.method_idx
                        )));
                    }
                    m.method_idx - p
                }
            };
            write_uleb128(w, diff as u64);
            write_uleb128(w, m.access as u64);
            let code_off = if m.has_code {
                code_offsets.get(&(*class_idx, *mi)).copied().unwrap_or(0)
            } else {
                0
            };
            write_uleb128(w, code_off as u64);
            prev = Some(m.method_idx);
        }
        Ok(())
    }
    write_methods(&mut w, &direct, class_input_idx, code_offsets)?;
    write_methods(&mut w, &virtual_, class_input_idx, code_offsets)?;
    Ok(w.into_vec())
}

// ------------------------------------------------------------ APK directory build

fn collect_files(dir: &Path, base: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let mut entries: Vec<PathBuf> = Vec::new();
    for e in std::fs::read_dir(dir)? {
        entries.push(e?.path());
    }
    entries.sort();
    for p in entries {
        let ft = std::fs::metadata(&p)?;
        if ft.is_dir() {
            collect_files(&p, base, out)?;
        } else if ft.is_file() {
            out.push(p);
        }
    }
    let _ = base;
    Ok(())
}

fn rel_slash(path: &Path, base: &Path) -> Result<String> {
    let rel = path.strip_prefix(base).map_err(|_| {
        RvError::invalid_argument(format!(
            "path {} is outside {}",
            path.display(),
            base.display()
        ))
    })?;
    let mut parts: Vec<String> = Vec::new();
    for c in rel.components() {
        match c {
            std::path::Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            _ => {
                return Err(RvError::invalid_argument(format!(
                    "unsupported path component in {}",
                    path.display()
                )))
            }
        }
    }
    Ok(parts.join("/"))
}

fn is_signature_file(rel: &str) -> bool {
    let upper = rel.to_uppercase();
    if !upper.starts_with("META-INF/") {
        return false;
    }
    let rest = &upper["META-INF/".len()..];
    if rest.contains('/') {
        return false;
    }
    rest == "MANIFEST.MF"
        || rest.ends_with(".SF")
        || rest.ends_with(".RSA")
        || rest.ends_with(".DSA")
        || rest.ends_with(".EC")
}

fn store_policy(name: &str) -> u16 {
    let lower = name.to_lowercase();
    for ext in [
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".so", ".arsc", ".ogg", ".mp3", ".mp4",
    ] {
        if lower.ends_with(ext) {
            return 0;
        }
    }
    8
}

/// Build an APK (ZIP bytes) from an unpacked source directory:
/// `AndroidManifest.xml` (text XML is encoded to binary AXML),
/// `smali/` + `smali_classes<N>/` sources assembled into DEX files,
/// and every other file copied through.
pub fn build_apk(src_dir: &Path) -> Result<Vec<u8>> {
    if !src_dir.is_dir() {
        return Err(RvError::not_found(format!(
            "source directory {}",
            src_dir.display()
        )));
    }
    let mut files: Vec<PathBuf> = Vec::new();
    collect_files(src_dir, src_dir, &mut files)?;
    let mut rels: Vec<(String, PathBuf)> = Vec::new();
    for f in &files {
        rels.push((rel_slash(f, src_dir)?, f.clone()));
    }
    rels.sort_by(|a, b| a.0.cmp(&b.0));

    // Group smali dirs -> dex entries.
    let mut groups: HashMap<String, Vec<PathBuf>> = HashMap::new();
    for (rel, path) in &rels {
        let first = rel.split('/').next().unwrap_or("");
        let dex_name: Option<String> = if first == "smali" {
            Some("classes.dex".to_string())
        } else if let Some(num) = first.strip_prefix("smali_classes") {
            if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                Some(format!("classes{num}.dex"))
            } else {
                None
            }
        } else {
            None
        };
        if let Some(dex_name) = dex_name {
            if rel.ends_with(".smali") {
                groups.entry(dex_name).or_default().push(path.clone());
            }
        }
    }
    let mut dex_entries: Vec<ZipWriteEntry> = Vec::new();
    let mut generated_dex_names: HashSet<String> = HashSet::new();
    let mut group_names: Vec<String> = groups.keys().cloned().collect();
    group_names.sort_by_key(|n| {
        if n == "classes.dex" {
            1usize
        } else {
            n.trim_start_matches("classes")
                .trim_end_matches(".dex")
                .parse::<usize>()
                .unwrap_or(usize::MAX)
        }
    });
    for dex_name in &group_names {
        let paths = &groups[dex_name];
        let mut smali_files: Vec<SmaliFile> = Vec::new();
        for p in paths {
            let text = std::fs::read_to_string(p)?;
            let parsed = crate::smali::parser::parse_smali_file(&text)
                .map_err(|e| RvError::invalid_data(format!("parsing {}: {e}", p.display())))?;
            smali_files.push(parsed);
        }
        let dex_bytes = build_dex(&smali_files)?;
        // sanity: our own parser must accept what we built
        let _check = DexFile::parse(&dex_bytes)?;
        generated_dex_names.insert(dex_name.clone());
        dex_entries.push(ZipWriteEntry::deflated(dex_name.clone(), dex_bytes));
    }

    let mut entries: Vec<ZipWriteEntry> = Vec::new();
    let mut pushed_manifest = false;
    // AndroidManifest.xml first
    for (rel, path) in &rels {
        if rel == "AndroidManifest.xml" && !generated_dex_names.contains(rel) {
            let raw = std::fs::read(path)?;
            let trimmed: String = raw.iter().take(64).map(|b| *b as char).collect();
            let data = if trimmed.trim_start().starts_with('<') {
                let text = String::from_utf8(raw.clone()).map_err(|_| {
                    RvError::invalid_data("AndroidManifest.xml is not valid UTF-8 text")
                })?;
                crate::axml::encoder::encode_xml_text(&text)?
            } else {
                raw
            };
            entries.push(ZipWriteEntry::deflated("AndroidManifest.xml", data));
            pushed_manifest = true;
        }
    }
    let _ = pushed_manifest;
    entries.extend(dex_entries);
    // resources.arsc next if present
    for (rel, path) in &rels {
        if rel == "resources.arsc" {
            entries.push(ZipWriteEntry::stored(
                "resources.arsc",
                std::fs::read(path)?,
            ));
        }
    }
    for (rel, path) in &rels {
        if rel == "AndroidManifest.xml" || rel == "resources.arsc" {
            continue;
        }
        if rel == "rv-unpack.json" || rel == "apktool.yml" {
            continue;
        }
        if generated_dex_names.contains(rel) {
            continue;
        }
        let first = rel.split('/').next().unwrap_or("");
        let in_smali_dir = first == "smali"
            || (first.starts_with("smali_classes")
                && first.len() > "smali_classes".len()
                && first["smali_classes".len()..]
                    .chars()
                    .all(|c| c.is_ascii_digit()));
        if in_smali_dir {
            continue;
        }
        if is_signature_file(rel) {
            continue;
        }
        let data = std::fs::read(path)?;
        let method = store_policy(rel);
        entries.push(ZipWriteEntry {
            name: rel.clone(),
            data,
            method,
            local_extra: Vec::new(),
        });
    }
    if entries.is_empty() {
        return Err(RvError::invalid_data(format!(
            "source directory {} contains no APK entries",
            src_dir.display()
        )));
    }
    write_zip(&entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apk::archive::ZipArchive;
    use crate::smali::disassembler::format_class_smali;
    use crate::smali::parser::parse_smali_file;

    const TINY: &str = ".class public LTest;\n\
                        .super Ljava/lang/Object;\n\
                        .source \"Test.java\"\n\n\
                        .field public count:I\n\n\
                        .method public constructor <init>()V\n\
                        \x20   .registers 2\n\n\
                        \x20   invoke-direct {p0}, Ljava/lang/Object;-><init>()V\n\n\
                        \x20   return-void\n\
                        .end method\n";

    #[test]
    fn build_tiny_dex_and_reparse() {
        let file = parse_smali_file(TINY).unwrap();
        let bytes = build_dex(&[file]).unwrap();
        let dex = DexFile::parse(&bytes).unwrap();
        assert_eq!(dex.class_defs.len(), 1);
        assert_eq!(
            dex.type_name(dex.class_defs[0].class_idx).unwrap(),
            "LTest;"
        );
        assert_eq!(dex.fields.len(), 1);
        let text = format_class_smali(&dex, 0).unwrap();
        assert!(text.contains(".field public count:I"), "{text}");
        assert!(text.contains("invoke-direct"), "{text}");
        assert!(text.contains("return-void"), "{text}");
    }

    #[test]
    fn static_values_roundtrip() {
        let src = ".class public LTest;\n\
                   .super Ljava/lang/Object;\n\n\
                   .field private static final ANSWER:I = 42\n\
                   .field public static NAME:Ljava/lang/String; = \"hello\"\n\
                   .field public static FLAG:Z = true\n\
                   .field public static NUMS:[I = {1, 2, 3}\n\
                   .field public static PLAIN:I\n\n\
                   .method public constructor <init>()V\n\
                   \x20   .registers 2\n\
                   \x20   invoke-direct {p0}, Ljava/lang/Object;-><init>()V\n\
                   \x20   return-void\n\
                   .end method\n";
        let file = parse_smali_file(src).unwrap();
        let initials: Vec<bool> = file.fields.iter().map(|f| f.initial.is_some()).collect();
        assert_eq!(initials, vec![true, true, true, true, false]);
        let bytes = build_dex(&[file]).unwrap();
        let dex = DexFile::parse(&bytes).unwrap();
        assert_ne!(dex.class_defs[0].static_values_off, 0);
        let values = dex.static_values_for(0).unwrap();
        use crate::dex::values::EncodedValue;
        assert_eq!(values.len(), 4); // trailing PLAIN trimmed
                                     // static fields are encoded in field_idx order (name-sorted):
                                     // ANSWER, FLAG, NAME, NUMS
        assert_eq!(values[0], EncodedValue::Int(42));
        assert_eq!(values[1], EncodedValue::Boolean(true));
        match &values[2] {
            EncodedValue::Str(idx) => assert_eq!(dex.string(*idx).unwrap(), "hello"),
            other => panic!("expected string static value, got {other:?}"),
        }
        assert_eq!(
            values[3],
            EncodedValue::Array(vec![
                EncodedValue::Int(1),
                EncodedValue::Int(2),
                EncodedValue::Int(3)
            ])
        );
        // smali text round-trip through the disassembler
        let text = format_class_smali(&dex, 0).unwrap();
        assert!(text.contains("ANSWER:I = 42"), "{text}");
        assert!(
            text.contains("NAME:Ljava/lang/String; = \"hello\""),
            "{text}"
        );
        assert!(text.contains("FLAG:Z = true"), "{text}");
        assert!(text.contains(".field public static PLAIN:I\n"), "{text}");
        let reparsed = parse_smali_file(&text).unwrap();
        let bytes2 = build_dex(&[reparsed]).unwrap();
        let dex2 = DexFile::parse(&bytes2).unwrap();
        assert_eq!(
            dex.static_values_for(0).unwrap(),
            dex2.static_values_for(0).unwrap()
        );
    }

    #[test]
    fn build_with_annotations_and_debug() {
        let src = ".class public LTest;\n\
                   .super Ljava/lang/Object;\n\
                   .annotation runtime LSuppressWarnings;\n\
                   \x20   value = \"unchecked\"\n\
                   .end annotation\n\n\
                   .field public count:I\n\
                   .annotation runtime LMyAnno;\n\
                   \x20   level = 0x3\n\
                   .end annotation\n\n\
                   .method public static foo(Ljava/lang/String;)I\n\
                   \x20   .registers 4\n\
                   \x20   .param p0, \"name\"    # Ljava/lang/String;\n\
                   \x20       .annotation runtime LNonNull;\n\
                   \x20       .end annotation\n\
                   \x20   .end param\n\
                   \x20   .line 42\n\
                   \x20   .local v1, \"local1\" Ljava/lang/String;\n\
                   \x20   const/4 v1, 0x0\n\
                   \x20   .line 43\n\
                   \x20   return v1\n\
                   \x20   .annotation runtime LDeprecated;\n\
                   \x20   .end annotation\n\
                   .end method\n";
        let file = parse_smali_file(src).unwrap();
        let bytes = build_dex(&[file]).unwrap();
        let dex = DexFile::parse(&bytes).unwrap();
        let dir = dex.annotations_for(0).unwrap();
        assert_ne!(dir.class_annotations_off, 0);
        let class_set =
            crate::dex::annotations::parse_annotation_set(&bytes, dir.class_annotations_off)
                .unwrap();
        assert_eq!(class_set.len(), 1);
        assert_eq!(crate::dex::strings::decode_mutf8(b"").unwrap(), "");
        let class_desc = dex.type_name(class_set[0].annotation.type_idx).unwrap();
        assert_eq!(class_desc, "LSuppressWarnings;");
        // the string element round-trips
        let elem_val = &class_set[0].annotation.elements[0].1;
        match elem_val {
            crate::dex::values::EncodedValue::Str(idx) => {
                assert_eq!(dex.string(*idx).unwrap(), "unchecked");
            }
            other => panic!("expected string element, got {other:?}"),
        }
        assert_eq!(dir.fields.len(), 1);
        assert_eq!(dir.methods.len(), 1);
        assert_eq!(dir.parameters.len(), 1);
        // debug info: param name + line positions + local
        let cdata = dex.class_data(0).unwrap();
        let m = &cdata.direct_methods[0];
        assert_ne!(m.code_off, 0);
        let code = dex.code_for(m).unwrap();
        assert_ne!(code.debug_info_off, 0);
        let dbg = dex.debug_for(&code).unwrap();
        assert_eq!(dbg.line_start, 42);
        assert_eq!(dbg.parameter_names.len(), 1);
        if let Some(si) = dbg.parameter_names[0] {
            assert_eq!(dex.string(si).unwrap(), "name");
        } else {
            panic!("expected a debug param name");
        }
        let has_local = dbg.events.iter().any(|e| {
            matches!(
                e,
                crate::dex::debug::DebugEvent::StartLocal {
                    name_idx: Some(_),
                    ..
                }
            )
        });
        assert!(
            has_local,
            "expected StartLocal debug event: {:?}",
            dbg.events
        );
        let has_line43 = dbg
            .events
            .iter()
            .any(|e| matches!(e, crate::dex::debug::DebugEvent::Position { line: 43, .. }));
        assert!(has_line43, "expected line 43 position: {:?}", dbg.events);
    }

    #[test]
    fn builder_errors() {
        // missing .registers on a coded method
        let no_regs = TINY.replace("\x20   .registers 2\n\n", "");
        let f = parse_smali_file(&no_regs).unwrap();
        assert!(build_dex(&[f]).is_err());
        // duplicate class
        let f1 = parse_smali_file(TINY).unwrap();
        let f2 = parse_smali_file(TINY).unwrap();
        assert!(build_dex(&[f1, f2]).is_err());
        // empty
        assert!(build_dex(&[]).is_err());
        // unknown access token
        let bad = TINY.replace("public count", "frobnicate count");
        let f = parse_smali_file(&bad).unwrap();
        assert!(build_dex(&[f]).is_err());
    }

    #[test]
    fn hierarchy_cycle_errors() {
        let a = ".class public LA;\n.super LB;\n.method public static foo()V\n    .registers 0\n    return-void\n.end method\n";
        let b = ".class public LB;\n.super LA;\n.method public static foo()V\n    .registers 0\n    return-void\n.end method\n";
        let fa = parse_smali_file(a).unwrap();
        let fb = parse_smali_file(b).unwrap();
        assert!(build_dex(&[fa, fb]).is_err());
    }

    fn tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rv-build-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn build_apk_from_dir() {
        let dir = tempdir("apk1");
        std::fs::create_dir_all(dir.join("smali")).unwrap();
        std::fs::write(
            dir.join("AndroidManifest.xml"),
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<manifest package=\"com.example.test\"><uses-sdk android:minSdkVersion=\"24\" xmlns:android=\"http://schemas.android.com/apk/res/android\" /></manifest>",
        )
        .unwrap();
        std::fs::write(dir.join("smali/Test.smali"), TINY).unwrap();
        std::fs::write(dir.join("hello.txt"), b"hi there").unwrap();
        let apk = build_apk(&dir).unwrap();
        let zip = ZipArchive::parse(&apk).unwrap();
        assert!(zip.contains("AndroidManifest.xml"));
        assert!(zip.contains("classes.dex"));
        assert!(zip.contains("hello.txt"));
        let dex_bytes = zip.read_entry("classes.dex").unwrap();
        let dex = DexFile::parse(&dex_bytes).unwrap();
        assert_eq!(dex.class_defs.len(), 1);
        let manifest = zip.read_entry("AndroidManifest.xml").unwrap();
        let doc = crate::axml::decoder::decode(&manifest).unwrap();
        assert_eq!(doc.root.name, "manifest");
        assert_eq!(
            doc.root
                .attributes
                .iter()
                .find(|a| a.name == "package")
                .unwrap()
                .value,
            "com.example.test"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
