use crate::error::{Result, RvError};
use crate::smali::lexer::{parse_int_literal, tokenize, Tok, Token};
use crate::smali::{opcode_by_mnemonic, opcode_info, Format};

/// A register reference inside a brace list: `vN` or `pN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegOp {
    V(u32),
    P(u32),
}

impl RegOp {
    pub fn format(&self) -> String {
        match self {
            RegOp::V(n) => format!("v{n}"),
            RegOp::P(n) => format!("p{n}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Operand {
    Reg(u32),
    ParamReg(u32),
    Lit(i64),
    Str(String),
    Type(String),
    Field {
        owner: String,
        name: String,
        ty: String,
    },
    Method {
        owner: String,
        name: String,
        proto: String, // "(params)ret" descriptor form
    },
    Proto(String), // "(params)ret"
    CallSite(u32),
    MethodHandle(u32),
    Label(String),
    RegList(Vec<RegOp>),
    RegRange {
        first: u32,
        count: u32,
    },
}

impl Operand {
    pub fn as_reg(&self) -> Option<u32> {
        match self {
            Operand::Reg(r) => Some(*r),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Insn {
    pub opcode: u8,
    pub mnemonic: String,
    pub operands: Vec<Operand>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Payload {
    Packed {
        first_key: i64,
        targets: Vec<String>,
    },
    Sparse {
        entries: Vec<(i64, String)>,
    },
    ArrayData {
        width: u16,
        elements: Vec<u64>, // element bit patterns, width*16 low bits used
    },
}

#[derive(Debug, Clone, PartialEq)]
pub enum BodyItem {
    Label(String),
    Insn(Insn),
    Payload(Payload),
}

#[derive(Debug, Clone, PartialEq)]
pub struct SmaliCatch {
    pub type_desc: Option<String>, // None = catch-all
    pub label: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SmaliTry {
    pub start_label: String,
    pub end_label: String,
    pub catches: Vec<SmaliCatch>,
}

/// A parsed `.annotation` block (smali text form).
#[derive(Debug, Clone, PartialEq)]
pub struct SmaliAnnotation {
    pub visibility: String, // "build" | "runtime" | "system"
    pub type_desc: String,
    pub elements: Vec<(String, AnnotationValue)>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum AnnotationValue {
    /// Raw numeric/boolean literal text (e.g. "42", "-1", "true", "'a'")
    Lit(String),
    Str(String),
    Type(String),
    FieldRef {
        owner: String,
        name: String,
        ty: String,
    },
    MethodRef {
        owner: String,
        name: String,
        proto: String,
    },
    Array(Vec<AnnotationValue>),
    Annotation(Box<SmaliAnnotation>),
}

/// A debug directive captured at a body-item position.
#[derive(Debug, Clone, PartialEq)]
pub struct DebugDirective {
    /// Index into `SmaliMethod.body` at which the directive applies
    /// (== body length for directives after the last item).
    pub at_item: usize,
    pub kind: DebugEventKind,
}

#[derive(Debug, Clone, PartialEq)]
pub enum DebugEventKind {
    Line(u32),
    StartLocal {
        reg: String,
        name: Option<String>,
        ty: Option<String>,
        sig: Option<String>,
    },
    EndLocal {
        reg: String,
    },
    RestartLocal {
        reg: String,
    },
    Prologue,
    Epilogue,
    SetFile(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct SmaliMethod {
    pub access: Vec<String>,
    pub name: String,
    pub params: Vec<String>,
    pub ret: String,
    pub registers: Option<u32>,
    pub param_names: Vec<Option<String>>,
    pub body: Vec<BodyItem>,
    pub tries: Vec<SmaliTry>,
    pub annotations: Vec<SmaliAnnotation>,
    /// Annotations per `.param` line, in encounter order (including
    /// a leading `this` param line for instance methods when present).
    pub param_annotations: Vec<Vec<SmaliAnnotation>>,
    pub debug_events: Vec<DebugDirective>,
}

impl SmaliMethod {
    pub fn proto(&self) -> String {
        format!("({}){}", self.params.join(""), self.ret)
    }
    pub fn is_static(&self) -> bool {
        self.access.iter().any(|a| a == "static")
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SmaliField {
    pub access: Vec<String>,
    pub name: String,
    pub ty: String,
    pub annotations: Vec<SmaliAnnotation>,
    /// Static initializer from `.field ... = value` (DEX
    /// `static_values`), when present.
    pub initial: Option<AnnotationValue>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct SmaliFile {
    pub class_desc: String,
    pub class_access: Vec<String>,
    pub super_desc: Option<String>,
    pub source: Option<String>,
    pub interfaces: Vec<String>,
    pub fields: Vec<SmaliField>,
    pub methods: Vec<SmaliMethod>,
    pub class_annotations: Vec<SmaliAnnotation>,
}

/// Cursor over one line's tokens (or a token slice).
struct Cur<'a> {
    toks: &'a [Token],
    pos: usize,
    line: usize,
    pushback: Vec<Token>,
}

impl<'a> Cur<'a> {
    fn new(toks: &'a [Token]) -> Self {
        Cur {
            toks,
            pos: 0,
            line: toks.first().map(|t| t.line).unwrap_or(0),
            pushback: Vec::new(),
        }
    }
    fn peek(&self) -> Option<Tok> {
        if let Some(t) = self.pushback.last() {
            return Some(t.tok.clone());
        }
        self.toks.get(self.pos).map(|t| t.tok.clone())
    }
    fn next(&mut self) -> Option<Tok> {
        if let Some(t) = self.pushback.pop() {
            return Some(t.tok);
        }
        let t = self.toks.get(self.pos).map(|t| t.tok.clone());
        if t.is_some() {
            self.pos += 1;
        }
        t
    }
    fn pushback_tok(&mut self, tok: Tok) {
        self.pushback.push(Token {
            tok,
            line: self.line,
            col: 0,
        });
    }
    fn at_end(&self) -> bool {
        self.pushback.is_empty() && self.pos >= self.toks.len()
    }
    fn err(&self, msg: impl Into<String>) -> RvError {
        RvError::parse(self.line, msg.into())
    }
    fn expect_comma(&mut self) -> Result<()> {
        match self.next() {
            Some(Tok::Comma) => Ok(()),
            other => Err(self.err(format!("expected ',', found {other:?}"))),
        }
    }
    fn expect_end(&self, what: &str) -> Result<()> {
        if self.at_end() {
            Ok(())
        } else {
            Err(self.err(format!(
                "unexpected trailing tokens in {what}: {:?}",
                self.peek()
            )))
        }
    }
    fn read_type(&mut self) -> Result<String> {
        match self.next() {
            Some(Tok::Type(t)) => Ok(t.clone()),
            Some(Tok::Ident(s)) if is_primitive_type(&s) => Ok(s.clone()),
            // Adjacent primitives lex as one ident, e.g. `(II)V`: split
            // off the first letter and push the rest back.
            Some(Tok::Ident(s)) if s.len() > 1 && s.chars().all(|c| "VZBSIJFD".contains(c)) => {
                // all-primitive ASCII: byte slicing is safe here
                let first = s[..1].to_string();
                let rest = s[1..].to_string();
                self.pushback_tok(Tok::Ident(rest));
                Ok(first)
            }
            other => Err(self.err(format!("expected type descriptor, found {other:?}"))),
        }
    }
    fn read_register(&mut self) -> Result<Operand> {
        match self.next() {
            Some(Tok::Register(r)) => {
                parse_register(&r).ok_or_else(|| self.err(format!("invalid register '{r}'")))
            }
            other => Err(self.err(format!("expected register, found {other:?}"))),
        }
    }
    fn read_label(&mut self) -> Result<String> {
        match self.next() {
            Some(Tok::Label(l)) => Ok(l.clone()),
            other => Err(self.err(format!("expected label, found {other:?}"))),
        }
    }
    fn read_literal(&mut self) -> Result<i64> {
        match self.next() {
            Some(Tok::Number(n)) => parse_int_literal(&n).map_err(|e| self.err(e.to_string())),
            other => Err(self.err(format!("expected literal, found {other:?}"))),
        }
    }
}

fn is_primitive_type(s: &str) -> bool {
    matches!(s, "V" | "Z" | "B" | "S" | "C" | "I" | "J" | "F" | "D")
}

pub fn parse_register(raw: &str) -> Option<Operand> {
    let (is_param, num) = if let Some(rest) = raw.strip_prefix('v') {
        (false, rest)
    } else {
        let rest = raw.strip_prefix('p')?;
        (true, rest)
    };
    let n: u32 = num.parse().ok()?;
    Some(if is_param {
        Operand::ParamReg(n)
    } else {
        Operand::Reg(n)
    })
}

fn reg_raw(op: &Operand) -> String {
    match op {
        Operand::Reg(n) => format!("v{n}"),
        Operand::ParamReg(n) => format!("p{n}"),
        _ => String::new(),
    }
}

fn read_field_ref(cur: &mut Cur) -> Result<Operand> {
    // OwnerType -> name : Type   (Colon+Type tokens from lexer)
    let owner = cur.read_type()?;
    match cur.next() {
        Some(Tok::Arrow) => {}
        other => return Err(cur.err(format!("expected '->' in field reference, found {other:?}"))),
    }
    let name = match cur.next() {
        Some(Tok::Ident(s)) => s.clone(),
        Some(Tok::Register(s)) => s.clone(), // member literally named e.g. `p3`
        other => return Err(cur.err(format!("expected field name, found {other:?}"))),
    };
    match cur.next() {
        Some(Tok::Colon) => {}
        other => return Err(cur.err(format!("expected ':' in field reference, found {other:?}"))),
    }
    let ty = cur.read_type()?;
    Ok(Operand::Field { owner, name, ty })
}

fn read_proto_tokens(cur: &mut Cur) -> Result<String> {
    // '(' params ')' ret
    match cur.next() {
        Some(Tok::LParen) => {}
        other => return Err(cur.err(format!("expected '(' in method prototype, found {other:?}"))),
    }
    let mut params = String::new();
    loop {
        match cur.peek() {
            Some(Tok::RParen) => {
                cur.next();
                break;
            }
            Some(_) => {
                let t = cur.read_type()?;
                params.push_str(&t);
            }
            None => return Err(cur.err("unterminated method prototype")),
        }
    }
    let ret = cur.read_type()?;
    Ok(format!("({params}){ret}"))
}

fn read_method_ref(cur: &mut Cur) -> Result<Operand> {
    let owner = cur.read_type()?;
    match cur.next() {
        Some(Tok::Arrow) => {}
        other => {
            return Err(cur.err(format!(
                "expected '->' in method reference, found {other:?}"
            )))
        }
    }
    let name = match cur.next() {
        Some(Tok::Ident(s)) => s.clone(),
        Some(Tok::Register(s)) => s.clone(),
        other => return Err(cur.err(format!("expected method name, found {other:?}"))),
    };
    let proto = read_proto_tokens(cur)?;
    Ok(Operand::Method { owner, name, proto })
}

fn read_reg_list(cur: &mut Cur) -> Result<Operand> {
    // {v0, v1, ...} or {v0 .. v3}
    match cur.next() {
        Some(Tok::LBrace) => {}
        other => return Err(cur.err(format!("expected '{{', found {other:?}"))),
    }
    let mut regs: Vec<Operand> = Vec::new();
    loop {
        match cur.peek() {
            Some(Tok::RBrace) => {
                cur.next();
                break;
            }
            Some(Tok::Register(_)) => {
                regs.push(cur.read_register()?);
                match cur.peek() {
                    Some(Tok::RangeDots) => {
                        cur.next();
                        let last = cur.read_register()?;
                        let first = regs.first().and_then(|o| o.as_reg()).unwrap_or(0);
                        let lastn = last.as_reg().unwrap_or(first);
                        if lastn < first {
                            return Err(cur.err("register range end before start"));
                        }
                        match cur.next() {
                            Some(Tok::RBrace) => {
                                return Ok(Operand::RegRange {
                                    first,
                                    count: lastn - first + 1,
                                });
                            }
                            other => {
                                return Err(cur.err(format!(
                                    "expected '}}' after register range, found {other:?}"
                                )))
                            }
                        }
                    }
                    Some(Tok::Comma) => {
                        cur.next();
                    }
                    Some(Tok::RBrace) => {}
                    other => {
                        return Err(cur.err(format!(
                            "expected ',', '}}' or '..' in register list, found {other:?}"
                        )))
                    }
                }
            }
            other => return Err(cur.err(format!("expected register in list, found {other:?}"))),
        }
    }
    let mut out = Vec::with_capacity(regs.len());
    for r in regs {
        match r {
            Operand::Reg(n) => out.push(RegOp::V(n)),
            Operand::ParamReg(n) => out.push(RegOp::P(n)),
            _ => return Err(cur.err("expected register in brace list")),
        }
    }
    Ok(Operand::RegList(out))
}

fn read_index_ref(cur: &mut Cur, what: &str) -> Result<u32> {
    // forms: `anything@123` lexed as Ident("call_site@123")? Our lexer
    // reads ident chars without '@', so handle: Ident(name) '@'?? '@' is
    // not lexed. Instead disassembler emits e.g. `call_site@0`... see
    // lexer note: '@' currently errors. We support tokens:
    // Ident("call_site") then ??? -- handled by tokenize extension:
    // see lexer: '@' is tokenized as part of Ident when followed by digits.
    match cur.next() {
        Some(Tok::Ident(s)) => {
            if let Some(idx) = s.rsplit('@').next().and_then(|x| x.parse::<u32>().ok()) {
                if s.contains('@') {
                    return Ok(idx);
                }
            }
            Err(cur.err(format!("expected {what} reference, found '{s}'")))
        }
        other => Err(cur.err(format!("expected {what} reference, found {other:?}"))),
    }
}

/// Parse one instruction from its tokens (single line slice, mnemonic first).
pub fn parse_insn_from_tokens(toks: &[Token]) -> Result<Insn> {
    let mut cur = Cur::new(toks);
    let mnemonic = match cur.next() {
        Some(Tok::Ident(s)) => s.clone(),
        other => return Err(cur.err(format!("expected instruction mnemonic, found {other:?}"))),
    };
    let opcode = opcode_by_mnemonic(&mnemonic)
        .ok_or_else(|| cur.err(format!("unknown instruction mnemonic '{mnemonic}'")))?;
    let (_, format) = opcode_info(opcode)
        .ok_or_else(|| cur.err(format!("unknown instruction mnemonic '{mnemonic}'")))?;
    let operands = parse_operands(&mut cur, opcode, format)?;
    cur.expect_end(&mnemonic)?;
    Ok(Insn {
        opcode,
        mnemonic,
        operands,
    })
}

fn parse_operands(cur: &mut Cur, opcode: u8, format: Format) -> Result<Vec<Operand>> {
    use Format as F;
    let mut ops = Vec::new();
    let reg = |cur: &mut Cur, ops: &mut Vec<Operand>| -> Result<()> {
        ops.push(cur.read_register()?);
        Ok(())
    };
    let comma = |cur: &mut Cur| -> Result<()> { cur.expect_comma() };
    match format {
        F::F10x => {}
        F::F11x => reg(cur, &mut ops)?,
        F::F12x => {
            reg(cur, &mut ops)?;
            comma(cur)?;
            reg(cur, &mut ops)?;
        }
        F::F22x | F::F32x => {
            reg(cur, &mut ops)?;
            comma(cur)?;
            reg(cur, &mut ops)?;
        }
        F::F23x => {
            reg(cur, &mut ops)?;
            comma(cur)?;
            reg(cur, &mut ops)?;
            comma(cur)?;
            reg(cur, &mut ops)?;
        }
        F::F11n => {
            reg(cur, &mut ops)?;
            comma(cur)?;
            ops.push(Operand::Lit(cur.read_literal()?));
        }
        F::F21s | F::F31i | F::F21h => {
            reg(cur, &mut ops)?;
            comma(cur)?;
            ops.push(Operand::Lit(cur.read_literal()?));
        }
        F::F51l => {
            reg(cur, &mut ops)?;
            comma(cur)?;
            ops.push(Operand::Lit(cur.read_literal()?));
        }
        F::F21c => {
            reg(cur, &mut ops)?;
            comma(cur)?;
            let operand = match opcode {
                0x1A => match cur.next() {
                    Some(Tok::Str(s)) => Operand::Str(s.clone()),
                    other => {
                        return Err(cur.err(format!(
                            "const-string expects a string literal, found {other:?}"
                        )))
                    }
                },
                0xFE => Operand::MethodHandle(read_index_ref(cur, "method_handle")?),
                0xFF => Operand::Proto(read_proto_tokens(cur)?),
                0x60..=0x6D => read_field_ref(cur)?, // sget*/sput*
                _ => Operand::Type(cur.read_type()?),
            };
            ops.push(operand);
        }
        F::F31c => {
            reg(cur, &mut ops)?;
            comma(cur)?;
            match cur.next() {
                Some(Tok::Str(s)) => ops.push(Operand::Str(s.clone())),
                other => {
                    return Err(cur.err(format!(
                        "const-string/jumbo expects a string literal, found {other:?}"
                    )))
                }
            }
        }
        F::F22c => {
            reg(cur, &mut ops)?;
            comma(cur)?;
            if opcode == 0x20 || opcode == 0x23 {
                // instance-of / new-array: reg, reg, type
                reg(cur, &mut ops)?;
                comma(cur)?;
                ops.push(Operand::Type(cur.read_type()?));
            } else {
                // iget*/iput*: reg, reg, field
                reg(cur, &mut ops)?;
                comma(cur)?;
                ops.push(read_field_ref(cur)?);
            }
        }
        F::F35c => {
            ops.push(read_reg_list(cur)?);
            comma(cur)?;
            let operand = match opcode {
                0x24 => Operand::Type(cur.read_type()?),
                0xFC => Operand::CallSite(read_index_ref(cur, "call_site")?),
                _ => read_method_ref(cur)?,
            };
            ops.push(operand);
        }
        F::F3rc => {
            ops.push(read_reg_list(cur)?);
            comma(cur)?;
            let operand = match opcode {
                0x25 => Operand::Type(cur.read_type()?),
                0xFD => Operand::CallSite(read_index_ref(cur, "call_site")?),
                _ => read_method_ref(cur)?,
            };
            ops.push(operand);
        }
        F::F45cc => {
            ops.push(read_reg_list(cur)?);
            comma(cur)?;
            ops.push(read_method_ref(cur)?);
            comma(cur)?;
            ops.push(Operand::Proto(read_proto_tokens(cur)?));
        }
        F::F4rcc => {
            ops.push(read_reg_list(cur)?);
            comma(cur)?;
            ops.push(read_method_ref(cur)?);
            comma(cur)?;
            ops.push(Operand::Proto(read_proto_tokens(cur)?));
        }
        F::F31t => {
            reg(cur, &mut ops)?;
            comma(cur)?;
            ops.push(Operand::Label(cur.read_label()?));
        }
        F::F10t | F::F20t | F::F30t => {
            ops.push(Operand::Label(cur.read_label()?));
        }
        F::F22t => {
            reg(cur, &mut ops)?;
            comma(cur)?;
            reg(cur, &mut ops)?;
            comma(cur)?;
            ops.push(Operand::Label(cur.read_label()?));
        }
        F::F21t => {
            reg(cur, &mut ops)?;
            comma(cur)?;
            ops.push(Operand::Label(cur.read_label()?));
        }
        F::F22s | F::F22b => {
            reg(cur, &mut ops)?;
            comma(cur)?;
            reg(cur, &mut ops)?;
            comma(cur)?;
            ops.push(Operand::Lit(cur.read_literal()?));
        }
    }
    Ok(ops)
}

/// Parse a snippet containing only instructions/labels (no directives
/// other than payloads), as produced by our disassembler for a method
/// body. Used for round-trip assembly.
pub fn parse_body_text(src: &str) -> Result<Vec<BodyItem>> {
    let file_items = parse_lines(src, true)?;
    Ok(file_items)
}

struct LineGroup {
    line: usize,
    toks: Vec<Token>,
}

fn group_lines(src: &str) -> Result<Vec<LineGroup>> {
    let toks = tokenize(src)?;
    let mut lines: Vec<LineGroup> = Vec::new();
    for t in toks {
        match lines.last_mut() {
            Some(g) if g.line == t.line => g.toks.push(t),
            _ => lines.push(LineGroup {
                line: t.line,
                toks: vec![t],
            }),
        }
    }
    Ok(lines)
}

/// Parse a .array-data element token into its low-width bit pattern.
pub fn parse_array_element(raw: &str, width: u16) -> Result<u64> {
    let mut s = raw.to_string();
    let is_hex = s.to_lowercase().starts_with("0x") || s.to_lowercase().starts_with("-0x");
    // float/double decimal forms
    if !is_hex {
        if let Some(stripped) = s.strip_suffix(['f', 'F']) {
            let v: f32 = stripped.trim().parse().map_err(|_| {
                RvError::invalid_data(format!("invalid float array element '{raw}'"))
            })?;
            return Ok(mask_bits(v.to_bits() as u64, width));
        }
        if let Some(stripped) = s.strip_suffix(['d', 'D']) {
            let v: f64 = stripped.trim().parse().map_err(|_| {
                RvError::invalid_data(format!("invalid double array element '{raw}'"))
            })?;
            return Ok(mask_bits(v.to_bits(), width));
        }
    }
    // type suffixes that are unambiguous
    if !is_hex && s.ends_with('c') {
        s.pop();
    }
    if s.ends_with(['t', 's', 'i', 'l', 'T', 'S', 'I', 'L']) && s.len() > 1 && !is_hex {
        s.pop();
    }
    if is_hex && s.ends_with(['t', 's', 'i', 'l']) {
        // 't','s','i','l' are not hex digits, safe to strip after hex too
        s.pop();
    }
    let v = parse_int_literal(&s)?;
    Ok(mask_bits(v as u64, width))
}

fn mask_bits(v: u64, width: u16) -> u64 {
    let bits = (width as u32) * 8;
    if bits >= 64 {
        v
    } else if bits == 0 {
        0
    } else {
        v & ((1u64 << bits) - 1)
    }
}

fn parse_lines(src: &str, body_only: bool) -> Result<Vec<BodyItem>> {
    let lines = group_lines(src)?;
    let mut items: Vec<BodyItem> = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let g = &lines[i];
        let first = &g.toks[0].tok;
        match first {
            Tok::Label(name) => {
                items.push(BodyItem::Label(name.clone()));
                i += 1;
            }
            Tok::Directive(d) if d == ".packed-switch" || d == ".packed-switch-payload" => {
                let mut cur = Cur::new(&g.toks);
                cur.next();
                let first_key = if cur.at_end() { 0 } else { cur.read_literal()? };
                cur.expect_end(".packed-switch")?;
                let mut targets = Vec::new();
                i += 1;
                loop {
                    if i >= lines.len() {
                        return Err(RvError::parse(
                            g.line,
                            "unterminated .packed-switch payload",
                        ));
                    }
                    let lg = &lines[i];
                    match &lg.toks[0].tok {
                        Tok::Directive(e) if e == ".end" => {
                            i += 1;
                            break;
                        }
                        Tok::Label(l) => {
                            targets.push(l.clone());
                            i += 1;
                        }
                        other => {
                            return Err(RvError::parse(
                                lg.line,
                                format!("expected switch target label, found {other:?}"),
                            ))
                        }
                    }
                }
                items.push(BodyItem::Payload(Payload::Packed { first_key, targets }));
            }
            Tok::Directive(d) if d == ".sparse-switch" || d == ".sparse-switch-payload" => {
                let mut entries = Vec::new();
                i += 1;
                loop {
                    if i >= lines.len() {
                        return Err(RvError::parse(
                            g.line,
                            "unterminated .sparse-switch payload",
                        ));
                    }
                    let lg = &lines[i];
                    match &lg.toks[0].tok {
                        Tok::Directive(e) if e == ".end" => {
                            i += 1;
                            break;
                        }
                        Tok::Number(_) => {
                            let mut cur = Cur::new(&lg.toks);
                            let key = cur.read_literal()?;
                            match cur.next() {
                                Some(Tok::Arrow) => {}
                                other => {
                                    return Err(cur.err(format!(
                                        "expected '->' in sparse-switch entry, found {other:?}"
                                    )))
                                }
                            }
                            let label = cur.read_label()?;
                            cur.expect_end(".sparse-switch entry")?;
                            entries.push((key, label));
                            i += 1;
                        }
                        other => {
                            return Err(RvError::parse(
                                lg.line,
                                format!("expected sparse-switch entry, found {other:?}"),
                            ))
                        }
                    }
                }
                items.push(BodyItem::Payload(Payload::Sparse { entries }));
            }
            Tok::Directive(d) if d == ".array-data" => {
                let mut cur = Cur::new(&g.toks);
                cur.next();
                let width = cur.read_literal()? as u16;
                cur.expect_end(".array-data")?;
                if width == 0 || width > 8 {
                    return Err(cur.err(format!(".array-data width {width} out of range 1..=8")));
                }
                let mut elements = Vec::new();
                i += 1;
                loop {
                    if i >= lines.len() {
                        return Err(RvError::parse(g.line, "unterminated .array-data"));
                    }
                    let lg = &lines[i];
                    match &lg.toks[0].tok {
                        Tok::Directive(e) if e == ".end" => {
                            i += 1;
                            break;
                        }
                        Tok::Number(n) => {
                            elements.push(
                                parse_array_element(n, width)
                                    .map_err(|e| RvError::parse(lg.line, e.to_string()))?,
                            );
                            i += 1;
                        }
                        other => {
                            return Err(RvError::parse(
                                lg.line,
                                format!("expected .array-data element, found {other:?}"),
                            ))
                        }
                    }
                }
                items.push(BodyItem::Payload(Payload::ArrayData { width, elements }));
            }
            Tok::Directive(d) => {
                if body_only {
                    return Err(RvError::parse(
                        g.line,
                        format!("unexpected directive '{d}' in method body fragment"),
                    ));
                }
                // handled by file parser; here just skip (unused path)
                i += 1;
            }
            Tok::Ident(_) => {
                items.push(BodyItem::Insn(parse_insn_from_tokens(&g.toks)?));
                i += 1;
            }
            other => {
                return Err(RvError::parse(
                    g.line,
                    format!("unexpected token {other:?} at start of line"),
                ))
            }
        }
    }
    Ok(items)
}

/// Parse a full `.smali` file (baksmali output format).
pub fn parse_smali_file(src: &str) -> Result<SmaliFile> {
    let lines = group_lines(src)?;
    let mut file = SmaliFile::default();
    let mut i = 0usize;
    let mut last_field_idx: Option<usize> = None;
    while i < lines.len() {
        let g = &lines[i];
        match &g.toks[0].tok {
            Tok::Directive(d) => {
                if d.as_str() != ".field" && d.as_str() != ".annotation" {
                    last_field_idx = None;
                }
                let mut cur = Cur::new(&g.toks);
                cur.next();
                match d.as_str() {
                    ".class" => {
                        // access flags..., Type
                        let mut last_type: Option<String> = None;
                        let mut access: Vec<String> = Vec::new();
                        while !cur.at_end() {
                            match cur.peek() {
                                Some(Tok::Type(_)) => last_type = Some(cur.read_type()?),
                                Some(Tok::Ident(s)) if is_primitive_type(&s) => {
                                    last_type = Some(cur.read_type()?)
                                }
                                Some(Tok::Ident(s)) => {
                                    access.push(s);
                                    cur.next();
                                }
                                other => {
                                    return Err(
                                        cur.err(format!("unexpected token in .class: {other:?}"))
                                    )
                                }
                            }
                        }
                        file.class_desc =
                            last_type.ok_or_else(|| cur.err(".class directive without a type"))?;
                        file.class_access = access;
                    }
                    ".super" => {
                        file.super_desc = Some(cur.read_type()?);
                        cur.expect_end(".super")?;
                    }
                    ".source" => match cur.next() {
                        Some(Tok::Str(s)) => file.source = Some(s.clone()),
                        Some(Tok::Type(t)) => file.source = Some(t.clone()),
                        other => {
                            return Err(
                                cur.err(format!(".source expects a string, found {other:?}"))
                            )
                        }
                    },
                    ".implements" => {
                        file.interfaces.push(cur.read_type()?);
                        cur.expect_end(".implements")?;
                    }
                    ".field" => {
                        let mut fidx = i;
                        let f = parse_field_line(&mut cur, &lines, &mut fidx)?;
                        file.fields.push(f);
                        last_field_idx = Some(file.fields.len() - 1);
                        // Advance like parse_annotation_body: simple
                        // values leave fidx on the field line; array /
                        // nested values advance past consumed lines.
                        if fidx < lines.len() && lines[fidx].line == g.line {
                            i = fidx + 1;
                        } else {
                            i = fidx;
                        }
                        continue;
                    }
                    ".annotation" => {
                        let ann = parse_annotation_block(&lines, &mut i)?;
                        if let Some(fi) = last_field_idx {
                            file.fields[fi].annotations.push(ann);
                        } else {
                            file.class_annotations.push(ann);
                        }
                        continue;
                    }
                    ".method" => {
                        let (method, next_i) = parse_method_block(&lines, i)?;
                        file.methods.push(method);
                        i = next_i;
                        continue;
                    }
                    other => {
                        // Unknown top-level directive: skip the line.
                        let _ = other;
                    }
                }
                i += 1;
            }
            Tok::Ident(_) => {
                // Stray top-level line (should not happen in valid smali).
                return Err(RvError::parse(
                    g.line,
                    "unexpected instruction outside a method",
                ));
            }
            Tok::Label(_) => {
                return Err(RvError::parse(g.line, "label outside a method"));
            }
            other => {
                return Err(RvError::parse(
                    g.line,
                    format!("unexpected token {other:?} at top level"),
                ))
            }
        }
    }
    Ok(file)
}

fn is_end_annotation(g: &LineGroup) -> bool {
    matches!(&g.toks[0].tok, Tok::Directive(d) if d == ".end")
        && matches!(g.toks.get(1).map(|t| &t.tok), Some(Tok::Ident(s)) if s == "annotation")
}

fn parse_annotation_value<'a>(
    cur: &mut Cur<'a>,
    lines: &'a [LineGroup],
    idx: &mut usize,
) -> Result<AnnotationValue> {
    match cur.next() {
        Some(Tok::Str(s)) => Ok(AnnotationValue::Str(s)),
        Some(Tok::Number(n)) => Ok(AnnotationValue::Lit(n)),
        Some(Tok::Ident(s)) => Ok(AnnotationValue::Lit(s)),
        Some(Tok::Type(t)) => {
            if matches!(cur.peek(), Some(Tok::Arrow)) {
                cur.next();
                let name = match cur.next() {
                    Some(Tok::Ident(s)) => s,
                    Some(Tok::Register(s)) => s,
                    other => {
                        return Err(cur.err(format!(
                            "expected member name in annotation reference, found {other:?}"
                        )))
                    }
                };
                if matches!(cur.peek(), Some(Tok::LParen)) {
                    let proto = read_proto_tokens(cur)?;
                    Ok(AnnotationValue::MethodRef {
                        owner: t,
                        name,
                        proto,
                    })
                } else {
                    match cur.next() {
                        Some(Tok::Colon) => {}
                        other => {
                            return Err(cur.err(format!(
                                "expected ':' in annotation field reference, found {other:?}"
                            )))
                        }
                    }
                    let ty = cur.read_type()?;
                    Ok(AnnotationValue::FieldRef { owner: t, name, ty })
                }
            } else {
                Ok(AnnotationValue::Type(t))
            }
        }
        Some(Tok::LBrace) => {
            let mut items = Vec::new();
            // Index of the line `cur` was loaded from. Nested
            // annotation parsing advances *idx past consumed lines,
            // so on exhaustion we either step to the next line (cur
            // still belongs to *idx) or load lines[*idx] as-is.
            let mut loaded_idx = *idx;
            loop {
                match cur.peek() {
                    Some(Tok::RBrace) => {
                        cur.next();
                        // Consume the closing line (multi-line arrays
                        // put '}' on its own line, already loaded).
                        *idx += 1;
                        break;
                    }
                    Some(Tok::Comma) => {
                        cur.next();
                    }
                    Some(_) => {
                        items.push(parse_annotation_value(cur, lines, idx)?);
                    }
                    None => {
                        if loaded_idx == *idx {
                            *idx += 1;
                        }
                        if *idx >= lines.len() {
                            return Err(cur.err("unterminated annotation array value"));
                        }
                        *cur = Cur::new(&lines[*idx].toks);
                        loaded_idx = *idx;
                    }
                }
            }
            Ok(AnnotationValue::Array(items))
        }
        Some(Tok::Directive(d)) if d == ".annotation" => {
            // nested annotation: header is the rest of this line,
            // elements follow on subsequent lines
            let visibility = match cur.next() {
                Some(Tok::Ident(s)) => s,
                _ => "runtime".to_string(),
            };
            let ty = cur.read_type()?;
            *idx += 1;
            let ann = parse_annotation_body(lines, idx, visibility, ty)?;
            Ok(AnnotationValue::Annotation(Box::new(ann)))
        }
        other => Err(cur.err(format!("unexpected annotation value token {other:?}"))),
    }
}

fn parse_annotation_body(
    lines: &[LineGroup],
    idx: &mut usize,
    visibility: String,
    type_desc: String,
) -> Result<SmaliAnnotation> {
    let mut elements = Vec::new();
    loop {
        if *idx >= lines.len() {
            return Err(RvError::parse(
                lines.last().map(|g| g.line).unwrap_or(0),
                "unterminated .annotation block",
            ));
        }
        let g = &lines[*idx];
        if is_end_annotation(g) {
            *idx += 1;
            break;
        }
        let mut cur = Cur::new(&g.toks);
        let name = match cur.next() {
            Some(Tok::Ident(s)) => s,
            Some(Tok::Register(s)) => s,
            other => {
                return Err(cur.err(format!("expected annotation element name, found {other:?}")))
            }
        };
        match cur.next() {
            Some(Tok::EqSign) => {}
            other => {
                return Err(cur.err(format!(
                    "expected '=' after annotation element '{name}', found {other:?}"
                )))
            }
        }
        let value = parse_annotation_value(&mut cur, lines, idx)?;
        // parse_annotation_value for simple values does not advance
        // idx; nested annotations advance it past their .end line.
        // Detect whether idx still points at this element line: if
        // the value was a nested annotation, idx already moved.
        // We track by checking whether the current line cursor moved:
        // (handled by comparing before/after via a marker below)
        elements.push((name, value));
        // If idx still refers to the element line g, step over it.
        // Nested-annotation parsing sets *idx to the line after its
        // .end, which is > the element line index. We cannot easily
        // distinguish here, so parse_annotation_value returns via
        // the idx advancement protocol: simple values leave idx at
        // the element line; nested values advance beyond it. The
        // loop-top check uses the line number stored before parsing.
        // (See advance logic in parse_annotation_value callers.)
        // NOTE: simplest correct advance: if *idx line is still g's
        // line number, move to next.
        if *idx < lines.len() && (lines[*idx].line == g.line || std::ptr::eq(&lines[*idx], g)) {
            *idx += 1;
        }
        // When the value was simple, *idx == element index; when it
        // was nested, *idx already points past the nested block.
        // The ptr/line checks above only advance in the simple case
        // because nested advance moves past g's line.
        let _ = &cur;
    }
    Ok(SmaliAnnotation {
        visibility,
        type_desc,
        elements,
    })
}

/// Parse an `.annotation` block starting at lines[*idx] (the header
/// line). On return *idx is the line after `.end annotation`.
fn parse_annotation_block(lines: &[LineGroup], idx: &mut usize) -> Result<SmaliAnnotation> {
    let header = &lines[*idx];
    let mut cur = Cur::new(&header.toks);
    cur.next(); // .annotation
    let visibility = match cur.next() {
        Some(Tok::Ident(s)) => s,
        _ => "runtime".to_string(),
    };
    let type_desc = cur.read_type()?;
    *idx += 1;
    parse_annotation_body(lines, idx, visibility, type_desc)
}

fn parse_field_line<'a>(
    cur: &mut Cur<'a>,
    lines: &'a [LineGroup],
    idx: &mut usize,
) -> Result<SmaliField> {
    let mut access = Vec::new();
    let mut name: Option<String> = None;
    let mut ty: Option<String> = None;
    let mut initial: Option<AnnotationValue> = None;
    while !cur.at_end() {
        match cur.peek() {
            Some(Tok::Ident(s)) if name.is_none() && ty.is_none() => {
                // could be access flag or the field name; name is the
                // ident immediately before ':' — decide by lookahead.
                let after = cur.toks.get(cur.pos + 1).map(|t| &t.tok);
                if matches!(after, Some(Tok::Colon)) {
                    name = Some(s.clone());
                    cur.next();
                } else {
                    access.push(s.clone());
                    cur.next();
                }
            }
            Some(Tok::Register(s)) if name.is_none() && ty.is_none() => {
                // a field literally named e.g. `p3`
                let after = cur.toks.get(cur.pos + 1).map(|t| &t.tok);
                if matches!(after, Some(Tok::Colon)) {
                    name = Some(s.clone());
                    cur.next();
                } else {
                    return Err(cur.err("unexpected register token in .field line"));
                }
            }
            Some(Tok::Colon) => {
                cur.next();
                ty = Some(cur.read_type()?);
            }
            Some(Tok::EqSign) => {
                cur.next();
                initial = Some(parse_annotation_value(cur, lines, idx)?);
            }
            other => return Err(cur.err(format!("unexpected token in .field line: {other:?}"))),
        }
    }
    Ok(SmaliField {
        access,
        name: name.ok_or_else(|| cur.err(".field without a name"))?,
        ty: ty.ok_or_else(|| cur.err(".field without a type"))?,
        annotations: Vec::new(),
        initial,
    })
}

fn parse_method_block(lines: &[LineGroup], start: usize) -> Result<(SmaliMethod, usize)> {
    let header = &lines[start];
    let mut cur = Cur::new(&header.toks);
    cur.next(); // .method
                // access flags..., name '(' params ')' ret
    let mut access = Vec::new();
    let name: String = loop {
        match cur.peek() {
            Some(Tok::Ident(_)) => {
                let after = cur.toks.get(cur.pos + 1).map(|t| &t.tok);
                if matches!(after, Some(Tok::LParen)) {
                    match cur.next() {
                        Some(Tok::Ident(s)) => break s,
                        _ => unreachable!(),
                    }
                } else {
                    match cur.next() {
                        Some(Tok::Ident(s)) => access.push(s),
                        _ => unreachable!(),
                    }
                }
            }
            Some(Tok::Register(_)) => {
                let after = cur.toks.get(cur.pos + 1).map(|t| &t.tok);
                if matches!(after, Some(Tok::LParen)) {
                    match cur.next() {
                        Some(Tok::Register(s)) => break s,
                        _ => unreachable!(),
                    }
                } else {
                    return Err(cur.err("unexpected register token in .method header"));
                }
            }
            other => return Err(cur.err(format!("unexpected token in .method header: {other:?}"))),
        }
    };
    // proto
    let proto = read_proto_tokens(&mut cur)?;
    cur.expect_end(".method header")?;
    let (params, ret) = split_proto(&proto);

    let mut method = SmaliMethod {
        access,
        name,
        params,
        ret,
        registers: None,
        param_names: Vec::new(),
        body: Vec::new(),
        tries: Vec::new(),
        annotations: Vec::new(),
        param_annotations: Vec::new(),
        debug_events: Vec::new(),
    };

    let mut i = start + 1;
    // Collect body lines until .end method, then parse the collected
    // fragment with the body parser (labels/payloads/instructions),
    // while interpreting method-level directives along the way.
    let mut body_start_line = 0usize;
    let mut body_lines: Vec<LineGroup> = Vec::new();
    let mut current_param: Option<usize> = None;
    let mut last_local_reg: Option<String> = None;

    while i < lines.len() {
        let g = &lines[i];
        match &g.toks[0].tok {
            Tok::Directive(d) => {
                match d.as_str() {
                    ".end" => {
                        // .end method | .end packed-switch etc. Payload
                        // .end lines are part of body fragments.
                        let second = g.toks.get(1).map(|t| &t.tok);
                        if matches!(second, Some(Tok::Ident(s)) if s == "method") {
                            flush_body(&mut body_lines, &mut method, body_start_line)?;
                            return Ok((method, i + 1));
                        }
                        if matches!(second, Some(Tok::Ident(s)) if s == "param") {
                            current_param = None;
                            i += 1;
                            continue;
                        }
                        if matches!(second, Some(Tok::Ident(s)) if s == "local") {
                            flush_body(&mut body_lines, &mut method, body_start_line)?;
                            if let Some(reg) = last_local_reg.clone() {
                                let at = method.body.len();
                                method.debug_events.push(DebugDirective {
                                    at_item: at,
                                    kind: DebugEventKind::EndLocal { reg },
                                });
                            }
                            i += 1;
                            continue;
                        }
                        if body_lines.is_empty() {
                            body_start_line = g.line;
                        }
                        body_lines.push(clone_line(g));
                        i += 1;
                    }
                    ".registers" | ".locals" => {
                        let mut c = Cur::new(&g.toks);
                        c.next();
                        let n = c.read_literal()?;
                        if d == ".registers" {
                            method.registers = Some(n as u32);
                        } else if method.registers.is_none() {
                            // locals count alone doesn't give registers
                            // without ins_size; keep None.
                        }
                        i += 1;
                    }
                    ".param" => {
                        flush_body(&mut body_lines, &mut method, body_start_line)?;
                        // .param p0, "name"  # type   (comment stripped)
                        let mut pname: Option<String> = None;
                        for t in &g.toks[1..] {
                            if let Tok::Str(s) = &t.tok {
                                pname = Some(s.clone());
                            }
                        }
                        method.param_names.push(pname);
                        method.param_annotations.push(Vec::new());
                        current_param = Some(method.param_annotations.len() - 1);
                        i += 1;
                    }
                    ".catch" | ".catchall" => {
                        flush_body(&mut body_lines, &mut method, body_start_line)?;
                        let t = parse_catch_line(&g.toks, d == ".catchall")?;
                        // merge with existing try of same range
                        match method
                            .tries
                            .iter_mut()
                            .find(|x| x.start_label == t.start_label && x.end_label == t.end_label)
                        {
                            Some(existing) => existing.catches.extend(t.catches),
                            None => method.tries.push(t),
                        }
                        i += 1;
                    }
                    ".annotation" => {
                        flush_body(&mut body_lines, &mut method, body_start_line)?;
                        let ann = parse_annotation_block(lines, &mut i)?;
                        if let Some(pi) = current_param {
                            method.param_annotations[pi].push(ann);
                        } else {
                            method.annotations.push(ann);
                        }
                    }
                    ".line" => {
                        flush_body(&mut body_lines, &mut method, body_start_line)?;
                        let mut c = Cur::new(&g.toks);
                        c.next();
                        let n = c.read_literal()?;
                        let at = method.body.len();
                        method.debug_events.push(DebugDirective {
                            at_item: at,
                            kind: DebugEventKind::Line(n as u32),
                        });
                        i += 1;
                    }
                    ".local" => {
                        flush_body(&mut body_lines, &mut method, body_start_line)?;
                        let mut c = Cur::new(&g.toks);
                        c.next();
                        let reg_op = c.read_register()?;
                        let reg = reg_raw(&reg_op);
                        if matches!(c.peek(), Some(Tok::Comma)) {
                            c.next();
                        }
                        let mut name: Option<String> = None;
                        let mut sig: Option<String> = None;
                        let mut ty: Option<String> = None;
                        if let Some(Tok::Str(s)) = c.peek() {
                            c.next();
                            name = Some(s);
                            if let Some(Tok::Str(s2)) = c.peek() {
                                c.next();
                                sig = Some(s2);
                            }
                        }
                        if matches!(c.peek(), Some(Tok::Type(_)) | Some(Tok::Ident(_))) {
                            ty = c.read_type().ok();
                        }
                        last_local_reg = Some(reg.clone());
                        let at = method.body.len();
                        method.debug_events.push(DebugDirective {
                            at_item: at,
                            kind: DebugEventKind::StartLocal { reg, name, ty, sig },
                        });
                        i += 1;
                    }
                    ".end-local" => {
                        flush_body(&mut body_lines, &mut method, body_start_line)?;
                        let mut c = Cur::new(&g.toks);
                        c.next();
                        let reg = reg_raw(&c.read_register()?);
                        let at = method.body.len();
                        method.debug_events.push(DebugDirective {
                            at_item: at,
                            kind: DebugEventKind::EndLocal { reg },
                        });
                        i += 1;
                    }
                    ".restart-local" => {
                        flush_body(&mut body_lines, &mut method, body_start_line)?;
                        let mut c = Cur::new(&g.toks);
                        c.next();
                        let reg = reg_raw(&c.read_register()?);
                        let at = method.body.len();
                        method.debug_events.push(DebugDirective {
                            at_item: at,
                            kind: DebugEventKind::RestartLocal { reg },
                        });
                        i += 1;
                    }
                    ".restart" => {
                        // ".restart local v1" form
                        flush_body(&mut body_lines, &mut method, body_start_line)?;
                        let mut c = Cur::new(&g.toks);
                        c.next();
                        c.next(); // "local"
                        let reg = reg_raw(&c.read_register()?);
                        let at = method.body.len();
                        method.debug_events.push(DebugDirective {
                            at_item: at,
                            kind: DebugEventKind::RestartLocal { reg },
                        });
                        i += 1;
                    }
                    ".prologue" => {
                        flush_body(&mut body_lines, &mut method, body_start_line)?;
                        let at = method.body.len();
                        method.debug_events.push(DebugDirective {
                            at_item: at,
                            kind: DebugEventKind::Prologue,
                        });
                        i += 1;
                    }
                    ".epilogue" => {
                        flush_body(&mut body_lines, &mut method, body_start_line)?;
                        let at = method.body.len();
                        method.debug_events.push(DebugDirective {
                            at_item: at,
                            kind: DebugEventKind::Epilogue,
                        });
                        i += 1;
                    }
                    ".packed-switch"
                    | ".packed-switch-payload"
                    | ".sparse-switch"
                    | ".sparse-switch-payload"
                    | ".array-data" => {
                        if body_lines.is_empty() {
                            body_start_line = g.line;
                        }
                        body_lines.push(clone_line(g));
                        i += 1;
                    }
                    _ => {
                        // .line, .prologue, .local, .restart, .end local
                        // and other debug directives inside a method:
                        // not part of the executable body.
                        i += 1;
                    }
                }
            }
            _ => {
                if body_lines.is_empty() {
                    body_start_line = g.line;
                }
                body_lines.push(clone_line(g));
                i += 1;
            }
        }
    }
    Err(RvError::parse(
        header.line,
        "unterminated .method (missing .end method)",
    ))
}

fn flush_body(
    body_lines: &mut Vec<LineGroup>,
    method: &mut SmaliMethod,
    start_line: usize,
) -> Result<()> {
    if !body_lines.is_empty() {
        let src = lines_to_source(body_lines);
        let items = parse_lines(&src, true).map_err(|e| match e {
            RvError::Parse { message, .. } => RvError::parse(start_line, message),
            other => other,
        })?;
        method.body.extend(items);
        body_lines.clear();
    }
    Ok(())
}

fn clone_line(g: &LineGroup) -> LineGroup {
    LineGroup {
        line: g.line,
        toks: g.toks.clone(),
    }
}

/// Re-serialize token lines back to source text for the body parser.
/// Reconstructing from tokens loses original spacing but preserves
/// every token's meaning for our token-based parsers.
fn lines_to_source(lines: &[LineGroup]) -> String {
    let mut s = String::new();
    for g in lines {
        let mut prev_colon = false;
        for t in &g.toks {
            // No space after ':' so `:Type` re-lexes as a type separator.
            if !prev_colon {
                s.push(' ');
            }
            s.push_str(&token_to_source(&t.tok));
            prev_colon = matches!(t.tok, Tok::Colon);
        }
        s.push('\n');
    }
    s
}

fn token_to_source(tok: &Tok) -> String {
    match tok {
        Tok::Ident(s) => s.clone(),
        Tok::Directive(s) => s.clone(),
        Tok::Register(s) => s.clone(),
        Tok::Str(s) => escape_string_literal(s),
        Tok::Number(s) => s.clone(),
        Tok::Label(s) => format!(":{s}"),
        Tok::Type(s) => s.clone(),
        Tok::Comma => ",".to_string(),
        Tok::LBrace => "{".to_string(),
        Tok::RBrace => "}".to_string(),
        Tok::LParen => "(".to_string(),
        Tok::RParen => ")".to_string(),
        Tok::Arrow => "->".to_string(),
        Tok::RangeDots => "..".to_string(),
        Tok::EqSign => "=".to_string(),
        Tok::Colon => ":".to_string(),
    }
}

pub fn escape_string_literal(s: &str) -> String {
    let mut out = String::from("\"");
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn split_proto(proto: &str) -> (Vec<String>, String) {
    // proto is "(params)ret" produced by read_proto_tokens
    let close = proto.find(')').unwrap_or(proto.len());
    let inner = &proto[1..close];
    let ret = &proto[close + 1..];
    let mut params = Vec::new();
    let chars: Vec<char> = inner.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == 'L' {
            let start = i;
            while i < chars.len() && chars[i] != ';' {
                i += 1;
            }
            if i < chars.len() {
                i += 1; // ';'
            }
            params.push(chars[start..i].iter().collect());
        } else if chars[i] == '[' {
            let start = i;
            while i < chars.len() && chars[i] == '[' {
                i += 1;
            }
            if i < chars.len() && chars[i] == 'L' {
                while i < chars.len() && chars[i] != ';' {
                    i += 1;
                }
                if i < chars.len() {
                    i += 1;
                }
            } else if i < chars.len() {
                i += 1;
            }
            params.push(chars[start..i].iter().collect());
        } else {
            params.push(chars[i].to_string());
            i += 1;
        }
    }
    (params, ret.to_string())
}

fn parse_catch_line(toks: &[Token], catch_all: bool) -> Result<SmaliTry> {
    let mut cur = Cur::new(toks);
    cur.next();
    let type_desc = if catch_all {
        None
    } else {
        Some(cur.read_type()?)
    };
    match cur.next() {
        Some(Tok::LBrace) => {}
        other => return Err(cur.err(format!("expected '{{' in .catch, found {other:?}"))),
    }
    let start_label = cur.read_label()?;
    match cur.next() {
        Some(Tok::RangeDots) => {}
        other => return Err(cur.err(format!("expected '..' in .catch, found {other:?}"))),
    }
    let end_label = cur.read_label()?;
    match cur.next() {
        Some(Tok::RBrace) => {}
        other => return Err(cur.err(format!("expected '}}' in .catch, found {other:?}"))),
    }
    let label = cur.read_label()?;
    cur.expect_end(".catch")?;
    Ok(SmaliTry {
        start_label,
        end_label,
        catches: vec![SmaliCatch { type_desc, label }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_simple_instructions() {
        let items = parse_body_text("move-result-object v0\nreturn-void\n").unwrap();
        assert_eq!(items.len(), 2);
        let items = parse_body_text(":cond_0\nconst/4 v1, 0x7\n").unwrap();
        assert!(matches!(items[0], BodyItem::Label(_)));
    }

    #[test]
    fn parse_refs() {
        let src = "invoke-virtual {v0, v1}, Ljava/lang/String;->length()I\n\
                   iget-object v0, v1, LTest;->name:Ljava/lang/String;\n\
                   const-string v0, \"hi\\n\"\n";
        let items = parse_body_text(src).unwrap();
        assert_eq!(items.len(), 3);
        match &items[0] {
            BodyItem::Insn(i) => assert_eq!(i.mnemonic, "invoke-virtual"),
            _ => panic!("expected insn"),
        }
    }

    #[test]
    fn parse_payloads() {
        let src = ":pswitch_data_0\n\
                   .packed-switch 0x0\n\
                   :pswitch_0\n\
                   :pswitch_1\n\
                   .end packed-switch\n";
        let items = parse_body_text(src).unwrap();
        assert!(matches!(
            items[1],
            BodyItem::Payload(Payload::Packed { .. })
        ));
        let src2 = ".array-data 2\n0x1234\n0x5678\n.end array-data\n";
        let items2 = parse_body_text(src2).unwrap();
        match &items2[0] {
            BodyItem::Payload(Payload::ArrayData { width, elements }) => {
                assert_eq!(*width, 2);
                assert_eq!(elements, &vec![0x1234u64, 0x5678]);
            }
            other => panic!("expected array-data, got {other:?}"),
        }
    }

    #[test]
    fn parse_full_file() {
        let src = ".class public LTest;\n\
                   .super Ljava/lang/Object;\n\
                   .source \"Test.java\"\n\n\
                   .field public count:I\n\n\
                   .method public <init>()V\n\
                   \x20   .registers 2\n\n\
                   \x20   invoke-direct {p0}, Ljava/lang/Object;-><init>()V\n\n\
                   \x20   return-void\n\
                   .end method\n";
        let f = parse_smali_file(src).unwrap();
        assert_eq!(f.class_desc, "LTest;");
        assert_eq!(f.super_desc.as_deref(), Some("Ljava/lang/Object;"));
        assert_eq!(f.source.as_deref(), Some("Test.java"));
        assert_eq!(f.fields.len(), 1);
        assert_eq!(f.fields[0].name, "count");
        assert_eq!(f.methods.len(), 1);
        assert_eq!(f.methods[0].name, "<init>");
        assert_eq!(f.methods[0].registers, Some(2));
    }

    #[test]
    fn parse_annotations_and_debug() {
        let src = ".class public LTest;\n\
                   .super Ljava/lang/Object;\n\
                   .annotation runtime LSuppressWarnings;\n\
                   \x20   value = \"unchecked\"\n\
                   .end annotation\n\n\
                   .field public count:I\n\
                   .annotation runtime LMyAnno;\n\
                   \x20   level = 0x3\n\
                   \x20   flags = {0x1, 0x2}\n\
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
        let f = parse_smali_file(src).unwrap();
        assert_eq!(f.class_annotations.len(), 1);
        assert_eq!(f.class_annotations[0].type_desc, "LSuppressWarnings;");
        assert_eq!(f.fields[0].annotations.len(), 1);
        assert_eq!(f.fields[0].annotations[0].elements.len(), 2);
        let m = &f.methods[0];
        assert_eq!(m.param_names, vec![Some("name".to_string())]);
        assert_eq!(m.param_annotations.len(), 1);
        assert_eq!(m.param_annotations[0].len(), 1);
        assert_eq!(m.annotations.len(), 1);
        // debug events: line42, startlocal, line43 in order
        let kinds: Vec<String> = m
            .debug_events
            .iter()
            .map(|e| format!("{:?}", e.kind))
            .collect();
        assert!(kinds.iter().any(|k| k.contains("Line(42)")), "{kinds:?}");
        assert!(kinds.iter().any(|k| k.contains("StartLocal")), "{kinds:?}");
        assert!(kinds.iter().any(|k| k.contains("Line(43)")), "{kinds:?}");
    }

    #[test]
    fn parse_nested_annotation_array() {
        let src = ".class public LTest;\n\
                   .super Ljava/lang/Object;\n\
                   .annotation runtime LPlugin;\n\
                   \x20   actions = {\n\
                   \x20       .annotation runtime LAction;\n\
                   \x20           name = \"get\"\n\
                   \x20       .end annotation,\n\
                   \x20       .annotation runtime LAction;\n\
                   \x20           name = \"put\"\n\
                   \x20       .end annotation\n\
                   \x20   }\n\
                   .end annotation\n\n\
                   .method public static foo()V\n\
                   \x20   .registers 1\n\
                   \x20   return-void\n\
                   .end method\n";
        let f = parse_smali_file(src).unwrap();
        assert_eq!(f.class_annotations.len(), 1);
        let elems = &f.class_annotations[0].elements;
        assert_eq!(elems.len(), 1);
        match &elems[0].1 {
            AnnotationValue::Array(items) => {
                assert_eq!(items.len(), 2);
                match &items[0] {
                    AnnotationValue::Annotation(a) => {
                        assert_eq!(a.type_desc, "LAction;");
                        assert_eq!(a.elements[0].1, AnnotationValue::Str("get".to_string()));
                    }
                    other => panic!("expected nested annotation, got {other:?}"),
                }
            }
            other => panic!("expected array, got {other:?}"),
        }
        assert_eq!(f.methods.len(), 1);
    }

    #[test]
    fn malformed_bodies_error() {
        assert!(parse_body_text("frobnicate v0\n").is_err());
        assert!(parse_body_text("move v0\n").is_err());
        assert!(parse_body_text("move v0, v99999999999999999\n").is_err());
        assert!(parse_body_text(".packed-switch 0x0\n:pswitch_0\n").is_err());
        assert!(parse_body_text("const-string v0, 5\n").is_err());
        assert!(parse_smali_file(".method public foo()V\nreturn-void\n").is_err());
    }
}
