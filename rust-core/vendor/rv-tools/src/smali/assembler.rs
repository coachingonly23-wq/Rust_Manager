use crate::error::{Result, RvError};
use crate::smali::opcode_info;
use crate::smali::parser::{parse_body_text, BodyItem, Insn, Operand, Payload};
use crate::smali::Format;
use std::collections::HashMap;

/// Resolves textual references to DEX pool indices during assembly.
pub trait RefResolver {
    fn string_idx(&self, s: &str) -> Result<u32>;
    fn type_idx(&self, desc: &str) -> Result<u32>;
    fn field_idx(&self, owner: &str, name: &str, ty: &str) -> Result<u32>;
    fn method_idx(&self, owner: &str, name: &str, proto: &str) -> Result<u32>;
    fn proto_idx(&self, proto: &str) -> Result<u32>;
    fn call_site_idx(&self, idx: u32) -> Result<u32> {
        Ok(idx)
    }
    fn method_handle_idx(&self, idx: u32) -> Result<u32> {
        Ok(idx)
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AssembleOptions {
    /// Register number that `p0` maps to (parameters area base).
    pub param_reg_base: Option<u32>,
}

pub fn payload_width(p: &Payload) -> Result<usize> {
    Ok(match p {
        Payload::Packed { targets, .. } => targets.len() * 2 + 4,
        Payload::Sparse { entries, .. } => entries.len() * 4 + 2,
        Payload::ArrayData { width, elements } => {
            let bytes = elements
                .len()
                .checked_mul(*width as usize)
                .ok_or_else(|| RvError::invalid_data("array-data size overflow"))?;
            bytes.div_ceil(2) + 4
        }
    })
}

fn check_range(v: i64, min: i64, max: i64, what: &str, mnemonic: &str) -> Result<i64> {
    if v < min || v > max {
        return Err(RvError::invalid_data(format!(
            "{mnemonic}: {what} value {v} out of range [{min}..={max}]"
        )));
    }
    Ok(v)
}

struct Encoder<'a> {
    resolver: &'a dyn RefResolver,
    opts: AssembleOptions,
    labels: HashMap<String, u32>,
    switch_addr_by_payload: HashMap<u32, u32>,
}

impl<'a> Encoder<'a> {
    fn reg(&self, op: &Operand, mnemonic: &str) -> Result<u32> {
        match op {
            Operand::Reg(n) => Ok(*n),
            Operand::ParamReg(n) => self
                .opts
                .param_reg_base
                .and_then(|b| b.checked_add(*n))
                .ok_or_else(|| {
                    RvError::invalid_data(format!(
                        "{mnemonic}: parameter register p{n} used without a param_reg_base"
                    ))
                }),
            other => Err(RvError::invalid_data(format!(
                "{mnemonic}: expected register operand, found {other:?}"
            ))),
        }
    }
    fn regs(&self, op: &Operand, mnemonic: &str) -> Result<Vec<u32>> {
        match op {
            Operand::RegList(rs) => {
                let mut out = Vec::with_capacity(rs.len());
                for r in rs {
                    let n = match r {
                        crate::smali::parser::RegOp::V(n) => *n,
                        crate::smali::parser::RegOp::P(n) => self
                            .opts
                            .param_reg_base
                            .and_then(|b| b.checked_add(*n))
                            .ok_or_else(|| {
                                RvError::invalid_data(format!(
                                    "{mnemonic}: parameter register p{n} in list without param_reg_base"
                                ))
                            })?,
                    };
                    out.push(n);
                }
                Ok(out)
            }
            Operand::RegRange { first, count } => Ok((0..*count).map(|k| first + k).collect()),
            other => Err(RvError::invalid_data(format!(
                "{mnemonic}: expected register list, found {other:?}"
            ))),
        }
    }
    fn lit(&self, op: &Operand, mnemonic: &str) -> Result<i64> {
        match op {
            Operand::Lit(v) => Ok(*v),
            other => Err(RvError::invalid_data(format!(
                "{mnemonic}: expected literal operand, found {other:?}"
            ))),
        }
    }
    fn label_addr(&self, op: &Operand, mnemonic: &str) -> Result<u32> {
        match op {
            Operand::Label(l) => self.labels.get(l).copied().ok_or_else(|| {
                RvError::invalid_data(format!("{mnemonic}: undefined label ':{l}'"))
            }),
            other => Err(RvError::invalid_data(format!(
                "{mnemonic}: expected label operand, found {other:?}"
            ))),
        }
    }
    fn branch_offset(&self, op: &Operand, insn_addr: u32, mnemonic: &str) -> Result<i64> {
        let target = self.label_addr(op, mnemonic)? as i64;
        Ok(target - insn_addr as i64)
    }
    fn u8_reg(&self, op: &Operand, mnemonic: &str) -> Result<u16> {
        let r = self.reg(op, mnemonic)?;
        check_range(r as i64, 0, 255, "register", mnemonic)?;
        Ok(r as u16)
    }
    fn u4_reg(&self, op: &Operand, mnemonic: &str) -> Result<u16> {
        let r = self.reg(op, mnemonic)?;
        check_range(r as i64, 0, 15, "register", mnemonic)?;
        Ok(r as u16)
    }
    fn expect_ops(&self, insn: &Insn, n: usize) -> Result<()> {
        if insn.operands.len() != n {
            return Err(RvError::invalid_data(format!(
                "{}: expected {n} operand(s), found {}",
                insn.mnemonic,
                insn.operands.len()
            )));
        }
        Ok(())
    }

    fn encode_insn(&self, insn: &Insn, addr: u32) -> Result<Vec<u16>> {
        let op = insn.opcode;
        let m = insn.mnemonic.as_str();
        let (_, format) = opcode_info(op)
            .ok_or_else(|| RvError::invalid_data(format!("unknown opcode 0x{op:02x}")))?;
        let base = op as u16;
        let mut out: Vec<u16> = Vec::with_capacity(format.width());
        match format {
            Format::F10x => {
                self.expect_ops(insn, 0)?;
                out.push(base);
            }
            Format::F11x => {
                self.expect_ops(insn, 1)?;
                out.push(base | (self.u8_reg(&insn.operands[0], m)? << 8));
            }
            Format::F12x => {
                self.expect_ops(insn, 2)?;
                let a = self.u4_reg(&insn.operands[0], m)?;
                let b = self.u4_reg(&insn.operands[1], m)?;
                out.push(base | (a << 8) | (b << 12));
            }
            Format::F22x => {
                self.expect_ops(insn, 2)?;
                let a = self.u8_reg(&insn.operands[0], m)?;
                let b = self.reg(&insn.operands[1], m)?;
                check_range(b as i64, 0, 65535, "register", m)?;
                out.push(base | (a << 8));
                out.push(b as u16);
            }
            Format::F32x => {
                self.expect_ops(insn, 2)?;
                let a = self.reg(&insn.operands[0], m)?;
                let b = self.reg(&insn.operands[1], m)?;
                check_range(a as i64, 0, 65535, "register", m)?;
                check_range(b as i64, 0, 65535, "register", m)?;
                out.push(base);
                out.push(a as u16);
                out.push(b as u16);
            }
            Format::F11n => {
                self.expect_ops(insn, 2)?;
                let a = self.u4_reg(&insn.operands[0], m)?;
                let lit = check_range(self.lit(&insn.operands[1], m)?, -8, 7, "literal", m)?;
                out.push(base | (a << 8) | (((lit & 0xF) as u16) << 12));
            }
            Format::F21s => {
                self.expect_ops(insn, 2)?;
                let a = self.u8_reg(&insn.operands[0], m)?;
                let lit =
                    check_range(self.lit(&insn.operands[1], m)?, -32768, 32767, "literal", m)?;
                out.push(base | (a << 8));
                out.push(lit as i16 as u16);
            }
            Format::F31i => {
                self.expect_ops(insn, 2)?;
                let a = self.u8_reg(&insn.operands[0], m)?;
                let v = self.lit(&insn.operands[1], m)? as i32;
                out.push(base | (a << 8));
                out.push((v & 0xFFFF) as u16);
                out.push(((v >> 16) & 0xFFFF) as u16);
            }
            Format::F21h => {
                self.expect_ops(insn, 2)?;
                let a = self.u8_reg(&insn.operands[0], m)?;
                let v = self.lit(&insn.operands[1], m)?;
                if op == 0x19 {
                    let hi = v >> 48;
                    check_range(hi, -32768, 32767, "high16 literal", m)?;
                    if v != (hi << 48) {
                        return Err(RvError::invalid_data(format!(
                            "{m}: const-wide/high16 literal {:#x} has non-zero low bits",
                            v as u64
                        )));
                    }
                    out.push(base | (a << 8));
                    out.push(hi as i16 as u16);
                } else {
                    let v32 = v as i32;
                    let hi = v32 >> 16;
                    if v32 != (hi << 16) {
                        return Err(RvError::invalid_data(format!(
                            "{m}: const/high16 literal {v32:#x} has non-zero low 16 bits"
                        )));
                    }
                    out.push(base | (a << 8));
                    out.push(hi as i16 as u16);
                }
            }
            Format::F51l => {
                self.expect_ops(insn, 2)?;
                let a = self.u8_reg(&insn.operands[0], m)?;
                let v = self.lit(&insn.operands[1], m)? as u64;
                out.push(base | (a << 8));
                for k in 0..4 {
                    out.push(((v >> (16 * k)) & 0xFFFF) as u16);
                }
            }
            Format::F21c => {
                self.expect_ops(insn, 2)?;
                let a = self.u8_reg(&insn.operands[0], m)?;
                let idx = match &insn.operands[1] {
                    Operand::Str(s) => self.resolver.string_idx(s)?,
                    Operand::Type(t) => self.resolver.type_idx(t)?,
                    Operand::Field { owner, name, ty } => {
                        self.resolver.field_idx(owner, name, ty)?
                    }
                    Operand::MethodHandle(i) => self.resolver.method_handle_idx(*i)?,
                    Operand::Proto(p) => self.resolver.proto_idx(p)?,
                    other => {
                        return Err(RvError::invalid_data(format!(
                            "{m}: unsupported reference operand {other:?}"
                        )))
                    }
                };
                check_range(idx as i64, 0, 65535, "reference index", m)?;
                out.push(base | (a << 8));
                out.push(idx as u16);
            }
            Format::F31c => {
                self.expect_ops(insn, 2)?;
                let a = self.u8_reg(&insn.operands[0], m)?;
                let idx = match &insn.operands[1] {
                    Operand::Str(s) => self.resolver.string_idx(s)?,
                    other => {
                        return Err(RvError::invalid_data(format!(
                            "{m}: expected string reference, found {other:?}"
                        )))
                    }
                };
                out.push(base | (a << 8));
                out.push((idx & 0xFFFF) as u16);
                out.push(((idx >> 16) & 0xFFFF) as u16);
            }
            Format::F22c => {
                self.expect_ops(insn, 3)?;
                let a = self.u4_reg(&insn.operands[0], m)?;
                let b = self.u4_reg(&insn.operands[1], m)?;
                let idx = match &insn.operands[2] {
                    Operand::Type(t) => self.resolver.type_idx(t)?,
                    Operand::Field { owner, name, ty } => {
                        self.resolver.field_idx(owner, name, ty)?
                    }
                    other => {
                        return Err(RvError::invalid_data(format!(
                            "{m}: expected type/field reference, found {other:?}"
                        )))
                    }
                };
                check_range(idx as i64, 0, 65535, "reference index", m)?;
                out.push(base | (a << 8) | (b << 12));
                out.push(idx as u16);
            }
            Format::F35c => {
                self.expect_ops(insn, 2)?;
                let regs = self.regs(&insn.operands[0], m)?;
                if regs.len() > 5 {
                    return Err(RvError::invalid_data(format!(
                        "{m}: register list has {} entries (>5)",
                        regs.len()
                    )));
                }
                for r in &regs {
                    check_range(*r as i64, 0, 15, "register", m)?;
                }
                let idx = match &insn.operands[1] {
                    Operand::Type(t) => self.resolver.type_idx(t)?,
                    Operand::Method { owner, name, proto } => {
                        self.resolver.method_idx(owner, name, proto)?
                    }
                    Operand::CallSite(i) => self.resolver.call_site_idx(*i)?,
                    other => {
                        return Err(RvError::invalid_data(format!(
                            "{m}: expected method/type/call-site reference, found {other:?}"
                        )))
                    }
                };
                check_range(idx as i64, 0, 65535, "reference index", m)?;
                let count = regs.len() as u16;
                let g = if regs.len() == 5 { regs[4] } else { 0 };
                out.push(base | ((g as u16) << 8) | (count << 12));
                out.push(idx as u16);
                let mut w2: u16 = 0;
                for (k, r) in regs.iter().take(4).enumerate() {
                    w2 |= (*r as u16) << (4 * k);
                }
                out.push(w2);
            }
            Format::F3rc => {
                self.expect_ops(insn, 2)?;
                let regs = self.regs(&insn.operands[0], m)?;
                // Zero-argument range invokes encode count 0, first reg 0.
                if regs.len() > 255 {
                    return Err(RvError::invalid_data(format!(
                        "{m}: register range too large"
                    )));
                }
                // range operand semantics: consecutive regs
                for (k, r) in regs.iter().enumerate() {
                    if *r != regs[0] + k as u32 {
                        return Err(RvError::invalid_data(format!(
                            "{m}: register range operand must be consecutive"
                        )));
                    }
                }
                let idx = match &insn.operands[1] {
                    Operand::Type(t) => self.resolver.type_idx(t)?,
                    Operand::Method { owner, name, proto } => {
                        self.resolver.method_idx(owner, name, proto)?
                    }
                    Operand::CallSite(i) => self.resolver.call_site_idx(*i)?,
                    other => {
                        return Err(RvError::invalid_data(format!(
                            "{m}: expected method/type/call-site reference, found {other:?}"
                        )))
                    }
                };
                check_range(idx as i64, 0, 65535, "reference index", m)?;
                out.push(base | ((regs.len() as u16) << 8));
                out.push(idx as u16);
                out.push(regs.first().copied().unwrap_or(0) as u16);
            }
            Format::F45cc => {
                self.expect_ops(insn, 3)?;
                let regs = self.regs(&insn.operands[0], m)?;
                if regs.len() > 5 {
                    return Err(RvError::invalid_data(format!(
                        "{m}: register list has {} entries (>5)",
                        regs.len()
                    )));
                }
                for r in &regs {
                    check_range(*r as i64, 0, 15, "register", m)?;
                }
                let idx = match &insn.operands[1] {
                    Operand::Method { owner, name, proto } => {
                        self.resolver.method_idx(owner, name, proto)?
                    }
                    other => {
                        return Err(RvError::invalid_data(format!(
                            "{m}: expected method reference, found {other:?}"
                        )))
                    }
                };
                let pidx = match &insn.operands[2] {
                    Operand::Proto(p) => self.resolver.proto_idx(p)?,
                    other => {
                        return Err(RvError::invalid_data(format!(
                            "{m}: expected proto reference, found {other:?}"
                        )))
                    }
                };
                check_range(idx as i64, 0, 65535, "reference index", m)?;
                check_range(pidx as i64, 0, 65535, "proto index", m)?;
                let count = regs.len() as u16;
                let g = if regs.len() == 5 { regs[4] } else { 0 };
                out.push(base | ((g as u16) << 8) | (count << 12));
                out.push(idx as u16);
                let mut w2: u16 = 0;
                for (k, r) in regs.iter().take(4).enumerate() {
                    w2 |= (*r as u16) << (4 * k);
                }
                out.push(w2);
                out.push(pidx as u16);
            }
            Format::F4rcc => {
                self.expect_ops(insn, 3)?;
                let regs = self.regs(&insn.operands[0], m)?;
                if regs.len() > 255 {
                    return Err(RvError::invalid_data(format!(
                        "{m}: register range size {} invalid",
                        regs.len()
                    )));
                }
                let idx = match &insn.operands[1] {
                    Operand::Method { owner, name, proto } => {
                        self.resolver.method_idx(owner, name, proto)?
                    }
                    other => {
                        return Err(RvError::invalid_data(format!(
                            "{m}: expected method reference, found {other:?}"
                        )))
                    }
                };
                let pidx = match &insn.operands[2] {
                    Operand::Proto(p) => self.resolver.proto_idx(p)?,
                    other => {
                        return Err(RvError::invalid_data(format!(
                            "{m}: expected proto reference, found {other:?}"
                        )))
                    }
                };
                out.push(base | ((regs.len() as u16) << 8));
                out.push(idx as u16);
                out.push(regs.first().copied().unwrap_or(0) as u16);
                out.push(pidx as u16);
            }
            Format::F31t => {
                self.expect_ops(insn, 2)?;
                let a = self.u8_reg(&insn.operands[0], m)?;
                let rel = self.branch_offset(&insn.operands[1], addr, m)?;
                check_range(rel, i32::MIN as i64, i32::MAX as i64, "payload offset", m)?;
                let v = rel as i32 as u32;
                out.push(base | (a << 8));
                out.push((v & 0xFFFF) as u16);
                out.push(((v >> 16) & 0xFFFF) as u16);
            }
            Format::F10t => {
                self.expect_ops(insn, 1)?;
                let rel = check_range(
                    self.branch_offset(&insn.operands[0], addr, m)?,
                    -128,
                    127,
                    "branch offset",
                    m,
                )?;
                out.push(base | (((rel & 0xFF) as u16) << 8));
            }
            Format::F20t => {
                self.expect_ops(insn, 1)?;
                let rel = check_range(
                    self.branch_offset(&insn.operands[0], addr, m)?,
                    -32768,
                    32767,
                    "branch offset",
                    m,
                )?;
                out.push(base);
                out.push(rel as i16 as u16);
            }
            Format::F30t => {
                self.expect_ops(insn, 1)?;
                let rel = self.branch_offset(&insn.operands[0], addr, m)?;
                check_range(rel, i32::MIN as i64, i32::MAX as i64, "branch offset", m)?;
                let v = rel as i32 as u32;
                out.push(base);
                out.push((v & 0xFFFF) as u16);
                out.push(((v >> 16) & 0xFFFF) as u16);
            }
            Format::F23x => {
                self.expect_ops(insn, 3)?;
                let a = self.u8_reg(&insn.operands[0], m)?;
                let b = self.u8_reg(&insn.operands[1], m)?;
                let c = self.u8_reg(&insn.operands[2], m)?;
                out.push(base | (a << 8));
                out.push(b | (c << 8));
            }
            Format::F22b => {
                self.expect_ops(insn, 3)?;
                let a = self.u8_reg(&insn.operands[0], m)?;
                let b = self.u8_reg(&insn.operands[1], m)?;
                let lit = check_range(self.lit(&insn.operands[2], m)?, -128, 127, "literal", m)?;
                out.push(base | (a << 8));
                out.push(b | (((lit & 0xFF) as u16) << 8));
            }
            Format::F22t => {
                self.expect_ops(insn, 3)?;
                let a = self.u4_reg(&insn.operands[0], m)?;
                let b = self.u4_reg(&insn.operands[1], m)?;
                let rel = check_range(
                    self.branch_offset(&insn.operands[2], addr, m)?,
                    -32768,
                    32767,
                    "branch offset",
                    m,
                )?;
                out.push(base | (a << 8) | (b << 12));
                out.push(rel as i16 as u16);
            }
            Format::F21t => {
                self.expect_ops(insn, 2)?;
                let a = self.u8_reg(&insn.operands[0], m)?;
                let rel = check_range(
                    self.branch_offset(&insn.operands[1], addr, m)?,
                    -32768,
                    32767,
                    "branch offset",
                    m,
                )?;
                out.push(base | (a << 8));
                out.push(rel as i16 as u16);
            }
            Format::F22s => {
                self.expect_ops(insn, 3)?;
                let a = self.u4_reg(&insn.operands[0], m)?;
                let b = self.u4_reg(&insn.operands[1], m)?;
                let lit =
                    check_range(self.lit(&insn.operands[2], m)?, -32768, 32767, "literal", m)?;
                out.push(base | (a << 8) | (b << 12));
                out.push(lit as i16 as u16);
            }
        }
        if out.len() != format.width() {
            return Err(RvError::invalid_data(format!(
                "{m}: internal width mismatch ({} vs {})",
                out.len(),
                format.width()
            )));
        }
        Ok(out)
    }

    fn encode_payload(&self, p: &Payload, addr: u32) -> Result<Vec<u16>> {
        let mut out = Vec::new();
        match p {
            Payload::Packed { first_key, targets } => {
                let switch_addr =
                    self.switch_addr_by_payload
                        .get(&addr)
                        .copied()
                        .ok_or_else(|| {
                            RvError::invalid_data(format!(
                                "packed-switch payload at {addr} has no referencing switch"
                            ))
                        })?;
                out.push(0x0100);
                out.push(targets.len() as u16);
                let fk = *first_key as i32 as u32;
                out.push((fk & 0xFFFF) as u16);
                out.push(((fk >> 16) & 0xFFFF) as u16);
                for t in targets {
                    let target = self.labels.get(t).copied().ok_or_else(|| {
                        RvError::invalid_data(format!("packed-switch: undefined target ':{t}'"))
                    })?;
                    let rel = target as i64 - switch_addr as i64;
                    check_range(
                        rel,
                        i32::MIN as i64,
                        i32::MAX as i64,
                        "switch target offset",
                        "packed-switch",
                    )?;
                    let v = rel as i32 as u32;
                    out.push((v & 0xFFFF) as u16);
                    out.push(((v >> 16) & 0xFFFF) as u16);
                }
            }
            Payload::Sparse { entries } => {
                let switch_addr =
                    self.switch_addr_by_payload
                        .get(&addr)
                        .copied()
                        .ok_or_else(|| {
                            RvError::invalid_data(format!(
                                "sparse-switch payload at {addr} has no referencing switch"
                            ))
                        })?;
                let mut sorted = entries.clone();
                sorted.sort_by_key(|(k, _)| *k);
                out.push(0x0200);
                out.push(sorted.len() as u16);
                for (k, _) in &sorted {
                    let v = *k as i32 as u32;
                    out.push((v & 0xFFFF) as u16);
                    out.push(((v >> 16) & 0xFFFF) as u16);
                }
                for (_, l) in &sorted {
                    let target = self.labels.get(l).copied().ok_or_else(|| {
                        RvError::invalid_data(format!("sparse-switch: undefined target ':{l}'"))
                    })?;
                    let rel = target as i64 - switch_addr as i64;
                    check_range(
                        rel,
                        i32::MIN as i64,
                        i32::MAX as i64,
                        "switch target offset",
                        "sparse-switch",
                    )?;
                    let v = rel as i32 as u32;
                    out.push((v & 0xFFFF) as u16);
                    out.push(((v >> 16) & 0xFFFF) as u16);
                }
            }
            Payload::ArrayData { width, elements } => {
                out.push(0x0300);
                out.push(*width);
                let size = elements.len() as u32;
                out.push((size & 0xFFFF) as u16);
                out.push(((size >> 16) & 0xFFFF) as u16);
                let mask: u64 = if *width >= 8 {
                    u64::MAX
                } else {
                    (1u64 << ((*width as u32) * 8)) - 1
                };
                let mut bytes: Vec<u8> = Vec::new();
                for e in elements {
                    let v = e & mask;
                    for b in 0..*width as usize {
                        bytes.push(((v >> (8 * b)) & 0xFF) as u8);
                    }
                }
                let mut idx = 0;
                while idx < bytes.len() {
                    let lo = bytes[idx] as u16;
                    let hi = if idx + 1 < bytes.len() {
                        bytes[idx + 1] as u16
                    } else {
                        0
                    };
                    out.push(lo | (hi << 8));
                    idx += 2;
                }
                // width formula (bytes+1)/2: when bytes is odd the loop
                // above already emitted the final padded unit.
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AssembledCode {
    pub units: Vec<u16>,
    pub labels: HashMap<String, u32>,
    /// Code-unit address of each body item (parallel to the input slice).
    pub item_addrs: Vec<u32>,
}

/// Assemble body items (instructions, labels, payloads) into code units.
pub fn assemble(
    items: &[BodyItem],
    resolver: &dyn RefResolver,
    opts: AssembleOptions,
) -> Result<Vec<u16>> {
    Ok(assemble_with_labels(items, resolver, opts)?.units)
}

/// Assemble and also return the resolved label addresses (needed to
/// encode DEX try items).
pub fn assemble_with_labels(
    items: &[BodyItem],
    resolver: &dyn RefResolver,
    opts: AssembleOptions,
) -> Result<AssembledCode> {
    // Layout pass.
    let mut labels: HashMap<String, u32> = HashMap::new();
    let mut item_addrs: Vec<u32> = Vec::with_capacity(items.len());
    let mut pad_before: Vec<usize> = vec![0; items.len()];
    let mut cur: u32 = 0;
    for (idx, item) in items.iter().enumerate() {
        match item {
            BodyItem::Label(name) => {
                if labels.insert(name.clone(), cur).is_some() {
                    return Err(RvError::invalid_data(format!("duplicate label ':{name}'")));
                }
                item_addrs.push(cur);
            }
            BodyItem::Insn(insn) => {
                let (_, format) = opcode_info(insn.opcode).ok_or_else(|| {
                    RvError::invalid_data(format!(
                        "unknown opcode 0x{:02x} ({})",
                        insn.opcode, insn.mnemonic
                    ))
                })?;
                item_addrs.push(cur);
                cur = cur
                    .checked_add(format.width() as u32)
                    .ok_or_else(|| RvError::invalid_data("code size overflow"))?;
            }
            BodyItem::Payload(p) => {
                if cur % 2 == 1 {
                    pad_before[idx] = 1;
                    cur += 1;
                }
                item_addrs.push(cur);
                cur = cur
                    .checked_add(payload_width(p)? as u32)
                    .ok_or_else(|| RvError::invalid_data("code size overflow"))?;
            }
        }
    }

    // Map each payload address to the switch instruction referencing it.
    let mut switch_addr_by_payload: HashMap<u32, u32> = HashMap::new();
    for (idx, item) in items.iter().enumerate() {
        if let BodyItem::Insn(insn) = item {
            if insn.opcode == 0x2B || insn.opcode == 0x2C {
                if let Some(Operand::Label(l)) = insn.operands.get(1) {
                    if let Some(pa) = labels.get(l) {
                        switch_addr_by_payload.insert(*pa, item_addrs[idx]);
                    }
                }
            }
        }
    }

    let enc = Encoder {
        resolver,
        opts,
        labels,
        switch_addr_by_payload,
    };

    let mut out: Vec<u16> = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        match item {
            BodyItem::Label(_) => {}
            BodyItem::Insn(insn) => {
                let units = enc.encode_insn(insn, item_addrs[idx])?;
                out.extend(units);
            }
            BodyItem::Payload(p) => {
                out.extend(std::iter::repeat_n(0x0000, pad_before[idx]));
                let units = enc.encode_payload(p, item_addrs[idx])?;
                out.extend(units);
            }
        }
    }
    Ok(AssembledCode {
        units: out,
        labels: enc.labels,
        item_addrs,
    })
}

/// Parse body text and assemble it in one step.
pub fn assemble_text(
    src: &str,
    resolver: &dyn RefResolver,
    opts: AssembleOptions,
) -> Result<Vec<u16>> {
    let items = parse_body_text(src)?;
    assemble(&items, resolver, opts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smali::parser::parse_body_text;

    struct FixtureResolver;
    impl RefResolver for FixtureResolver {
        fn string_idx(&self, s: &str) -> Result<u32> {
            Ok(match s {
                "hello" => 7,
                _ => 0,
            })
        }
        fn type_idx(&self, desc: &str) -> Result<u32> {
            Ok(match desc {
                "Ljava/lang/Object;" => 3,
                "LTest;" => 1,
                _ => 0,
            })
        }
        fn field_idx(&self, _o: &str, _n: &str, _t: &str) -> Result<u32> {
            Ok(9)
        }
        fn method_idx(&self, _o: &str, _n: &str, _p: &str) -> Result<u32> {
            Ok(11)
        }
        fn proto_idx(&self, _p: &str) -> Result<u32> {
            Ok(4)
        }
    }

    fn asm(src: &str) -> Result<Vec<u16>> {
        assemble_text(src, &FixtureResolver, AssembleOptions::default())
    }

    #[test]
    fn simple_encodings() {
        // return-void = 0x000E ; nop = 0
        assert_eq!(asm("return-void\n").unwrap(), vec![0x000E]);
        // move v1, v2 -> 0x2101
        assert_eq!(asm("move v1, v2\n").unwrap(), vec![0x2101]);
        // const/4 v0, -1 -> opcode 0x12 | 0<<8 | 0xF<<12 = 0xF012
        assert_eq!(asm("const/4 v0, -1\n").unwrap(), vec![0xF012]);
        // goto :end over one nop: goto at 0, nop at1, end at2 -> offset2 => 0x28 | 2<<8
        assert_eq!(
            asm("goto :end\nnop\n:end\nreturn-void\n").unwrap(),
            vec![0x0228, 0x0000, 0x000E]
        );
    }

    #[test]
    fn invoke_35c_five_regs() {
        // invoke-static {v0,v1,v2,v3,v4}, meth@11 : count5 -> A=5, G=v4 in high nibble
        let units = asm("invoke-static {v0, v1, v2, v3, v4}, LTest;->foo()V\n").unwrap();
        assert_eq!(units[0], 0x71 | (4 << 8) | (5 << 12));
        assert_eq!(units[1], 11);
        assert_eq!(units[2], 0x3210); // F=3,E=2,D=1,C=0 high->low
    }

    #[test]
    fn range_and_payload() {
        let units = asm("invoke-virtual/range {v0 .. v2}, LTest;->bar()V\n").unwrap();
        assert_eq!(units, vec![0x0374, 11, 0]);
        let src = "fill-array-data v0, :array_0\nreturn-void\n:array_0\n.array-data 2\n0x1234\n0x5678\n.end array-data\n";
        let units = asm(src).unwrap();
        // fill-array-data at 0 (3 units) -> payload at 4 (after return at3): rel=4
        assert_eq!(units[0], 0x26);
        assert_eq!(units[1], 4);
        assert_eq!(units[3], 0x000E);
        assert_eq!(units[4], 0x0300);
        // payload header: ident(4), width(5), size lo(6), size hi(7), data from 8
        assert_eq!(units[6], 2);
        assert_eq!(units[8], 0x1234);
        assert_eq!(units[9], 0x5678);
    }

    #[test]
    fn packed_switch_encoding() {
        let src = "packed-switch v0, :pswitch_data_0\nreturn-void\n:pswitch_data_0\n.packed-switch 0x5\n:cond_0\n.end packed-switch\n:cond_0\nreturn-void\n";
        let units = asm(src).unwrap();
        // switch at0 rel to payload at4 => 4 ; payload first_key 5, target at? payload width=1*2+4=6, payload 4..9, cond at10 => rel 10
        assert_eq!(units[1], 4);
        assert_eq!(units[4], 0x0100);
        assert_eq!(units[5], 1);
        assert_eq!(units[6], 5);
        assert_eq!(units[8], 10);
        let _ = parse_body_text(src).unwrap();
    }

    #[test]
    fn errors_are_errors() {
        assert!(asm("move v16, v0\n").is_err()); // 12x reg >15
        assert!(asm("const/4 v0, 100\n").is_err());
        assert!(asm("goto :missing\n").is_err());
        assert!(asm("return-void v0\n").is_err());
        assert!(asm("invoke-virtual {v0,v1,v2,v3,v4,v5}, LTest;->x()V\n").is_err());
        assert!(asm(":dup\n:dup\nreturn-void\n").is_err());
    }

    #[test]
    fn high16_validation() {
        assert!(asm("const/high16 v0, 0x12340000\n").is_ok());
        assert!(asm("const/high16 v0, 0x1234\n").is_err());
        assert!(asm("const-wide/high16 v0, 0x1234000000000000L\n").is_ok());
    }
}
