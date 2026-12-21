use crate::dex::annotations::{
    parse_annotation_set, parse_annotation_set_ref_list, AnnotationItem,
};
use crate::dex::code::CodeItem;
use crate::dex::debug::DebugEvent;
use crate::dex::values::EncodedValue;
use crate::dex::DexFile;
use crate::error::{Result, RvError};
use crate::smali::opcode_info;
use crate::smali::parser::{escape_string_literal, BodyItem, Insn, Operand, Payload};
use crate::smali::Format;
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Debug, Clone, PartialEq)]
pub struct DisTry {
    pub start_label: String,
    pub end_label: String,
    pub catches: Vec<(Option<String>, String)>, // (type descriptor or None catch-all, handler label)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Disassembled {
    pub items: Vec<BodyItem>,
    pub tries: Vec<DisTry>,
}

fn temp_label(addr: u32) -> String {
    format!("__addr_{addr}")
}

struct RawPayload {
    addr: u32,
    /// Packed (first_key, relative targets) or sparse targets relative to switch.
    kind: RawPayloadKind,
}

enum RawPayloadKind {
    Packed {
        first_key: i64,
        rel_targets: Vec<i64>,
    },
    Sparse {
        keys: Vec<i64>,
        rel_targets: Vec<i64>,
    },
    Array {
        width: u16,
        elements: Vec<u64>,
    },
}

fn unit(insns: &[u16], idx: usize) -> Result<u16> {
    insns
        .get(idx)
        .copied()
        .ok_or_else(|| RvError::truncated(idx * 2, 2, insns.len() * 2, "instruction stream"))
}

fn sign_extend(value: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((value as i64) << shift) >> shift
}

fn resolve_str(dex: &DexFile, idx: u32) -> Result<String> {
    dex.string(idx).map(|s| s.to_string())
}
fn resolve_type(dex: &DexFile, idx: u32) -> Result<String> {
    dex.type_name(idx).map(|s| s.to_string())
}
fn resolve_field(dex: &DexFile, idx: u32) -> Result<Operand> {
    let f = dex
        .fields
        .get(idx as usize)
        .ok_or_else(|| RvError::invalid_data(format!("field index {idx} out of range")))?;
    Ok(Operand::Field {
        owner: dex.type_name(f.class_idx as u32)?.to_string(),
        name: dex.string(f.name_idx)?.to_string(),
        ty: dex.type_name(f.type_idx as u32)?.to_string(),
    })
}
fn resolve_method(dex: &DexFile, idx: u32) -> Result<Operand> {
    let m = dex
        .methods
        .get(idx as usize)
        .ok_or_else(|| RvError::invalid_data(format!("method index {idx} out of range")))?;
    let proto = dex.protos.get(m.proto_idx as usize).ok_or_else(|| {
        RvError::invalid_data(format!("proto index {} out of range", m.proto_idx))
    })?;
    Ok(Operand::Method {
        owner: dex.type_name(m.class_idx as u32)?.to_string(),
        name: dex.string(m.name_idx)?.to_string(),
        proto: crate::dex::protos::proto_display(proto, &dex.types)?,
    })
}
fn resolve_proto(dex: &DexFile, idx: u32) -> Result<String> {
    let p = dex
        .protos
        .get(idx as usize)
        .ok_or_else(|| RvError::invalid_data(format!("proto index {idx} out of range")))?;
    crate::dex::protos::proto_display(p, &dex.types)
}

/// Disassemble a code item against a parsed DEX. Linear sweep decode;
/// every branch/switch/catch target gets a generated label. Malformed
/// streams are errors, never panics.
pub fn disassemble(dex: &DexFile, code: &CodeItem) -> Result<Disassembled> {
    let insns = &code.insns;
    let mut items: Vec<(u32, BodyItem)> = Vec::new(); // (addr, item)
    let mut payloads: Vec<RawPayload> = Vec::new();
    // switch_addr -> payload_addr references from packed/sparse-switch
    let mut switch_refs: Vec<(u32, u32)> = Vec::new();
    let mut targets: BTreeSet<u32> = BTreeSet::new();

    let mut addr = 0usize;
    while addr < insns.len() {
        let u0 = insns[addr];
        // Payload pseudo-instructions
        if u0 == 0x0100 || u0 == 0x0200 || u0 == 0x0300 {
            match u0 {
                0x0100 => {
                    let size = unit(insns, addr + 1)? as usize;
                    let first_key = {
                        let lo = unit(insns, addr + 2)? as u32;
                        let hi = unit(insns, addr + 3)? as u32;
                        (lo | (hi << 16)) as i32 as i64
                    };
                    let width = size * 2 + 4;
                    if addr + width > insns.len() {
                        return Err(RvError::truncated(
                            addr * 2,
                            width * 2,
                            insns.len() * 2,
                            "packed-switch-payload",
                        ));
                    }
                    let mut rel = Vec::with_capacity(size);
                    for k in 0..size {
                        let lo = unit(insns, addr + 4 + k * 2)? as u32;
                        let hi = unit(insns, addr + 5 + k * 2)? as u32;
                        rel.push((lo | (hi << 16)) as i32 as i64);
                    }
                    payloads.push(RawPayload {
                        addr: addr as u32,
                        kind: RawPayloadKind::Packed {
                            first_key,
                            rel_targets: rel,
                        },
                    });
                    let _ = &mut items;
                    addr += width;
                    continue;
                }
                0x0200 => {
                    let size = unit(insns, addr + 1)? as usize;
                    let width = size * 4 + 2;
                    if addr + width > insns.len() {
                        return Err(RvError::truncated(
                            addr * 2,
                            width * 2,
                            insns.len() * 2,
                            "sparse-switch-payload",
                        ));
                    }
                    let mut keys = Vec::with_capacity(size);
                    let mut rel = Vec::with_capacity(size);
                    for k in 0..size {
                        let lo = unit(insns, addr + 2 + k * 2)? as u32;
                        let hi = unit(insns, addr + 3 + k * 2)? as u32;
                        keys.push((lo | (hi << 16)) as i32 as i64);
                        let tlo = unit(insns, addr + 2 + size * 2 + k * 2)? as u32;
                        let thi = unit(insns, addr + 3 + size * 2 + k * 2)? as u32;
                        rel.push((tlo | (thi << 16)) as i32 as i64);
                    }
                    payloads.push(RawPayload {
                        addr: addr as u32,
                        kind: RawPayloadKind::Sparse {
                            keys,
                            rel_targets: rel,
                        },
                    });
                    addr += width;
                    continue;
                }
                _ => {
                    // fill-array-data-payload
                    let elem_width = unit(insns, addr + 1)?;
                    if elem_width == 0 || elem_width > 8 {
                        return Err(RvError::invalid_data(format!(
                            "fill-array-data element width {elem_width} at {addr}"
                        )));
                    }
                    let size_lo = unit(insns, addr + 2)? as u32;
                    let size_hi = unit(insns, addr + 3)? as u32;
                    let count = (size_lo | (size_hi << 16)) as usize;
                    let data_bytes = count
                        .checked_mul(elem_width as usize)
                        .ok_or_else(|| RvError::invalid_data("array-data size overflow"))?;
                    let width = data_bytes.div_ceil(2) + 4;
                    if addr + width > insns.len() {
                        return Err(RvError::truncated(
                            addr * 2,
                            width * 2,
                            insns.len() * 2,
                            "fill-array-data-payload",
                        ));
                    }
                    // Bytes are little-endian by code unit.
                    let mut bytes: Vec<u8> = Vec::with_capacity(data_bytes);
                    for k in 0..width
                        .saturating_sub(4)
                        .saturating_mul(2)
                        .min(data_bytes + 1)
                    {
                        let w = unit(insns, addr + 4 + k / 2)?;
                        bytes.push(if k % 2 == 0 {
                            (w & 0xFF) as u8
                        } else {
                            (w >> 8) as u8
                        });
                        if bytes.len() >= data_bytes {
                            break;
                        }
                    }
                    let addr32 = addr as u32;
                    let _ = addr32;
                    let mut elements = Vec::with_capacity(count.min(1_000_000));
                    for e in 0..count {
                        let mut v: u64 = 0;
                        for b in 0..elem_width as usize {
                            v |= (bytes[e * elem_width as usize + b] as u64) << (8 * b);
                        }
                        elements.push(v);
                    }
                    payloads.push(RawPayload {
                        addr: addr as u32,
                        kind: RawPayloadKind::Array {
                            width: elem_width,
                            elements,
                        },
                    });
                    addr += width;
                    continue;
                }
            }
        }

        let opcode = (u0 & 0xFF) as u8;
        let (mnemonic, format) = opcode_info(opcode).ok_or_else(|| {
            RvError::invalid_data(format!(
                "unused/reserved opcode 0x{opcode:02x} at code address {addr}"
            ))
        })?;
        let width = format.width();
        if addr + width > insns.len() {
            return Err(RvError::truncated(
                addr * 2,
                width * 2,
                insns.len() * 2,
                format!("instruction {mnemonic} at {addr}"),
            ));
        }
        if opcode == 0 && (u0 >> 8) != 0 {
            return Err(RvError::invalid_data(format!(
                "nop unit {:#06x} at {addr} has non-zero high byte and is not a payload ident",
                u0
            )));
        }

        let a_addr = addr as u32;
        let branch_to = |rel: i64, targets: &mut BTreeSet<u32>| -> Result<String> {
            let dest = (a_addr as i64)
                .checked_add(rel)
                .ok_or_else(|| RvError::invalid_data("branch target overflow"))?;
            if dest < 0 || dest as usize > insns.len() {
                return Err(RvError::invalid_data(format!(
                    "branch target {dest} out of code range 0..={} at {a_addr}",
                    insns.len()
                )));
            }
            targets.insert(dest as u32);
            Ok(temp_label(dest as u32))
        };

        let u = |k: usize| -> u16 { insns[addr + k] };
        let byte1 = ((u0 >> 8) & 0xFF) as u32;
        let nib_lo = (u0 >> 8) & 0xF; // A in 12x/11n (dest)
        let nib_hi = (u0 >> 12) & 0xF; // B in 12x/11n (src / lit)
        let mut ops: Vec<Operand> = Vec::new();
        match format {
            Format::F10x => {}
            Format::F11x => ops.push(Operand::Reg(byte1)),
            Format::F12x => {
                ops.push(Operand::Reg(nib_lo as u32));
                ops.push(Operand::Reg(nib_hi as u32));
            }
            Format::F22x => {
                ops.push(Operand::Reg(byte1));
                ops.push(Operand::Reg(u(1) as u32));
            }
            Format::F32x => {
                ops.push(Operand::Reg(u(1) as u32));
                ops.push(Operand::Reg(u(2) as u32));
            }
            Format::F11n => {
                ops.push(Operand::Reg(nib_lo as u32));
                ops.push(Operand::Lit(sign_extend(nib_hi as u32, 4)));
            }
            Format::F21s => {
                ops.push(Operand::Reg(byte1));
                ops.push(Operand::Lit(u(1) as i16 as i64));
            }
            Format::F31i => {
                ops.push(Operand::Reg(byte1));
                let v = (u(1) as u32) | ((u(2) as u32) << 16);
                ops.push(Operand::Lit(v as i32 as i64));
            }
            Format::F21h => {
                ops.push(Operand::Reg(byte1));
                if opcode == 0x19 {
                    ops.push(Operand::Lit((u(1) as i16 as i64) << 48));
                } else {
                    ops.push(Operand::Lit((u(1) as i16 as i64) << 16));
                }
            }
            Format::F51l => {
                ops.push(Operand::Reg(byte1));
                let mut v: u64 = 0;
                for k in 0..4 {
                    v |= (u(1 + k) as u64) << (16 * k);
                }
                ops.push(Operand::Lit(v as i64));
            }
            Format::F21c => {
                ops.push(Operand::Reg(byte1));
                let idx = u(1) as u32;
                let operand = match opcode {
                    0x1A => Operand::Str(resolve_str(dex, idx)?),
                    0x60..=0x6D => resolve_field(dex, idx)?,
                    0xFE => Operand::MethodHandle(idx),
                    0xFF => Operand::Proto(resolve_proto(dex, idx)?),
                    _ => Operand::Type(resolve_type(dex, idx)?),
                };
                ops.push(operand);
            }
            Format::F31c => {
                ops.push(Operand::Reg(byte1));
                let idx = (u(1) as u32) | ((u(2) as u32) << 16);
                ops.push(Operand::Str(resolve_str(dex, idx)?));
            }
            Format::F22c => {
                ops.push(Operand::Reg(nib_lo as u32));
                ops.push(Operand::Reg(nib_hi as u32));
                let idx = u(1) as u32;
                if opcode == 0x20 || opcode == 0x23 {
                    ops.push(Operand::Type(resolve_type(dex, idx)?));
                } else {
                    ops.push(resolve_field(dex, idx)?);
                }
            }
            Format::F35c => {
                // Layout `A|G|op`: A (count) is the high nibble, G (5th
                // register, only meaningful when A==5) is bits 8..12.
                let count = nib_hi;
                let g = nib_lo;
                if count > 5 {
                    return Err(RvError::invalid_data(format!(
                        "35c register count {count} > 5 at {addr}"
                    )));
                }
                let idx = u(1) as u32;
                let w2 = u(2);
                let all = [
                    (w2 & 0xF) as u32,
                    ((w2 >> 4) & 0xF) as u32,
                    ((w2 >> 8) & 0xF) as u32,
                    ((w2 >> 12) & 0xF) as u32,
                    g as u32,
                ];
                ops.push(Operand::RegList(
                    all[..count as usize]
                        .iter()
                        .map(|r| crate::smali::parser::RegOp::V(*r))
                        .collect(),
                ));
                let operand = match opcode {
                    0x24 => Operand::Type(resolve_type(dex, idx)?),
                    0xFC => Operand::CallSite(idx),
                    _ => resolve_method(dex, idx)?,
                };
                ops.push(operand);
            }
            Format::F3rc => {
                let count = byte1;
                let idx = u(1) as u32;
                let first = u(2) as u32;
                ops.push(Operand::RegRange { first, count });
                let operand = match opcode {
                    0x25 => Operand::Type(resolve_type(dex, idx)?),
                    0xFD => Operand::CallSite(idx),
                    _ => resolve_method(dex, idx)?,
                };
                ops.push(operand);
            }
            Format::F45cc => {
                let count = nib_hi;
                let g = nib_lo;
                if count > 5 {
                    return Err(RvError::invalid_data(format!(
                        "45cc register count {count} > 5 at {addr}"
                    )));
                }
                let idx = u(1) as u32;
                let w2 = u(2);
                let all = [
                    (w2 & 0xF) as u32,
                    ((w2 >> 4) & 0xF) as u32,
                    ((w2 >> 8) & 0xF) as u32,
                    ((w2 >> 12) & 0xF) as u32,
                    g as u32,
                ];
                ops.push(Operand::RegList(
                    all[..count as usize]
                        .iter()
                        .map(|r| crate::smali::parser::RegOp::V(*r))
                        .collect(),
                ));
                ops.push(resolve_method(dex, idx)?);
                ops.push(Operand::Proto(resolve_proto(dex, u(3) as u32)?));
            }
            Format::F4rcc => {
                let count = byte1;
                let idx = u(1) as u32;
                let first = u(2) as u32;
                ops.push(Operand::RegRange { first, count });
                ops.push(resolve_method(dex, idx)?);
                ops.push(Operand::Proto(resolve_proto(dex, u(3) as u32)?));
            }
            Format::F31t => {
                ops.push(Operand::Reg(byte1));
                let rel = {
                    let v = (u(1) as u32) | ((u(2) as u32) << 16);
                    v as i32 as i64
                };
                let dest = (a_addr as i64) + rel;
                if dest < 0 || dest as usize > insns.len() {
                    return Err(RvError::invalid_data(format!(
                        "payload offset target {dest} out of range at {a_addr}"
                    )));
                }
                targets.insert(dest as u32);
                if opcode == 0x2B || opcode == 0x2C {
                    switch_refs.push((a_addr, dest as u32));
                }
                ops.push(Operand::Label(temp_label(dest as u32)));
            }
            Format::F10t => {
                ops.push(Operand::Label(branch_to(
                    sign_extend(byte1, 8),
                    &mut targets,
                )?));
            }
            Format::F20t => {
                ops.push(Operand::Label(branch_to(u(1) as i16 as i64, &mut targets)?));
            }
            Format::F30t => {
                let v = (u(1) as u32) | ((u(2) as u32) << 16);
                ops.push(Operand::Label(branch_to(v as i32 as i64, &mut targets)?));
            }
            Format::F23x => {
                ops.push(Operand::Reg(byte1));
                ops.push(Operand::Reg((u(1) & 0xFF) as u32));
                ops.push(Operand::Reg(((u(1) >> 8) & 0xFF) as u32));
            }
            Format::F22b => {
                ops.push(Operand::Reg(byte1));
                ops.push(Operand::Reg((u(1) & 0xFF) as u32));
                ops.push(Operand::Lit((((u(1) >> 8) & 0xFF) as u8 as i8) as i64));
            }
            Format::F22t => {
                ops.push(Operand::Reg(nib_lo as u32));
                ops.push(Operand::Reg(nib_hi as u32));
                ops.push(Operand::Label(branch_to(u(1) as i16 as i64, &mut targets)?));
            }
            Format::F21t => {
                ops.push(Operand::Reg(byte1));
                ops.push(Operand::Label(branch_to(u(1) as i16 as i64, &mut targets)?));
            }
            Format::F22s => {
                ops.push(Operand::Reg(nib_lo as u32));
                ops.push(Operand::Reg(nib_hi as u32));
                ops.push(Operand::Lit(u(1) as i16 as i64));
            }
        }

        items.push((
            addr as u32,
            BodyItem::Insn(Insn {
                opcode,
                mnemonic: mnemonic.to_string(),
                operands: ops,
            }),
        ));
        addr += width;
    }

    // Try ranges and handler addresses are also label targets.
    for t in &code.tries {
        targets.insert(t.start_addr);
        targets.insert(t.start_addr + t.insn_count as u32);
        for a in t.handler.all_addresses() {
            targets.insert(a);
        }
    }

    // Payload target addresses are relative to the referencing switch.
    let payload_by_addr: HashMap<u32, usize> = payloads
        .iter()
        .enumerate()
        .map(|(i, p)| (p.addr, i))
        .collect();
    let mut payload_items: Vec<(u32, Payload)> = Vec::new();
    for p in &payloads {
        match &p.kind {
            RawPayloadKind::Packed {
                first_key,
                rel_targets,
            } => {
                let switch_addr = switch_refs
                    .iter()
                    .find(|(_, pa)| *pa == p.addr)
                    .map(|(sa, _)| *sa)
                    .ok_or_else(|| {
                        RvError::invalid_data(format!(
                            "packed-switch payload at {} is not referenced by any switch",
                            p.addr
                        ))
                    })?;
                let mut labels = Vec::new();
                for rel in rel_targets {
                    let dest = (switch_addr as i64) + rel;
                    if dest < 0 || dest as usize > insns.len() {
                        return Err(RvError::invalid_data(format!(
                            "packed-switch target {dest} out of range (switch at {switch_addr})"
                        )));
                    }
                    targets.insert(dest as u32);
                    labels.push(temp_label(dest as u32));
                }
                payload_items.push((
                    p.addr,
                    Payload::Packed {
                        first_key: *first_key,
                        targets: labels,
                    },
                ));
            }
            RawPayloadKind::Sparse { keys, rel_targets } => {
                let switch_addr = switch_refs
                    .iter()
                    .find(|(_, pa)| *pa == p.addr)
                    .map(|(sa, _)| *sa)
                    .ok_or_else(|| {
                        RvError::invalid_data(format!(
                            "sparse-switch payload at {} is not referenced by any switch",
                            p.addr
                        ))
                    })?;
                let mut entries = Vec::new();
                for (k, rel) in keys.iter().zip(rel_targets.iter()) {
                    let dest = (switch_addr as i64) + rel;
                    if dest < 0 || dest as usize > insns.len() {
                        return Err(RvError::invalid_data(format!(
                            "sparse-switch target {dest} out of range (switch at {switch_addr})"
                        )));
                    }
                    targets.insert(dest as u32);
                    entries.push((*k, temp_label(dest as u32)));
                }
                payload_items.push((p.addr, Payload::Sparse { entries }));
            }
            RawPayloadKind::Array { width, elements } => {
                let _ = &payload_by_addr;
                payload_items.push((
                    p.addr,
                    Payload::ArrayData {
                        width: *width,
                        elements: elements.clone(),
                    },
                ));
            }
        }
    }

    // Assign readable label names to every target address.
    let mut label_for: BTreeMap<u32, String> = BTreeMap::new();
    {
        let mut cond = 0usize;
        let mut catch = 0usize;
        let mut pswitch = 0usize;
        let mut sswitch = 0usize;
        // Payload locations get their own prefixed labels.
        let mut payload_label: HashMap<u32, String> = HashMap::new();
        for (pa, payload) in &payload_items {
            let name = match payload {
                Payload::Packed { .. } => {
                    let n = format!("pswitch_data_{}", payload_label.len());
                    n
                }
                Payload::Sparse { .. } => format!("sswitch_data_{}", payload_label.len()),
                Payload::ArrayData { .. } => format!("array_{}", payload_label.len()),
            };
            payload_label.insert(*pa, name);
        }
        for addr_t in &targets {
            if let Some(pl) = payload_label.get(addr_t) {
                label_for.insert(*addr_t, pl.clone());
                continue;
            }
            // Prefer catch_/pswitch_/sswitch_ names when the address is
            // a handler or switch target.
            let is_catch = code
                .tries
                .iter()
                .any(|t| t.handler.all_addresses().contains(addr_t));
            let is_pswitch_target = payload_items.iter().any(|(_, p)| match p {
                Payload::Packed { targets, .. } => targets.contains(&temp_label(*addr_t)),
                _ => false,
            });
            let is_sswitch_target = payload_items.iter().any(|(_, p)| match p {
                Payload::Sparse { entries, .. } => {
                    entries.iter().any(|(_, l)| *l == temp_label(*addr_t))
                }
                _ => false,
            });
            let name = if is_catch {
                let n = format!("catch_{catch}");
                catch += 1;
                n
            } else if is_pswitch_target {
                let n = format!("pswitch_{pswitch}");
                pswitch += 1;
                n
            } else if is_sswitch_target {
                let n = format!("sswitch_{sswitch}");
                sswitch += 1;
                n
            } else {
                let n = format!("cond_{cond}");
                cond += 1;
                n
            };
            label_for.insert(*addr_t, name);
        }
        // Payload location labels for payloads not in target set (should
        // not happen: switch/fill refs insert them) still need names.
        for (pa, name) in payload_label {
            label_for.entry(pa).or_insert(name);
        }
    }
    let rename = |lbl: &str, label_for: &BTreeMap<u32, String>| -> String {
        if let Some(rest) = lbl.strip_prefix("__addr_") {
            if let Ok(a) = rest.parse::<u32>() {
                if let Some(name) = label_for.get(&a) {
                    return name.clone();
                }
            }
        }
        lbl.to_string()
    };

    // Build final item sequence in address order, inserting label defs.
    let mut all: Vec<(u32, BodyItem)> = Vec::new();
    for (a, item) in items {
        match item {
            BodyItem::Insn(mut insn) => {
                for op in insn.operands.iter_mut() {
                    if let Operand::Label(l) = op {
                        *l = rename(l, &label_for);
                    }
                }
                all.push((a, BodyItem::Insn(insn)));
            }
            other => all.push((a, other)),
        }
    }
    for (a, payload) in payload_items {
        let payload = match payload {
            Payload::Packed { first_key, targets } => Payload::Packed {
                first_key,
                targets: targets.iter().map(|t| rename(t, &label_for)).collect(),
            },
            Payload::Sparse { entries } => Payload::Sparse {
                entries: entries
                    .into_iter()
                    .map(|(k, l)| (k, rename(&l, &label_for)))
                    .collect(),
            },
            other => other,
        };
        all.push((a, BodyItem::Payload(payload)));
    }
    all.sort_by_key(|(a, _)| *a);

    // Insert label definitions before the item at that address (or at end).
    let mut final_items: Vec<BodyItem> = Vec::new();
    let mut label_addrs_sorted: Vec<u32> = label_for.keys().copied().collect();
    label_addrs_sorted.sort();
    let mut li = 0usize;
    for (a, item) in &all {
        while li < label_addrs_sorted.len() && label_addrs_sorted[li] <= *a {
            let la = label_addrs_sorted[li];
            if la == *a || true {
                final_items.push(BodyItem::Label(label_for[&la].clone()));
            }
            li += 1;
        }
        final_items.push(item.clone());
    }
    while li < label_addrs_sorted.len() {
        let la = label_addrs_sorted[li];
        final_items.push(BodyItem::Label(label_for[&la].clone()));
        li += 1;
    }

    // Tries in label form.
    let mut tries = Vec::new();
    for t in &code.tries {
        let start_label = label_for
            .get(&t.start_addr)
            .cloned()
            .unwrap_or_else(|| temp_label(t.start_addr));
        let end_addr = t.start_addr + t.insn_count as u32;
        let end_label = label_for
            .get(&end_addr)
            .cloned()
            .unwrap_or_else(|| temp_label(end_addr));
        let mut catches = Vec::new();
        for pair in &t.handler.pairs {
            let ty = resolve_type(dex, pair.type_idx)?;
            let lbl = label_for
                .get(&pair.address)
                .cloned()
                .unwrap_or_else(|| temp_label(pair.address));
            catches.push((Some(ty), lbl));
        }
        if let Some(a) = t.handler.catch_all_address {
            let lbl = label_for.get(&a).cloned().unwrap_or_else(|| temp_label(a));
            catches.push((None, lbl));
        }
        tries.push(DisTry {
            start_label,
            end_label,
            catches,
        });
    }

    Ok(Disassembled {
        items: final_items,
        tries,
    })
}

/// Render one whole class as smali source text (baksmali-style).
fn escape_smali_char(cp: u16) -> String {
    let ch = char::from_u32(cp as u32).unwrap_or('\u{FFFD}');
    let inner = match ch {
        '\'' => "\\'".to_string(),
        '\\' => "\\\\".to_string(),
        '\n' => "\\n".to_string(),
        '\r' => "\\r".to_string(),
        '\t' => "\\t".to_string(),
        c if (c as u32) < 0x20 => format!("\\u{:04x}", c as u32),
        c => c.to_string(),
    };
    format!("'{inner}'")
}

fn render_ann_value(v: &EncodedValue, dex: &DexFile, base_indent: &str) -> Result<String> {
    Ok(match v {
        EncodedValue::Byte(x) => x.to_string(),
        EncodedValue::Short(x) => x.to_string(),
        EncodedValue::Char(x) => escape_smali_char(*x),
        EncodedValue::Int(x) => x.to_string(),
        EncodedValue::Long(x) => format!("{x}L"),
        EncodedValue::Float(x) => {
            if x.is_nan() {
                "NaNf".to_string()
            } else if x.is_infinite() {
                if x.is_sign_positive() {
                    "Infinityf".to_string()
                } else {
                    "-Infinityf".to_string()
                }
            } else {
                format!("{x}f")
            }
        }
        EncodedValue::Double(x) => {
            if x.is_nan() {
                "NaN".to_string()
            } else if x.is_infinite() {
                if x.is_sign_positive() {
                    "Infinity".to_string()
                } else {
                    "-Infinity".to_string()
                }
            } else {
                format!("{x}d")
            }
        }
        EncodedValue::MethodHandle(idx) => format!("0x{idx:x}"),
        EncodedValue::MethodType(idx) => format!("0x{idx:x}"),
        EncodedValue::Str(idx) => escape_string_literal(dex.string(*idx)?),
        EncodedValue::Type(idx) => dex.type_name(*idx)?.to_string(),
        EncodedValue::Field(idx) | EncodedValue::Enum(idx) => {
            let f = dex.fields.get(*idx as usize).ok_or_else(|| {
                RvError::invalid_data(format!("annotation field index {idx} out of range"))
            })?;
            format!(
                "{}->{}:{}",
                dex.type_name(f.class_idx as u32)?,
                dex.string(f.name_idx)?,
                dex.type_name(f.type_idx as u32)?
            )
        }
        EncodedValue::Method(idx) => {
            let m = dex.methods.get(*idx as usize).ok_or_else(|| {
                RvError::invalid_data(format!("annotation method index {idx} out of range"))
            })?;
            let proto = crate::dex::protos::proto_display(
                dex.protos
                    .get(m.proto_idx as usize)
                    .ok_or_else(|| RvError::invalid_data("annotation method proto out of range"))?,
                &dex.types,
            )?;
            format!(
                "{}->{}{}",
                dex.type_name(m.class_idx as u32)?,
                dex.string(m.name_idx)?,
                proto
            )
        }
        EncodedValue::Array(items) => {
            let multiline = items
                .iter()
                .any(|it| matches!(it, EncodedValue::Annotation(_)));
            if multiline {
                let inner = format!("{base_indent}    ");
                let mut parts = Vec::new();
                for it in items {
                    parts.push(render_ann_value(it, dex, &inner)?);
                }
                format!(
                    "{{\n{inner}{}\n{base_indent}}}",
                    parts.join(&format!(",\n{inner}"))
                )
            } else {
                let mut parts = Vec::new();
                for it in items {
                    parts.push(render_ann_value(it, dex, base_indent)?);
                }
                format!("{{{}}}", parts.join(", "))
            }
        }
        EncodedValue::Annotation(nested) => {
            let ty = dex.type_name(nested.type_idx)?.to_string();
            let mut s = format!(".annotation runtime {ty}");
            for (name_idx, val) in &nested.elements {
                let rendered = render_ann_value(val, dex, &format!("{base_indent}    "))?;
                s.push_str(&format!(
                    "\n{base_indent}    {} = {rendered}",
                    dex.string(*name_idx)?
                ));
            }
            s.push_str(&format!("\n{base_indent}.end annotation"));
            s
        }
        EncodedValue::Null => "null".to_string(),
        EncodedValue::Boolean(b) => b.to_string(),
    })
}

fn render_annotation_item(
    item: &AnnotationItem,
    dex: &DexFile,
    indent: &str,
    out: &mut String,
) -> Result<()> {
    let vis = match item.visibility {
        0 => "build",
        2 => "system",
        _ => "runtime",
    };
    let ty = dex.type_name(item.annotation.type_idx)?;
    out.push_str(&format!("{indent}.annotation {vis} {ty}\n"));
    for (name_idx, value) in &item.annotation.elements {
        let rendered = render_ann_value(value, dex, indent)?;
        out.push_str(&format!(
            "{indent}    {} = {rendered}\n",
            dex.string(*name_idx)?
        ));
    }
    out.push_str(&format!("{indent}.end annotation\n"));
    Ok(())
}

fn render_annotation_set(dex: &DexFile, off: u32, indent: &str, out: &mut String) -> Result<()> {
    if off == 0 {
        return Ok(());
    }
    let set = parse_annotation_set(dex.raw(), off)?;
    for item in &set {
        render_annotation_item(item, dex, indent, out)?;
    }
    Ok(())
}

pub fn format_class_smali(dex: &DexFile, class_index: usize) -> Result<String> {
    use crate::dex::classes;
    let def = dex.class_defs.get(class_index).ok_or_else(|| {
        RvError::invalid_data(format!(
            "class index {class_index} out of range ({} classes)",
            dex.class_defs.len()
        ))
    })?;
    let class_desc = dex.type_name(def.class_idx)?.to_string();
    let mut s = String::new();
    let class_access = classes::access_flags_to_string(def.access_flags);
    if class_access.is_empty() {
        s.push_str(&format!(".class {class_desc}\n"));
    } else {
        s.push_str(&format!(".class {class_access} {class_desc}\n"));
    }
    if let Some(sup) = def.superclass_idx {
        s.push_str(&format!(".super {}\n", dex.type_name(sup)?));
    }
    for iface in &def.interfaces {
        s.push_str(&format!(".implements {}\n", dex.type_name(*iface as u32)?));
    }
    if let Some(src) = def.source_file_idx {
        s.push_str(&format!(
            ".source {}\n",
            escape_string_literal(dex.string(src)?)
        ));
    }
    let ann_dir = dex.annotations_for(class_index).ok();
    if let Some(dir) = &ann_dir {
        if dir.class_annotations_off != 0 {
            render_annotation_set(dex, dir.class_annotations_off, "", &mut s)?;
        }
    }
    let cdata = dex.class_data(class_index)?;
    // Static initial values (DEX static_values), aligned with the
    // static fields in class-data order; Null entries emit no
    // initializer (matching baksmali).
    let static_values = dex.static_values_for(class_index).unwrap_or_default();
    let mut field_entries: Vec<(&crate::dex::classes::EncodedField, Option<usize>)> = Vec::new();
    for (pos, f) in cdata.static_fields.iter().enumerate() {
        field_entries.push((f, Some(pos)));
    }
    for f in cdata.instance_fields.iter() {
        field_entries.push((f, None));
    }
    for (f, static_pos) in field_entries {
        let fid = dex.fields.get(f.field_idx as usize).ok_or_else(|| {
            RvError::invalid_data(format!("field index {} out of range", f.field_idx))
        })?;
        let access = classes::access_flags_to_string(f.access_flags);
        let prefix = if access.is_empty() {
            String::new()
        } else {
            format!("{access} ")
        };
        let initial_suffix = match static_pos.and_then(|p| static_values.get(p)) {
            Some(v) if !matches!(v, EncodedValue::Null) => {
                format!(" = {}\n", render_ann_value(v, dex, "")?)
            }
            _ => "\n".to_string(),
        };
        s.push_str(&format!(
            ".field {}{}:{}",
            prefix,
            dex.string(fid.name_idx)?,
            dex.type_name(fid.type_idx as u32)?
        ));
        s.push_str(&initial_suffix);
        if let Some(dir) = &ann_dir {
            if let Some(fa) = dir.fields.iter().find(|fa| fa.field_idx == f.field_idx) {
                render_annotation_set(dex, fa.annotations_off, "", &mut s)?;
            }
        }
    }
    for m in cdata
        .direct_methods
        .iter()
        .chain(cdata.virtual_methods.iter())
    {
        let mid = dex.methods.get(m.method_idx as usize).ok_or_else(|| {
            RvError::invalid_data(format!("method index {} out of range", m.method_idx))
        })?;
        let proto = crate::dex::protos::proto_display(
            dex.protos.get(mid.proto_idx as usize).ok_or_else(|| {
                RvError::invalid_data(format!("proto index {} out of range", mid.proto_idx))
            })?,
            &dex.types,
        )?;
        let access = classes::method_access_flags_to_string(m.access_flags);
        let prefix = if access.is_empty() {
            String::new()
        } else {
            format!("{access} ")
        };
        s.push_str(&format!(
            ".method {}{}{}\n",
            prefix,
            dex.string(mid.name_idx)?,
            proto
        ));
        if m.code_off != 0 {
            let code = dex.code_for(m)?;
            let dis = disassemble(dex, &code)?;
            let dbg_opt = dex.debug_for(&code).ok();
            s.push_str(&format!("    .registers {}\n", code.registers_size));
            // method annotations
            let mut param_set_offs: Vec<u32> = Vec::new();
            if let Some(dir) = &ann_dir {
                if let Some(ma) = dir.methods.iter().find(|ma| ma.method_idx == m.method_idx) {
                    render_annotation_set(dex, ma.annotations_off, "    ", &mut s)?;
                }
                if let Some(pa) = dir
                    .parameters
                    .iter()
                    .find(|pa| pa.method_idx == m.method_idx)
                {
                    param_set_offs = parse_annotation_set_ref_list(dex.raw(), pa.annotations_off)
                        .unwrap_or_default();
                }
            }
            // .param lines when debug names or param annotations exist
            let is_static = m.access_flags & 0x8 != 0;
            let param_base = (code.registers_size as u32).saturating_sub(code.ins_size as u32);
            let debug_param_names: Vec<Option<String>> = match &dbg_opt {
                Some(dbg) => dbg
                    .parameter_names
                    .iter()
                    .map(|n| n.and_then(|si| dex.string(si).ok().map(|s| s.to_string())))
                    .collect(),
                None => Vec::new(),
            };
            let has_param_section = debug_param_names.iter().any(|n| n.is_some())
                || param_set_offs.iter().any(|o| *o != 0);
            if has_param_section {
                let mut word_off: u32 = 0;
                if !is_static {
                    // this param name from a StartLocal at the base register
                    let mut this_name = "this".to_string();
                    if let Some(dbg) = &dbg_opt {
                        for ev in &dbg.events {
                            if let DebugEvent::StartLocal {
                                register,
                                name_idx: Some(si),
                                ..
                            } = ev
                            {
                                if *register == param_base {
                                    if let Ok(nm) = dex.string(*si) {
                                        this_name = nm.to_string();
                                    }
                                }
                            }
                        }
                    }
                    s.push_str(&format!(
                        "    .param p{}, {}    # {}\n",
                        word_off,
                        escape_string_literal(&this_name),
                        class_desc
                    ));
                    word_off += 1;
                }
                // proto param descriptors in order
                let param_descs: Vec<String> = dex
                    .protos
                    .get(mid.proto_idx as usize)
                    .map(|p| {
                        p.parameters
                            .iter()
                            .filter_map(|pi| dex.type_name(*pi as u32).ok().map(|t| t.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                for (i, pdesc) in param_descs.iter().enumerate() {
                    let pname = debug_param_names
                        .get(i)
                        .and_then(|n| n.clone())
                        .unwrap_or_default();
                    s.push_str(&format!(
                        "    .param p{}, {}    # {}\n",
                        word_off,
                        escape_string_literal(&pname),
                        pdesc
                    ));
                    let set_off = param_set_offs.get(i).copied().unwrap_or(0);
                    if set_off != 0 {
                        render_annotation_set(dex, set_off, "        ", &mut s)?;
                        s.push_str("    .end param\n");
                    }
                    word_off += if pdesc == "J" || pdesc == "D" { 2 } else { 1 };
                }
            }
            // body with debug directives merged at their addresses
            let mut debug_by_addr: HashMap<u32, Vec<String>> = HashMap::new();
            if let Some(dbg) = &dbg_opt {
                for ev in &dbg.events {
                    let (addr, line): (u32, Option<String>) = match ev {
                        DebugEvent::Position { address, line } => {
                            (*address, Some(format!("    .line {line}")))
                        }
                        DebugEvent::StartLocal {
                            address,
                            register,
                            name_idx,
                            type_idx,
                            sig_idx,
                        } => {
                            let mut text = format!("    .local v{register}");
                            let name_s =
                                name_idx.and_then(|si| dex.string(si).ok().map(|s| s.to_string()));
                            let sig_s =
                                sig_idx.and_then(|si| dex.string(si).ok().map(|s| s.to_string()));
                            if name_s.is_some() || sig_s.is_some() {
                                text.push_str(&format!(
                                    ", {}",
                                    escape_string_literal(name_s.as_deref().unwrap_or(""))
                                ));
                                if let Some(sig) = &sig_s {
                                    text.push_str(&format!(", {}", escape_string_literal(sig)));
                                }
                            }
                            if let Some(ti) = type_idx {
                                if let Ok(td) = dex.type_name(*ti) {
                                    text.push_str(&format!(" {td}"));
                                }
                            }
                            (*address, Some(text))
                        }
                        DebugEvent::EndLocal { address, register } => {
                            (*address, Some(format!("    .end-local v{register}")))
                        }
                        DebugEvent::RestartLocal { address, register } => {
                            (*address, Some(format!("    .restart-local v{register}")))
                        }
                        DebugEvent::SetPrologueEnd { address } => {
                            (*address, Some("    .prologue".to_string()))
                        }
                        DebugEvent::SetEpilogueBegin { address } => {
                            (*address, Some("    .epilogue".to_string()))
                        }
                        DebugEvent::SetFile { address, .. } => (*address, None),
                    };
                    if let Some(line) = line {
                        debug_by_addr.entry(addr).or_default().push(line);
                    }
                }
            }
            let mut addr: u32 = 0;
            let mut debug_emitted: std::collections::HashSet<u32> =
                std::collections::HashSet::new();
            for item in &dis.items {
                match item {
                    BodyItem::Label(_) => {
                        s.push_str(&format_body(std::slice::from_ref(item)));
                        if debug_emitted.insert(addr) {
                            if let Some(lines) = debug_by_addr.get(&addr) {
                                for l in lines {
                                    s.push_str(l);
                                    s.push('\n');
                                }
                            }
                        }
                    }
                    BodyItem::Insn(insn) => {
                        if debug_emitted.insert(addr) {
                            if let Some(lines) = debug_by_addr.get(&addr) {
                                for l in lines {
                                    s.push_str(l);
                                    s.push('\n');
                                }
                            }
                        }
                        s.push_str(&format_body(std::slice::from_ref(item)));
                        addr += crate::smali::opcode_info(insn.opcode)
                            .map(|(_, f)| f.width() as u32)
                            .unwrap_or(1);
                    }
                    BodyItem::Payload(p) => {
                        if debug_emitted.insert(addr) {
                            if let Some(lines) = debug_by_addr.get(&addr) {
                                for l in lines {
                                    s.push_str(l);
                                    s.push('\n');
                                }
                            }
                        }
                        s.push_str(&format_body(std::slice::from_ref(item)));
                        addr += crate::smali::assembler::payload_width(p)
                            .map(|w| w as u32)
                            .unwrap_or(2);
                    }
                }
            }
            for t in &dis.tries {
                for (ty, lbl) in &t.catches {
                    match ty {
                        Some(ty) => s.push_str(&format!(
                            "    .catch {} {{:{} .. :{}}} :{}\n",
                            ty, t.start_label, t.end_label, lbl
                        )),
                        None => s.push_str(&format!(
                            "    .catchall {{:{} .. :{}}} :{}\n",
                            t.start_label, t.end_label, lbl
                        )),
                    }
                }
            }
        }
        s.push_str(".end method\n");
    }
    Ok(s)
}

pub fn fmt_literal(v: i64) -> String {
    if v >= 0 {
        format!("0x{:x}", v)
    } else {
        format!("-0x{:x}", v.unsigned_abs())
    }
}

pub fn format_operand(op: &Operand, opcode: u8) -> String {
    match op {
        Operand::Reg(r) => format!("v{r}"),
        Operand::ParamReg(r) => format!("p{r}"),
        Operand::Lit(v) => match opcode {
            0x18 | 0x19 => format!("0x{:x}L", *v as u64),
            _ => fmt_literal(*v),
        },
        Operand::Str(s) => escape_string_literal(s),
        Operand::Type(t) => t.clone(),
        Operand::Field { owner, name, ty } => format!("{owner}->{name}:{ty}"),
        Operand::Method { owner, name, proto } => format!("{owner}->{name}{proto}"),
        Operand::Proto(p) => p.clone(),
        Operand::CallSite(i) => format!("call_site@{i}"),
        Operand::MethodHandle(i) => format!("method_handle@{i}"),
        Operand::Label(l) => format!(":{l}"),
        Operand::RegList(regs) => {
            let parts: Vec<String> = regs.iter().map(|r| r.format()).collect();
            format!("{{{}}}", parts.join(", "))
        }
        Operand::RegRange { first, count } => {
            if *count == 0 {
                "{}".to_string()
            } else {
                format!("{{v{} .. v{}}}", first, first + count - 1)
            }
        }
    }
}

pub fn format_insn(insn: &Insn) -> String {
    if insn.operands.is_empty() {
        return insn.mnemonic.clone();
    }
    let parts: Vec<String> = insn
        .operands
        .iter()
        .map(|o| format_operand(o, insn.opcode))
        .collect();
    format!("{} {}", insn.mnemonic, parts.join(", "))
}

pub fn format_body(items: &[BodyItem]) -> String {
    let mut s = String::new();
    for item in items {
        match item {
            BodyItem::Label(l) => {
                s.push_str(&format!(":{l}\n"));
            }
            BodyItem::Insn(insn) => {
                s.push_str(&format!("    {}\n", format_insn(insn)));
            }
            BodyItem::Payload(Payload::Packed { first_key, targets }) => {
                s.push_str(&format!("    .packed-switch {}\n", fmt_literal(*first_key)));
                for t in targets {
                    s.push_str(&format!("        :{t}\n"));
                }
                s.push_str("    .end packed-switch\n");
            }
            BodyItem::Payload(Payload::Sparse { entries }) => {
                s.push_str("    .sparse-switch\n");
                for (k, l) in entries {
                    s.push_str(&format!("        {} -> :{l}\n", fmt_literal(*k)));
                }
                s.push_str("    .end sparse-switch\n");
            }
            BodyItem::Payload(Payload::ArrayData { width, elements }) => {
                s.push_str(&format!("    .array-data {width}\n"));
                for e in elements {
                    s.push_str(&format!("        0x{:x}\n", e));
                }
                s.push_str("    .end array-data\n");
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::writer::Writer;
    use crate::dex::DexFile;

    fn test_dex() -> (Vec<u8>, DexFile) {
        // Build a tiny 1-method dex by hand (shared layout helpers in
        // the integration test builder are duplicated minimally here).
        let strings = ["V", "LTest;", "Ljava/lang/Object;", "<init>", "Test.java"];
        let mut w = Writer::new();
        w.bytes(b"dex\n039\0");
        w.u32_le(0); // checksum
        w.bytes(&[0u8; 20]); // signature
        let header_size_pos = w.len();
        w.u32_le(0); // file_size patch later
        w.u32_le(0x70);
        w.u32_le(0x12345678);
        w.u32_le(0); // link size
        w.u32_le(0); // link off
        w.u32_le(0); // map off
        w.u32_le(strings.len() as u32);
        let string_ids_off = 0x70u32;
        w.u32_le(string_ids_off);
        w.u32_le(3); // type ids
        let type_ids_off = string_ids_off + strings.len() as u32 * 4;
        w.u32_le(type_ids_off);
        w.u32_le(1); // proto ids
        let proto_ids_off = type_ids_off + 12;
        w.u32_le(proto_ids_off);
        w.u32_le(0); // field ids
        w.u32_le(0);
        w.u32_le(1); // method ids
        let method_ids_off = proto_ids_off + 12;
        w.u32_le(method_ids_off);
        w.u32_le(1); // class defs
        let class_defs_off = method_ids_off + 8;
        w.u32_le(class_defs_off);
        w.u32_le(0);
        w.u32_le(0);
        assert_eq!(w.len(), 0x70);
        let _ = header_size_pos;
        // string_ids
        let string_data_start = class_defs_off + 32;
        let mut string_offsets = Vec::new();
        let mut cursor = string_data_start;
        for s in &strings {
            string_offsets.push(cursor);
            cursor += (1 + s.len() + 1) as u32;
        }
        for off in &string_offsets {
            w.u32_le(*off);
        }
        // type_ids: V(0), LTest;(1), Object(2)
        w.u32_le(0);
        w.u32_le(1);
        w.u32_le(2);
        // proto: shorty 0, return type 0 (V), params 0
        w.u32_le(0);
        w.u32_le(0);
        w.u32_le(0);
        // method: class 1, proto 0, name 3
        w.u16_le(1);
        w.u16_le(0);
        w.u32_le(3);
        // class_data and code offsets filled after string data
        let class_data_off = string_data_start
            + strings
                .iter()
                .map(|s| (1 + s.len() + 1) as u32)
                .sum::<u32>();
        // code_item: registers1 ins1 outs0 tries0 debug0 insns: return-void, nop, return-void
        let code_off = class_data_off + 8; // class_data below: sizes4 + direct(3 uleb bytes?) fix below
                                           // Actually class_data: 00 00 01 00 (sizes) 00 01 <code_off uleb>
                                           // code_off uleb length depends; compute iteratively:
        let mut code_off_val = class_data_off + 7;
        loop {
            let mut tmp = code_off_val;
            let mut n = 1;
            while tmp >= 0x80 {
                tmp >>= 7;
                n += 1;
            }
            let need = class_data_off + 6 + n;
            if need == code_off_val {
                break;
            }
            code_off_val = need;
        }
        let _ = code_off;
        // class_def
        w.u32_le(1); // class idx
        w.u32_le(1); // access public
        w.u32_le(2); // superclass Object
        w.u32_le(0); // interfaces
        w.u32_le(4); // source
        w.u32_le(0); // annotations
        w.u32_le(class_data_off);
        w.u32_le(0); // static values
        assert_eq!(w.len(), string_data_start as usize);
        // string data
        for s in &strings {
            w.u8(s.encode_utf16().count() as u8);
            w.bytes(s.as_bytes());
            w.u8(0);
        }
        assert_eq!(w.len(), class_data_off as usize);
        // class_data
        w.u8(0);
        w.u8(0);
        w.u8(1);
        w.u8(0);
        w.u8(0); // method idx diff 0
        w.u8(1); // access
                 // code_off uleb
        let mut v = code_off_val;
        loop {
            if v < 0x80 {
                w.u8(v as u8);
                break;
            }
            w.u8(((v & 0x7F) | 0x80) as u8);
            v >>= 7;
        }
        assert_eq!(w.len(), code_off_val as usize);
        w.u16_le(1);
        w.u16_le(1);
        w.u16_le(0);
        w.u16_le(0);
        w.u32_le(0);
        w.u32_le(3);
        w.u16_le(0x000E);
        w.u16_le(0x0000);
        w.u16_le(0x000E);
        let mut data = w.into_vec();
        let fs = data.len() as u32;
        data[32..36].copy_from_slice(&fs.to_le_bytes());
        let dex = DexFile::parse(&data).unwrap();
        (data, dex)
    }

    #[test]
    fn disassemble_tiny_method() {
        let (_data, dex) = test_dex();
        let cd = dex.class_data(0).unwrap();
        let m = &cd.direct_methods[0];
        let code = dex.code_for(m).unwrap();
        let dis = disassemble(&dex, &code).unwrap();
        let text = format_body(&dis.items);
        assert!(text.contains("return-void"), "{text}");
        assert_eq!(dis.items.len(), 3);
    }

    #[test]
    fn format_class_text() {
        let (_data, dex) = test_dex();
        let text = format_class_smali(&dex, 0).unwrap();
        assert!(text.contains(".class public LTest;"), "{text}");
        assert!(text.contains(".super Ljava/lang/Object;"), "{text}");
        assert!(text.contains(".source \"Test.java\""), "{text}");
        assert!(text.contains("<init>()V"), "{text}");
        assert!(text.contains("return-void"), "{text}");
        assert!(format_class_smali(&dex, 99).is_err());
    }

    #[test]
    fn malformed_code_errors() {
        let (_data, dex) = test_dex();
        let cd = dex.class_data(0).unwrap();
        let m = &cd.direct_methods[0];
        let mut code = dex.code_for(m).unwrap();
        code.insns[0] = 0x0073; // unused opcode 0x73
        assert!(disassemble(&dex, &code).is_err());
        code.insns.truncate(1);
        code.insns[0] = 0x0014; // const needs 3 units
        assert!(disassemble(&dex, &code).is_err());
    }
}
