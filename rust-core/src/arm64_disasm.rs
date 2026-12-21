use memmap2::Mmap;
use std::fmt::Write as _;
use std::fs::File;

/// Lightweight, zero-dependency pure-Rust AArch64 (ARM64) disassembler.
/// Decodes common ELF `.text` / patch target instructions cleanly on all Android ABIs.
pub fn disasm_arm64_file(path: &str, offset: u64, max_insns: usize) -> Result<String, String> {
    let file = File::open(path).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if meta.len() < 4 || offset >= meta.len() {
        return Ok(String::new());
    }
    let count = max_insns.clamp(1, 2048);
    let max_bytes = count * 4;
    let mmap = unsafe { Mmap::map(&file) }.map_err(|e| e.to_string())?;
    let start = (offset as usize) & !3;
    let end = (start + max_bytes).min(mmap.len());
    let data = &mmap[start..end];

    let mut out = String::with_capacity(data.len() * 10);
    let _ = writeln!(out, "; AArch64 Disassembly @ 0x{start:08X} ({} bytes)", data.len());
    for (idx, chunk) in data.chunks_exact(4).enumerate() {
        let addr = start + idx * 4;
        let insn = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let mnemonic = decode_a64(addr as u64, insn);
        let _ = writeln!(out, "0x{addr:08X}  {insn:08X}  {mnemonic}");
    }
    Ok(out)
}

fn reg_x(r: u32) -> &'static str {
    const REGS: [&str; 32] = [
        "x0","x1","x2","x3","x4","x5","x6","x7","x8","x9","x10","x11","x12","x13","x14","x15",
        "x16","x17","x18","x19","x20","x21","x22","x23","x24","x25","x26","x27","x28","x29","x30","xzr",
    ];
    REGS[(r & 31) as usize]
}

fn reg_w(r: u32) -> &'static str {
    const REGS: [&str; 32] = [
        "w0","w1","w2","w3","w4","w5","w6","w7","w8","w9","w10","w11","w12","w13","w14","w15",
        "w16","w17","w18","w19","w20","w21","w22","w23","w24","w25","w26","w27","w28","w29","w30","wzr",
    ];
    REGS[(r & 31) as usize]
}

fn sign_extend(val: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((val << shift) as i64) >> shift
}

fn decode_a64(addr: u64, insn: u32) -> String {
    if insn == 0xD503_201F {
        return "nop".to_string();
    }
    if insn == 0xD65F_03C0 {
        return "ret".to_string();
    }
    if (insn & 0xFFFF_FC1F) == 0xD65F_0000 {
        return format!("ret {}", reg_x((insn >> 5) & 31));
    }
    if (insn & 0xFFFF_FC1F) == 0xD61F_0000 {
        return format!("br {}", reg_x((insn >> 5) & 31));
    }
    if (insn & 0xFFFF_FC1F) == 0xD63F_0000 {
        return format!("blr {}", reg_x((insn >> 5) & 31));
    }
    if (insn & 0xFFE0_001F) == 0xD400_0001 {
        let imm = (insn >> 5) & 0xFFFF;
        return format!("svc #0x{imm:x}");
    }
    // B / BL
    if (insn & 0xFC00_0000) == 0x1400_0000 || (insn & 0xFC00_0000) == 0x9400_0000 {
        let is_bl = (insn >> 31) != 0;
        let off = sign_extend((insn & 0x03FF_FFFF) as u64, 26) * 4;
        let target = (addr as i64).wrapping_add(off) as u64;
        return format!("{} 0x{target:x}", if is_bl { "bl" } else { "b" });
    }
    // CBZ / CBNZ
    if (insn & 0x7E00_0000) == 0x3400_0000 {
        let is_64 = (insn >> 31) != 0;
        let nz = ((insn >> 24) & 1) != 0;
        let off = sign_extend(((insn >> 5) & 0x7FFFF) as u64, 19) * 4;
        let target = (addr as i64).wrapping_add(off) as u64;
        let rt = if is_64 { reg_x(insn) } else { reg_w(insn) };
        return format!("{} {rt}, 0x{target:x}", if nz { "cbnz" } else { "cbz" });
    }
    // MOVZ / MOVK / MOVN
    if (insn & 0x1F80_0000) == 0x1280_0000 {
        let is_64 = (insn >> 31) != 0;
        let opc = (insn >> 29) & 3;
        let hw = ((insn >> 21) & 3) * 16;
        let imm16 = (insn >> 5) & 0xFFFF;
        let rd = if is_64 { reg_x(insn) } else { reg_w(insn) };
        let mn = match opc {
            0 => "movn",
            2 => "movz",
            3 => "movk",
            _ => "mov?",
        };
        return if hw == 0 {
            format!("{mn} {rd}, #0x{imm16:x}")
        } else {
            format!("{mn} {rd}, #0x{imm16:x}, lsl #{hw}")
        };
    }
    // MOV (ORR register alias: ORR Rd, XZR, Rm)
    if (insn & 0x7FE0_FFE0) == 0x2A00_03E0 {
        let is_64 = (insn >> 31) != 0;
        let rm = (insn >> 16) & 31;
        let (rd, rs) = if is_64 { (reg_x(insn), reg_x(rm)) } else { (reg_w(insn), reg_w(rm)) };
        return format!("mov {rd}, {rs}");
    }
    // ADD / SUB immediate
    if (insn & 0x1F00_0000) == 0x1100_0000 {
        let is_64 = (insn >> 31) != 0;
        let is_sub = ((insn >> 30) & 1) != 0;
        let is_s = ((insn >> 29) & 1) != 0;
        let sh = ((insn >> 22) & 1) * 12;
        let imm12 = (insn >> 10) & 0xFFF;
        let rn_i = (insn >> 5) & 31;
        let rd_i = insn & 31;
        let rn = if rn_i == 31 { "sp" } else if is_64 { reg_x(rn_i) } else { reg_w(rn_i) };
        let rd = if rd_i == 31 && !is_s { "sp" } else if is_64 { reg_x(rd_i) } else { reg_w(rd_i) };
        if is_sub && is_s && rd_i == 31 {
            return format!("cmp {rn}, #0x{imm12:x}{}", if sh != 0 { ", lsl #12" } else { "" });
        }
        let mn = match (is_sub, is_s) {
            (false, false) => "add",
            (false, true) => "adds",
            (true, false) => "sub",
            (true, true) => "subs",
        };
        return format!("{mn} {rd}, {rn}, #0x{imm12:x}{}", if sh != 0 { ", lsl #12" } else { "" });
    }
    // ADR / ADRP
    if (insn & 0x1F00_0000) == 0x1000_0000 {
        let is_adrp = (insn >> 31) != 0;
        let immlo = ((insn >> 29) & 3) as u64;
        let immhi = ((insn >> 5) & 0x7FFFF) as u64;
        let imm = sign_extend((immhi << 2) | immlo, 21);
        let target = if is_adrp {
            ((addr & !0xFFF) as i64).wrapping_add(imm << 12) as u64
        } else {
            (addr as i64).wrapping_add(imm) as u64
        };
        return format!("{} {}, 0x{target:x}", if is_adrp { "adrp" } else { "adr" }, reg_x(insn));
    }
    format!(".word 0x{insn:08x}")
}

/// Lightweight, zero-dependency pure-Rust ARM32 (A32) disassembler for `armeabi-v7a` `.so` libs.
pub fn disasm_arm32_file(path: &str, offset: u64, max_insns: usize) -> Result<String, String> {
    let file = File::open(path).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if meta.len() < 4 || offset >= meta.len() {
        return Ok(String::new());
    }
    let count = max_insns.clamp(1, 2048);
    let mmap = unsafe { Mmap::map(&file) }.map_err(|e| e.to_string())?;
    let start = (offset as usize) & !3;
    let end = (start + count * 4).min(mmap.len());
    let data = &mmap[start..end];

    let mut out = String::with_capacity(data.len() * 10);
    let _ = writeln!(out, "; ARM32 (A32) Disassembly @ 0x{start:08X} ({} bytes)", data.len());
    for (idx, chunk) in data.chunks_exact(4).enumerate() {
        let addr = start + idx * 4;
        let insn = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let mn = decode_a32(addr as u64, insn);
        let _ = writeln!(out, "0x{addr:08X}  {insn:08X}  {mn}");
    }
    Ok(out)
}

fn reg_a32(r: u32) -> &'static str {
    const R: [&str; 16] = ["r0","r1","r2","r3","r4","r5","r6","r7","r8","r9","r10","r11","r12","sp","lr","pc"];
    R[(r & 15) as usize]
}

fn decode_a32(addr: u64, insn: u32) -> String {
    if insn == 0xE320_F000 || insn == 0xE1A0_0000 {
        return "nop".to_string();
    }
    if insn == 0xE12F_FF1E {
        return "bx lr".to_string();
    }
    if (insn & 0x0FFF_FFF0) == 0x012F_FF10 {
        return format!("bx {}", reg_a32(insn));
    }
    // B / BL
    if (insn & 0x0E00_0000) == 0x0A00_0000 {
        let is_bl = ((insn >> 24) & 1) != 0;
        let off = sign_extend((insn & 0x00FF_FFFF) as u64, 24) * 4 + 8;
        let target = (addr as i64).wrapping_add(off) as u64;
        return format!("{} 0x{target:x}", if is_bl { "bl" } else { "b" });
    }
    // MOV immediate: cond 001 1101 S 0000 Rd imm12
    if (insn & 0x0FE0_0000) == 0x03A0_0000 {
        let rd = reg_a32((insn >> 12) & 15);
        let imm8 = insn & 0xFF;
        let rot = ((insn >> 8) & 15) * 2;
        let val = imm8.rotate_right(rot);
        return format!("mov {rd}, #0x{val:x}");
    }
    // MOV register
    if (insn & 0x0FEF_0FF0) == 0x01A0_0000 {
        return format!("mov {}, {}", reg_a32((insn >> 12) & 15), reg_a32(insn));
    }
    // SVC
    if (insn & 0x0F00_0000) == 0x0F00_0000 {
        return format!("svc #0x{:x}", insn & 0x00FF_FFFF);
    }
    format!(".word 0x{insn:08x}")
}
