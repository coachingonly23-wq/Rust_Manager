pub mod assembler;
pub mod disassembler;
pub mod lexer;
pub mod parser;

/// Dalvik instruction formats (see Android "instruction formats" doc).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    F10x,
    F12x,
    F22x,
    F32x,
    F11x,
    F11n,
    F21s,
    F31i,
    F21h,
    F51l,
    F21c,
    F31c,
    F22c,
    F35c,
    F3rc,
    F31t,
    F10t,
    F20t,
    F30t,
    F23x,
    F22t,
    F21t,
    F22b,
    F22s,
    F45cc,
    F4rcc,
}

impl Format {
    /// Instruction width in 16-bit code units.
    pub fn width(&self) -> usize {
        match self {
            Format::F10x
            | Format::F12x
            | Format::F32x
            | Format::F11x
            | Format::F11n
            | Format::F10t => 1,
            Format::F22x
            | Format::F21s
            | Format::F21h
            | Format::F21c
            | Format::F22c
            | Format::F20t
            | Format::F23x
            | Format::F22t
            | Format::F21t
            | Format::F22b
            | Format::F22s => 2,
            Format::F31i
            | Format::F31c
            | Format::F35c
            | Format::F3rc
            | Format::F31t
            | Format::F30t => 3,
            Format::F45cc | Format::F4rcc => 4,
            Format::F51l => 5,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Format::F10x => "10x",
            Format::F12x => "12x",
            Format::F22x => "22x",
            Format::F32x => "32x",
            Format::F11x => "11x",
            Format::F11n => "11n",
            Format::F21s => "21s",
            Format::F31i => "31i",
            Format::F21h => "21h",
            Format::F51l => "51l",
            Format::F21c => "21c",
            Format::F31c => "31c",
            Format::F22c => "22c",
            Format::F35c => "35c",
            Format::F3rc => "3rc",
            Format::F31t => "31t",
            Format::F10t => "10t",
            Format::F20t => "20t",
            Format::F30t => "30t",
            Format::F23x => "23x",
            Format::F22t => "22t",
            Format::F21t => "21t",
            Format::F22b => "22b",
            Format::F22s => "22s",
            Format::F45cc => "45cc",
            Format::F4rcc => "4rcc",
        }
    }
}

const RANGE_2D: [&str; 5] = [
    "cmpl-float",
    "cmpg-float",
    "cmpl-double",
    "cmpg-double",
    "cmp-long",
];
const RANGE_32: [&str; 6] = ["if-eq", "if-ne", "if-lt", "if-ge", "if-gt", "if-le"];
const RANGE_38: [&str; 6] = ["if-eqz", "if-nez", "if-ltz", "if-gez", "if-gtz", "if-lez"];
const RANGE_44: [&str; 14] = [
    "aget",
    "aget-wide",
    "aget-object",
    "aget-boolean",
    "aget-byte",
    "aget-char",
    "aget-short",
    "aput",
    "aput-wide",
    "aput-object",
    "aput-boolean",
    "aput-byte",
    "aput-char",
    "aput-short",
];
const RANGE_52: [&str; 14] = [
    "iget",
    "iget-wide",
    "iget-object",
    "iget-boolean",
    "iget-byte",
    "iget-char",
    "iget-short",
    "iput",
    "iput-wide",
    "iput-object",
    "iput-boolean",
    "iput-byte",
    "iput-char",
    "iput-short",
];
const RANGE_60: [&str; 14] = [
    "sget",
    "sget-wide",
    "sget-object",
    "sget-boolean",
    "sget-byte",
    "sget-char",
    "sget-short",
    "sput",
    "sput-wide",
    "sput-object",
    "sput-boolean",
    "sput-byte",
    "sput-char",
    "sput-short",
];
const RANGE_6E: [&str; 5] = [
    "invoke-virtual",
    "invoke-super",
    "invoke-direct",
    "invoke-static",
    "invoke-interface",
];
const RANGE_74: [&str; 5] = [
    "invoke-virtual/range",
    "invoke-super/range",
    "invoke-direct/range",
    "invoke-static/range",
    "invoke-interface/range",
];
const RANGE_7B: [&str; 21] = [
    "neg-int",
    "not-int",
    "neg-long",
    "not-long",
    "neg-float",
    "neg-double",
    "int-to-long",
    "int-to-float",
    "int-to-double",
    "long-to-int",
    "long-to-float",
    "long-to-double",
    "float-to-int",
    "float-to-long",
    "float-to-double",
    "double-to-int",
    "double-to-long",
    "double-to-float",
    "int-to-byte",
    "int-to-char",
    "int-to-short",
];
const RANGE_90: [&str; 32] = [
    "add-int",
    "sub-int",
    "mul-int",
    "div-int",
    "rem-int",
    "and-int",
    "or-int",
    "xor-int",
    "shl-int",
    "shr-int",
    "ushr-int",
    "add-long",
    "sub-long",
    "mul-long",
    "div-long",
    "rem-long",
    "and-long",
    "or-long",
    "xor-long",
    "shl-long",
    "shr-long",
    "ushr-long",
    "add-float",
    "sub-float",
    "mul-float",
    "div-float",
    "rem-float",
    "add-double",
    "sub-double",
    "mul-double",
    "div-double",
    "rem-double",
];
const RANGE_B0: [&str; 32] = [
    "add-int/2addr",
    "sub-int/2addr",
    "mul-int/2addr",
    "div-int/2addr",
    "rem-int/2addr",
    "and-int/2addr",
    "or-int/2addr",
    "xor-int/2addr",
    "shl-int/2addr",
    "shr-int/2addr",
    "ushr-int/2addr",
    "add-long/2addr",
    "sub-long/2addr",
    "mul-long/2addr",
    "div-long/2addr",
    "rem-long/2addr",
    "and-long/2addr",
    "or-long/2addr",
    "xor-long/2addr",
    "shl-long/2addr",
    "shr-long/2addr",
    "ushr-long/2addr",
    "add-float/2addr",
    "sub-float/2addr",
    "mul-float/2addr",
    "div-float/2addr",
    "rem-float/2addr",
    "add-double/2addr",
    "sub-double/2addr",
    "mul-double/2addr",
    "div-double/2addr",
    "rem-double/2addr",
];
const RANGE_D0: [&str; 8] = [
    "add-int/lit16",
    "rsub-int",
    "mul-int/lit16",
    "div-int/lit16",
    "rem-int/lit16",
    "and-int/lit16",
    "or-int/lit16",
    "xor-int/lit16",
];
const RANGE_D8: [&str; 11] = [
    "add-int/lit8",
    "rsub-int/lit8",
    "mul-int/lit8",
    "div-int/lit8",
    "rem-int/lit8",
    "and-int/lit8",
    "or-int/lit8",
    "xor-int/lit8",
    "shl-int/lit8",
    "shr-int/lit8",
    "ushr-int/lit8",
];

/// Mnemonic and format for an opcode byte, or `None` if unused/reserved.
pub fn opcode_info(op: u8) -> Option<(&'static str, Format)> {
    use Format::*;
    let info = match op {
        0x00 => ("nop", F10x),
        0x01 => ("move", F12x),
        0x02 => ("move/from16", F22x),
        0x03 => ("move/16", F32x),
        0x04 => ("move-wide", F12x),
        0x05 => ("move-wide/from16", F22x),
        0x06 => ("move-wide/16", F32x),
        0x07 => ("move-object", F12x),
        0x08 => ("move-object/from16", F22x),
        0x09 => ("move-object/16", F32x),
        0x0A => ("move-result", F11x),
        0x0B => ("move-result-wide", F11x),
        0x0C => ("move-result-object", F11x),
        0x0D => ("move-exception", F11x),
        0x0E => ("return-void", F10x),
        0x0F => ("return", F11x),
        0x10 => ("return-wide", F11x),
        0x11 => ("return-object", F11x),
        0x12 => ("const/4", F11n),
        0x13 => ("const/16", F21s),
        0x14 => ("const", F31i),
        0x15 => ("const/high16", F21h),
        0x16 => ("const-wide/16", F21s),
        0x17 => ("const-wide/32", F31i),
        0x18 => ("const-wide", F51l),
        0x19 => ("const-wide/high16", F21h),
        0x1A => ("const-string", F21c),
        0x1B => ("const-string/jumbo", F31c),
        0x1C => ("const-class", F21c),
        0x1D => ("monitor-enter", F11x),
        0x1E => ("monitor-exit", F11x),
        0x1F => ("check-cast", F21c),
        0x20 => ("instance-of", F22c),
        0x21 => ("array-length", F12x),
        0x22 => ("new-instance", F21c),
        0x23 => ("new-array", F22c),
        0x24 => ("filled-new-array", F35c),
        0x25 => ("filled-new-array/range", F3rc),
        0x26 => ("fill-array-data", F31t),
        0x27 => ("throw", F11x),
        0x28 => ("goto", F10t),
        0x29 => ("goto/16", F20t),
        0x2A => ("goto/32", F30t),
        0x2B => ("packed-switch", F31t),
        0x2C => ("sparse-switch", F31t),
        0x2D..=0x31 => (RANGE_2D[(op - 0x2D) as usize], F23x),
        0x32..=0x37 => (RANGE_32[(op - 0x32) as usize], F22t),
        0x38..=0x3D => (RANGE_38[(op - 0x38) as usize], F21t),
        0x44..=0x51 => (RANGE_44[(op - 0x44) as usize], F23x),
        0x52..=0x5F => (RANGE_52[(op - 0x52) as usize], F22c),
        0x60..=0x6D => (RANGE_60[(op - 0x60) as usize], F21c),
        0x6E..=0x72 => (RANGE_6E[(op - 0x6E) as usize], F35c),
        0x74..=0x78 => (RANGE_74[(op - 0x74) as usize], F3rc),
        0x7B..=0x8F => (RANGE_7B[(op - 0x7B) as usize], F12x),
        0x90..=0xAF => (RANGE_90[(op - 0x90) as usize], F23x),
        0xB0..=0xCF => (RANGE_B0[(op - 0xB0) as usize], F12x),
        0xD0..=0xD7 => (RANGE_D0[(op - 0xD0) as usize], F22s),
        0xD8..=0xE2 => (RANGE_D8[(op - 0xD8) as usize], F22b),
        0xFA => ("invoke-polymorphic", F45cc),
        0xFB => ("invoke-polymorphic/range", F4rcc),
        0xFC => ("invoke-custom", F35c),
        0xFD => ("invoke-custom/range", F3rc),
        0xFE => ("const-method-handle", F21c),
        0xFF => ("const-method-type", F21c),
        _ => return None,
    };
    Some(info)
}

/// Reverse lookup: mnemonic -> opcode byte.
pub fn opcode_by_mnemonic(mnemonic: &str) -> Option<u8> {
    (0u16..=0xFF).find_map(|op| {
        let op = op as u8;
        match opcode_info(op) {
            Some((name, _)) if name == mnemonic => Some(op),
            _ => None,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_covers_used_opcodes_and_gaps_are_none() {
        assert_eq!(opcode_info(0x00).unwrap().0, "nop");
        assert_eq!(opcode_info(0x6E).unwrap(), ("invoke-virtual", Format::F35c));
        assert_eq!(opcode_info(0xFF).unwrap().0, "const-method-type");
        assert_eq!(opcode_info(0x28).unwrap().1.width(), 1);
        assert_eq!(opcode_info(0x18).unwrap().1.width(), 5);
        assert_eq!(opcode_info(0xFA).unwrap().1.width(), 4);
        for gap in [0x3E, 0x3F, 0x43, 0x73, 0x79, 0x7A, 0xE3, 0xF0, 0xF9] {
            assert!(opcode_info(gap).is_none(), "opcode {gap:#x} must be unused");
        }
    }

    #[test]
    fn mnemonic_roundtrip() {
        for op in [0x01u8, 0x2B, 0x74, 0xB0, 0xD1, 0xD9, 0xFE] {
            let (name, _) = opcode_info(op).unwrap();
            assert_eq!(opcode_by_mnemonic(name), Some(op), "{name}");
        }
        assert_eq!(opcode_by_mnemonic("definitely-not-an-opcode"), None);
        // rsub-int/lit16 is spelled without the suffix in smali
        assert_eq!(opcode_by_mnemonic("rsub-int"), Some(0xD1));
    }
}
