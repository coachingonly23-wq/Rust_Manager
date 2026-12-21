use crate::core::reader::Reader;
use crate::error::{Result, RvError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfClass {
    Bits32,
    Bits64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfData {
    LittleEndian,
    BigEndian,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfProgramHeader {
    pub typ: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub paddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub flags: u32,
    pub align: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfSection {
    pub name: String,
    pub sh_type: u32,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub info: u32,
    pub align: u64,
    pub entsize: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfSymbol {
    pub name: String,
    pub value: u64,
    pub size: u64,
    pub info: u8,
    pub other: u8,
    pub shndx: u16,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ElfFile {
    pub class: ElfClass,
    pub data: ElfData,
    pub version: u8,
    pub osabi: u8,
    pub entry_point: u64,
    pub program_headers: Vec<ElfProgramHeader>,
    pub sections: Vec<ElfSection>,
    symbols: Vec<ElfSymbol>,
}

struct Cursor<'a> {
    r: Reader<'a>,
    be: bool,
}

impl<'a> Cursor<'a> {
    fn u16(&mut self, off: usize) -> Result<u16> {
        if self.be {
            self.r.u16_be_at(off)
        } else {
            self.r.u16_le_at(off)
        }
    }
    fn u32(&mut self, off: usize) -> Result<u32> {
        if self.be {
            self.r.u32_be_at(off)
        } else {
            self.r.u32_le_at(off)
        }
    }
    fn u64(&mut self, off: usize) -> Result<u64> {
        if self.be {
            self.r.u64_be_at(off)
        } else {
            self.r.u64_le_at(off)
        }
    }
    fn word(&mut self, off: usize, is64: bool) -> Result<u64> {
        if is64 {
            self.u64(off)
        } else {
            Ok(self.u32(off)? as u64)
        }
    }
}

fn check_table(len: usize, off: usize, count: usize, entsize: usize, what: &str) -> Result<()> {
    if count == 0 {
        return Ok(());
    }
    if off == 0 || entsize == 0 {
        return Err(RvError::invalid_data(format!(
            "ELF {what} table has offset {off} / entsize {entsize} with count {count}"
        )));
    }
    let bytes = count
        .checked_mul(entsize)
        .ok_or_else(|| RvError::invalid_data(format!("ELF {what} size overflow")))?;
    let end = off
        .checked_add(bytes)
        .ok_or_else(|| RvError::invalid_data(format!("ELF {what} offset overflow")))?;
    if end > len {
        return Err(RvError::truncated(off, bytes, len, what));
    }
    Ok(())
}

fn cstr_at(data: &[u8], base: usize, off: usize) -> Result<String> {
    let start = base
        .checked_add(off)
        .ok_or_else(|| RvError::invalid_data("string table offset overflow"))?;
    if start >= data.len() {
        return Err(RvError::truncated(start, 1, data.len(), "ELF string table"));
    }
    let mut end = start;
    while end < data.len() && data[end] != 0 {
        end += 1;
    }
    if end >= data.len() {
        return Err(RvError::truncated(
            start,
            1,
            data.len(),
            "unterminated ELF string",
        ));
    }
    Ok(String::from_utf8_lossy(&data[start..end]).into_owned())
}

impl ElfFile {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 16 || &data[0..4] != b"\x7fELF" {
            return Err(RvError::invalid_data("not an ELF file (bad magic)"));
        }
        let class = match data[4] {
            1 => ElfClass::Bits32,
            2 => ElfClass::Bits64,
            other => {
                return Err(RvError::invalid_data(format!(
                    "ELF EI_CLASS {other} is not 1 (32-bit) or 2 (64-bit)"
                )))
            }
        };
        let encoding = match data[5] {
            1 => ElfData::LittleEndian,
            2 => ElfData::BigEndian,
            other => {
                return Err(RvError::invalid_data(format!(
                    "ELF EI_DATA {other} is not 1 (LE) or 2 (BE)"
                )))
            }
        };
        let is64 = class == ElfClass::Bits64;
        let be = encoding == ElfData::BigEndian;
        let ehsize_min = if is64 { 64 } else { 52 };
        if data.len() < ehsize_min {
            return Err(RvError::truncated(0, ehsize_min, data.len(), "ELF header"));
        }
        let mut cur = Cursor {
            r: Reader::new(data),
            be,
        };
        let version = data[6];
        let osabi = data[7];
        let (
            entry_point,
            phoff,
            shoff,
            _flags,
            _ehsize,
            phentsize,
            phnum_raw,
            shentsize,
            shnum_raw,
            shstrndx_raw,
        );
        if is64 {
            entry_point = cur.u64(24)?;
            phoff = cur.u64(32)? as usize;
            shoff = cur.u64(40)? as usize;
            _flags = cur.u32(48)?;
            _ehsize = cur.u16(52)?;
            phentsize = cur.u16(54)? as usize;
            phnum_raw = cur.u16(56)? as usize;
            shentsize = cur.u16(58)? as usize;
            shnum_raw = cur.u16(60)? as usize;
            shstrndx_raw = cur.u16(62)? as usize;
        } else {
            entry_point = cur.u32(24)? as u64;
            phoff = cur.u32(28)? as usize;
            shoff = cur.u32(32)? as usize;
            _flags = cur.u32(36)?;
            _ehsize = cur.u16(40)?;
            phentsize = cur.u16(42)? as usize;
            phnum_raw = cur.u16(44)? as usize;
            shentsize = cur.u16(46)? as usize;
            shnum_raw = cur.u16(48)? as usize;
            shstrndx_raw = cur.u16(50)? as usize;
        }
        let expected_ph = if is64 { 56 } else { 32 };
        let expected_sh = if is64 { 64 } else { 40 };
        if phnum_raw > 0 && phentsize < expected_ph {
            return Err(RvError::invalid_data(format!(
                "ELF program header entry size {phentsize} < {expected_ph}"
            )));
        }
        if shnum_raw > 0 && shentsize < expected_sh {
            return Err(RvError::invalid_data(format!(
                "ELF section header entry size {shentsize} < {expected_sh}"
            )));
        }
        // Extended numbering lives in section header 0.
        let mut ph_count = phnum_raw;
        let mut sh_count = shnum_raw;
        let mut shstrndx = shstrndx_raw;
        if shoff != 0 && (shnum_raw == 0 || phnum_raw == 0xFFFF || shstrndx_raw == 0xFFFF) {
            // parse section 0 fields (sh_size@32/20, sh_link@40/24, sh_info@44/28)
            if shoff + expected_sh <= data.len() {
                let s0_size = cur.word(shoff + if is64 { 32 } else { 20 }, is64)?;
                let s0_link = cur.u32(shoff + if is64 { 40 } else { 24 })?;
                let s0_info = cur.u32(shoff + if is64 { 44 } else { 28 })?;
                if shnum_raw == 0 {
                    sh_count = s0_size as usize;
                }
                if phnum_raw == 0xFFFF {
                    ph_count = s0_info as usize;
                }
                if shstrndx_raw == 0xFFFF {
                    shstrndx = s0_link as usize;
                }
            }
        }
        if ph_count > 0 {
            check_table(data.len(), phoff, ph_count, phentsize, "program headers")?;
        }
        if sh_count > 0 {
            check_table(data.len(), shoff, sh_count, shentsize, "section headers")?;
        }

        let mut program_headers = Vec::with_capacity(ph_count.min(4096));
        for i in 0..ph_count {
            let base = phoff + i * phentsize;
            let ph = if is64 {
                ElfProgramHeader {
                    typ: cur.u32(base)?,
                    flags: cur.u32(base + 4)?,
                    offset: cur.u64(base + 8)?,
                    vaddr: cur.u64(base + 16)?,
                    paddr: cur.u64(base + 24)?,
                    filesz: cur.u64(base + 32)?,
                    memsz: cur.u64(base + 40)?,
                    align: cur.u64(base + 48)?,
                }
            } else {
                ElfProgramHeader {
                    typ: cur.u32(base)?,
                    offset: cur.u32(base + 4)? as u64,
                    vaddr: cur.u32(base + 8)? as u64,
                    paddr: cur.u32(base + 12)? as u64,
                    filesz: cur.u32(base + 16)? as u64,
                    memsz: cur.u32(base + 20)? as u64,
                    flags: cur.u32(base + 24)?,
                    align: cur.u32(base + 28)? as u64,
                }
            };
            program_headers.push(ph);
        }

        // Sections first with empty names, then resolve via shstrtab.
        let mut raw_sections: Vec<(u32, ElfSection)> = Vec::with_capacity(sh_count.min(4096));
        for i in 0..sh_count {
            let base = shoff + i * shentsize;
            let name_off = cur.u32(base)?;
            let sec = if is64 {
                ElfSection {
                    name: String::new(),
                    sh_type: cur.u32(base + 4)?,
                    flags: cur.u64(base + 8)?,
                    addr: cur.u64(base + 16)?,
                    offset: cur.u64(base + 24)?,
                    size: cur.u64(base + 32)?,
                    link: cur.u32(base + 40)?,
                    info: cur.u32(base + 44)?,
                    align: cur.u64(base + 48)?,
                    entsize: cur.u64(base + 56)?,
                }
            } else {
                ElfSection {
                    name: String::new(),
                    sh_type: cur.u32(base + 4)?,
                    flags: cur.u32(base + 8)? as u64,
                    addr: cur.u32(base + 12)? as u64,
                    offset: cur.u32(base + 16)? as u64,
                    size: cur.u32(base + 20)? as u64,
                    link: cur.u32(base + 24)?,
                    info: cur.u32(base + 28)?,
                    align: cur.u32(base + 32)? as u64,
                    entsize: cur.u32(base + 36)? as u64,
                }
            };
            raw_sections.push((name_off, sec));
        }
        let shstrtab_base: Option<usize> = if shstrndx != 0 && shstrndx < raw_sections.len() {
            Some(raw_sections[shstrndx].1.offset as usize)
        } else {
            None
        };
        let mut sections: Vec<ElfSection> = Vec::with_capacity(raw_sections.len());
        for (name_off, mut sec) in raw_sections {
            if let Some(base) = shstrtab_base {
                if name_off != 0 {
                    sec.name = cstr_at(data, base, name_off as usize).unwrap_or_default();
                }
            }
            sections.push(sec);
        }

        // Symbols from SHT_SYMTAB (2) / SHT_DYNSYM (11) sections.
        let mut symbols: Vec<ElfSymbol> = Vec::new();
        for sec in &sections {
            if sec.sh_type == 2 || sec.sh_type == 11 {
                let strsec = match sections.get(sec.link as usize) {
                    Some(s) => s,
                    None => continue,
                };
                let entsize = if sec.entsize == 0 {
                    if is64 {
                        24
                    } else {
                        16
                    }
                } else {
                    sec.entsize as usize
                };
                if entsize == 0 || sec.size % (entsize as u64) != 0 {
                    continue;
                }
                let count = (sec.size as usize) / entsize;
                if count > 1_000_000 {
                    continue;
                }
                for i in 0..count {
                    let base = sec.offset as usize + i * entsize;
                    if base + entsize > data.len() {
                        break;
                    }
                    let sym = if is64 {
                        let name_off = cur.u32(base).unwrap_or(0);
                        ElfSymbol {
                            name: if name_off == 0 {
                                String::new()
                            } else {
                                cstr_at(data, strsec.offset as usize, name_off as usize)
                                    .unwrap_or_default()
                            },
                            info: data[base + 4],
                            other: data[base + 5],
                            shndx: cur.u16(base + 6).unwrap_or(0),
                            value: cur.u64(base + 8).unwrap_or(0),
                            size: cur.u64(base + 16).unwrap_or(0),
                        }
                    } else {
                        let name_off = cur.u32(base).unwrap_or(0);
                        ElfSymbol {
                            name: if name_off == 0 {
                                String::new()
                            } else {
                                cstr_at(data, strsec.offset as usize, name_off as usize)
                                    .unwrap_or_default()
                            },
                            value: cur.u32(base + 4).unwrap_or(0) as u64,
                            size: cur.u32(base + 8).unwrap_or(0) as u64,
                            info: data[base + 12],
                            other: data[base + 13],
                            shndx: cur.u16(base + 14).unwrap_or(0),
                        }
                    };
                    symbols.push(sym);
                }
            }
        }

        Ok(ElfFile {
            class,
            data: encoding,
            version,
            osabi,
            entry_point,
            program_headers,
            sections,
            symbols,
        })
    }

    pub fn symbols(&self) -> &[ElfSymbol] {
        &self.symbols
    }

    pub fn section_by_name(&self, name: &str) -> Option<&ElfSection> {
        self.sections.iter().find(|s| s.name == name)
    }

    pub fn summary(&self) -> String {
        format!(
            "ELF {}-bit {}-endian: entry=0x{:x}, {} program headers, {} sections, {} symbols",
            match self.class {
                ElfClass::Bits32 => 32,
                ElfClass::Bits64 => 64,
            },
            match self.data {
                ElfData::LittleEndian => "little",
                ElfData::BigEndian => "big",
            },
            self.entry_point,
            self.program_headers.len(),
            self.sections.len(),
            self.symbols.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::writer::Writer;

    fn minimal_elf64() -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(b"\x7fELF");
        w.u8(2); // 64-bit
        w.u8(1); // LE
        w.u8(1); // version
        w.u8(0); // osabi
        w.bytes(&[0u8; 8]); // abiversion+pad
        w.u16_le(2); // ET_EXEC
        w.u16_le(0xB7); // AARCH64
        w.u32_le(1);
        w.u64_le(0x401000); // entry
        w.u64_le(64); // phoff
        w.u64_le(64 + 56); // shoff
        w.u32_le(0);
        w.u16_le(64);
        w.u16_le(56);
        w.u16_le(1); // phnum
        w.u16_le(64);
        w.u16_le(2); // shnum
        w.u16_le(1); // shstrndx
                     // program header: PT_LOAD
        w.u32_le(1);
        w.u32_le(5);
        w.u64_le(0);
        w.u64_le(0x400000);
        w.u64_le(0x400000);
        w.u64_le(0x200);
        w.u64_le(0x200);
        w.u64_le(0x1000);
        let shstr_off = w.len() as u64 + 2 * 64; // after two section headers
                                                 // section 0: null (all zero) -- Writer at current len
        w.bytes(&[0u8; 64]);
        // section 1: .shstrtab header (name offset 1), type STRTAB(3)
        w.u32_le(1);
        w.u32_le(3);
        w.u64_le(0);
        w.u64_le(0);
        w.u64_le(shstr_off);
        w.u64_le(17);
        w.u32_le(0);
        w.u32_le(0);
        w.u64_le(1);
        w.u64_le(0);
        assert_eq!(w.len() as u64, shstr_off);
        w.bytes(b"\0.shstrtab\0paddingXX");
        w.into_vec()
    }

    #[test]
    fn parse_minimal_elf64() {
        let f = ElfFile::parse(&minimal_elf64()).unwrap();
        assert_eq!(f.class, ElfClass::Bits64);
        assert_eq!(f.entry_point, 0x401000);
        assert_eq!(f.program_headers.len(), 1);
        assert_eq!(f.program_headers[0].typ, 1);
        assert_eq!(f.sections.len(), 2);
        assert_eq!(f.sections[1].name, ".shstrtab");
        assert_eq!(f.section_by_name(".shstrtab").unwrap().sh_type, 3);
    }

    #[test]
    fn malformed_elf_errors() {
        assert!(ElfFile::parse(b"").is_err());
        assert!(ElfFile::parse(b"\x7fELF").is_err());
        let good = minimal_elf64();
        for cut in 0..good.len() - 100 {
            let _ = ElfFile::parse(&good[..cut]);
        }
        // absurd phoff
        let mut bad = good.clone();
        bad[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(ElfFile::parse(&bad).is_err());
        // bad class
        let mut bad2 = good.clone();
        bad2[4] = 9;
        assert!(ElfFile::parse(&bad2).is_err());
    }
}
