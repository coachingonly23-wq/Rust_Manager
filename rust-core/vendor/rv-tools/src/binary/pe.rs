use crate::core::reader::Reader;
use crate::error::{Result, RvError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeSection {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub characteristics: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PeFile {
    pub machine: u16,
    pub number_of_sections: u16,
    pub timestamp: u32,
    pub characteristics: u16,
    pub is_64: bool,
    pub entry_point_rva: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    /// (rva, size) pairs.
    pub data_directories: Vec<(u32, u32)>,
    pub sections: Vec<PeSection>,
}

impl PeFile {
    pub fn parse(data: &[u8]) -> Result<Self> {
        let r = Reader::new(data);
        if data.len() < 64 || &data[0..2] != b"MZ" {
            return Err(RvError::invalid_data("not a PE file (bad MZ header)"));
        }
        let e_lfanew = r.u32_le_at(0x3C)? as usize;
        if data.get(e_lfanew..e_lfanew + 4) != Some(b"PE\0\0") {
            return Err(RvError::invalid_data(format!(
                "PE signature not found at e_lfanew=0x{e_lfanew:x}"
            )));
        }
        let coff = e_lfanew + 4;
        if coff + 20 > data.len() {
            return Err(RvError::truncated(coff, 20, data.len(), "COFF header"));
        }
        let machine = r.u16_le_at(coff)?;
        let nsections = r.u16_le_at(coff + 2)?;
        let timestamp = r.u32_le_at(coff + 4)?;
        let opt_size = r.u16_le_at(coff + 16)? as usize;
        let characteristics = r.u16_le_at(coff + 18)?;
        let opt = coff + 20;
        if opt_size > 0 && opt + opt_size > data.len() {
            return Err(RvError::truncated(
                opt,
                opt_size,
                data.len(),
                "optional header",
            ));
        }
        let (
            is_64,
            entry_point_rva,
            image_base,
            section_alignment,
            file_alignment,
            size_of_image,
            size_of_headers,
            subsystem,
            dll_characteristics,
            data_directories,
        ) = if opt_size >= 2 {
            let magic = r.u16_le_at(opt)?;
            let is64 = match magic {
                0x20B => true,
                0x10B => false,
                other => {
                    return Err(RvError::invalid_data(format!(
                        "PE optional header magic 0x{other:03x} is not PE32/PE32+"
                    )))
                }
            };
            if opt_size < if is64 { 112 } else { 96 } {
                return Err(RvError::invalid_data(format!(
                    "PE optional header too small ({opt_size} bytes)"
                )));
            }
            let entry = r.u32_le_at(opt + 16)?;
            let (image_base, num_rva_off, dirs_off) = if is64 {
                (r.u64_le_at(opt + 24)?, opt + 108, opt + 112)
            } else {
                (r.u32_le_at(opt + 28)? as u64, opt + 92, opt + 96)
            };
            let sect_align = r.u32_le_at(opt + 32)?;
            let file_align = r.u32_le_at(opt + 36)?;
            let size_image = r.u32_le_at(opt + 56)?;
            let size_headers = r.u32_le_at(opt + 60)?;
            let subsystem_v = r.u16_le_at(opt + 68)?;
            let dll_chars = r.u16_le_at(opt + 70)?;
            let num_rva = r.u32_le_at(num_rva_off)? as usize;
            let max_dirs = (opt_size + opt - dirs_off) / 8;
            let ndir = num_rva.min(max_dirs);
            let mut dirs = Vec::with_capacity(ndir.min(64));
            for i in 0..ndir {
                let doff = dirs_off + i * 8;
                dirs.push((r.u32_le_at(doff)?, r.u32_le_at(doff + 4)?));
            }
            (
                is64,
                entry,
                image_base,
                sect_align,
                file_align,
                size_image,
                size_headers,
                subsystem_v,
                dll_chars,
                dirs,
            )
        } else {
            (false, 0, 0, 0, 0, 0, 0, 0, 0, Vec::new())
        };
        let sections_off = opt + opt_size;
        let sections_bytes = (nsections as usize)
            .checked_mul(40)
            .ok_or_else(|| RvError::invalid_data("section table overflow"))?;
        if sections_off + sections_bytes > data.len() {
            return Err(RvError::truncated(
                sections_off,
                sections_bytes,
                data.len(),
                "section headers",
            ));
        }
        let mut sections = Vec::with_capacity(nsections as usize);
        for i in 0..nsections as usize {
            let base = sections_off + i * 40;
            let mut name_bytes = [0u8; 8];
            name_bytes.copy_from_slice(&data[base..base + 8]);
            let nul = name_bytes.iter().position(|b| *b == 0).unwrap_or(8);
            let name = String::from_utf8_lossy(&name_bytes[..nul]).into_owned();
            sections.push(PeSection {
                name,
                virtual_size: r.u32_le_at(base + 8)?,
                virtual_address: r.u32_le_at(base + 12)?,
                size_of_raw_data: r.u32_le_at(base + 16)?,
                pointer_to_raw_data: r.u32_le_at(base + 20)?,
                characteristics: r.u32_le_at(base + 36)?,
            });
        }
        Ok(PeFile {
            machine,
            number_of_sections: nsections,
            timestamp,
            characteristics,
            is_64,
            entry_point_rva,
            image_base,
            section_alignment,
            file_alignment,
            size_of_image,
            size_of_headers,
            subsystem,
            dll_characteristics,
            data_directories,
            sections,
        })
    }

    pub fn section_by_name(&self, name: &str) -> Option<&PeSection> {
        self.sections.iter().find(|s| s.name == name)
    }

    /// Translate an RVA to a file offset, if it lies in the image.
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        if rva < self.size_of_headers {
            return Some(rva as usize);
        }
        for s in &self.sections {
            let span = s.virtual_size.max(s.size_of_raw_data);
            if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span) {
                return Some((s.pointer_to_raw_data + (rva - s.virtual_address)) as usize);
            }
        }
        None
    }

    pub fn machine_name(&self) -> String {
        match self.machine {
            0x14C => "I386".to_string(),
            0x8664 => "AMD64".to_string(),
            0x1C0 => "ARM".to_string(),
            0xAA64 => "ARM64".to_string(),
            0x200 => "IA64".to_string(),
            n => format!("0x{n:x}"),
        }
    }

    pub fn summary(&self) -> String {
        format!(
            "PE{} ({}): {} sections, entry RVA 0x{:x}, image base 0x{:x}, subsystem {}",
            if self.is_64 { "32+" } else { "32" },
            self.machine_name(),
            self.sections.len(),
            self.entry_point_rva,
            self.image_base,
            self.subsystem
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::writer::Writer;

    fn minimal_pe() -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(b"MZ");
        w.repeat(0, 0x3A);
        w.u32_le(0x80); // e_lfanew at 0x3C (w.len() == 0x3C here)
        w.repeat(0, 0x80 - w.len());
        w.bytes(b"PE\0\0");
        w.u16_le(0x8664); // machine AMD64
        w.u16_le(1); // sections
        w.u32_le(0x5E2A_5A00); // timestamp
        w.u32_le(0);
        w.u32_le(0);
        w.u16_le(240); // opt header size (PE32+)
        w.u16_le(0x0022);
        // optional header PE32+ (240 bytes)
        let opt_start = w.len();
        w.u16_le(0x20B);
        w.repeat(0, 14);
        w.u32_le(0x1000); // entry point RVA at +16
        w.repeat(0, 4); // base of code at +20
        w.u64_le(0x14_0000_0000); // image base at +24
        w.u32_le(0x1000); // section alignment +32
        w.u32_le(0x200); // file alignment +36
        w.repeat(0, 16);
        w.u32_le(0x3000); // size of image +56
        w.u32_le(0x200); // size of headers +60
        w.repeat(0, 4); // checksum +64
        w.u16_le(3); // subsystem console at +68
        w.u16_le(0x8160); // dll characteristics +70
        w.repeat(0, 36);
        w.u32_le(16); // number of rva at +108
        for _ in 0..16 {
            w.u32_le(0);
            w.u32_le(0);
        }
        assert_eq!(w.len() - opt_start, 240);
        // section header .text
        w.bytes(b".text\0\0\0");
        w.u32_le(0x150); // virtual size
        w.u32_le(0x1000); // virtual address
        w.u32_le(0x200); // raw size
        w.u32_le(0x200); // raw ptr
        w.repeat(0, 16);
        w.u32_le(0x6000_0020); // characteristics
        w.repeat(0, 0x200);
        w.into_vec()
    }

    #[test]
    fn parse_minimal_pe64() {
        let pe = PeFile::parse(&minimal_pe()).unwrap();
        assert!(pe.is_64);
        assert_eq!(pe.machine_name(), "AMD64");
        assert_eq!(pe.entry_point_rva, 0x1000);
        assert_eq!(pe.image_base, 0x14_0000_0000);
        assert_eq!(pe.sections.len(), 1);
        assert_eq!(pe.sections[0].name, ".text");
        assert_eq!(pe.rva_to_offset(0x1010), Some(0x210));
        assert_eq!(pe.rva_to_offset(0x10), Some(0x10));
        assert_eq!(pe.rva_to_offset(0x99999), None);
        assert_eq!(pe.data_directories.len(), 16);
    }

    #[test]
    fn malformed_pe_errors() {
        assert!(PeFile::parse(b"").is_err());
        assert!(PeFile::parse(b"MZ").is_err());
        let good = minimal_pe();
        for cut in 0..good.len() {
            let _ = PeFile::parse(&good[..cut]);
        }
        let mut bad = good.clone();
        bad[0x80] = b'X';
        assert!(PeFile::parse(&bad).is_err());
    }
}
