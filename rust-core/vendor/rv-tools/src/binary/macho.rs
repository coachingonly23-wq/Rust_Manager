use crate::core::reader::Reader;
use crate::error::{Result, RvError};

pub const LC_SEGMENT: u32 = 0x1;
pub const LC_SEGMENT_64: u32 = 0x19;
pub const LC_UUID: u32 = 0x1B;
pub const LC_LOAD_DYLIB: u32 = 0xC;
pub const LC_ID_DYLIB: u32 = 0xD;
pub const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;

#[derive(Debug, Clone, PartialEq)]
pub struct LoadCmd {
    pub cmd: u32,
    pub cmdsize: u32,
    pub offset: usize,
    /// Raw command bytes.
    pub bytes: Vec<u8>,
}

impl LoadCmd {
    fn u32_at(&self, off: usize, be: bool) -> u32 {
        if off + 4 > self.bytes.len() {
            return 0;
        }
        let b = &self.bytes[off..off + 4];
        if be {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        }
    }
    fn u64_at(&self, off: usize, be: bool) -> u64 {
        if off + 8 > self.bytes.len() {
            return 0;
        }
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.bytes[off..off + 8]);
        if be {
            u64::from_be_bytes(b)
        } else {
            u64::from_le_bytes(b)
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MachSection {
    pub sectname: String,
    pub segname: String,
    pub addr: u64,
    pub size: u64,
    pub offset: u32,
    pub flags: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MachSegment {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub maxprot: u32,
    pub initprot: u32,
    pub sections: Vec<MachSection>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MachOFile {
    pub is_64: bool,
    pub little_endian: bool,
    pub cpu_type: u32,
    pub cpu_subtype: u32,
    pub file_type: u32,
    pub flags: u32,
    pub commands: Vec<LoadCmd>,
}

fn fixed_name(bytes: &[u8]) -> String {
    let nul = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..nul]).into_owned()
}

impl MachOFile {
    /// Parse a thin Mach-O binary. Fat (universal) binaries are
    /// rejected here; use `parse_fat` to list their slices and parse
    /// a slice with this function at its byte offset.
    pub fn parse(data: &[u8]) -> Result<Self> {
        Self::parse_at(data, 0)
    }

    pub fn parse_at(data: &[u8], base: usize) -> Result<Self> {
        let (is_64, little_endian) = match data.get(base..base + 4) {
            Some([0xCE, 0xFA, 0xED, 0xFE]) => (false, true),
            Some([0xFE, 0xED, 0xFA, 0xCE]) => (false, false),
            Some([0xCF, 0xFA, 0xED, 0xFE]) => (true, true),
            Some([0xFE, 0xED, 0xFA, 0xCF]) => (true, false),
            Some([0xCA, 0xFE, 0xBA, 0xBE]) | Some([0xBE, 0xBA, 0xFE, 0xCA]) => {
                return Err(RvError::unsupported(
                    "fat Mach-O binary: parse a slice with parse_at at the arch offset",
                ))
            }
            _ => {
                return Err(RvError::invalid_data(
                    "not a thin Mach-O binary (bad magic)",
                ))
            }
        };
        let be = !little_endian;
        let r = Reader::new(data);
        let u32_at = |off: usize| -> Result<u32> {
            if be {
                r.u32_be_at(off)
            } else {
                r.u32_le_at(off)
            }
        };
        let header_size = if is_64 { 32 } else { 28 };
        if base + header_size > data.len() {
            return Err(RvError::truncated(
                base,
                header_size,
                data.len(),
                "Mach-O header",
            ));
        }
        let cpu_type = u32_at(base + 4)?;
        let cpu_subtype = u32_at(base + 8)?;
        let file_type = u32_at(base + 12)?;
        let ncmds = u32_at(base + 16)? as usize;
        let sizeofcmds = u32_at(base + 20)? as usize;
        let flags = u32_at(base + 24)?;
        let cmds_start = base + header_size;
        let cmds_end = cmds_start
            .checked_add(sizeofcmds)
            .ok_or_else(|| RvError::invalid_data("Mach-O commands overflow"))?;
        if cmds_end > data.len() {
            return Err(RvError::truncated(
                cmds_start,
                sizeofcmds,
                data.len(),
                "Mach-O load commands",
            ));
        }
        let mut commands = Vec::with_capacity(ncmds.min(4096));
        let mut pos = cmds_start;
        for _ in 0..ncmds {
            if pos + 8 > cmds_end {
                return Err(RvError::truncated(pos, 8, cmds_end, "Mach-O load command"));
            }
            let cmd = u32_at(pos)?;
            let cmdsize = u32_at(pos + 4)? as usize;
            if cmdsize < 8 || pos + cmdsize > cmds_end {
                return Err(RvError::invalid_data(format!(
                    "Mach-O load command 0x{cmd:x} at {pos} has invalid size {cmdsize}"
                )));
            }
            commands.push(LoadCmd {
                cmd,
                cmdsize: cmdsize as u32,
                offset: pos,
                bytes: data[pos..pos + cmdsize].to_vec(),
            });
            pos += cmdsize;
        }
        Ok(MachOFile {
            is_64,
            little_endian,
            cpu_type,
            cpu_subtype,
            file_type,
            flags,
            commands,
        })
    }

    pub fn segments(&self) -> Vec<MachSegment> {
        let be = !self.little_endian;
        let mut out = Vec::new();
        for cmd in &self.commands {
            if cmd.cmd != LC_SEGMENT && cmd.cmd != LC_SEGMENT_64 {
                continue;
            }
            let is64 = cmd.cmd == LC_SEGMENT_64;
            let name = fixed_name(&cmd.bytes[8..24.min(cmd.bytes.len())]);
            let (
                mut vmaddr,
                mut vmsize,
                mut fileoff,
                mut filesize,
                mut maxprot,
                mut initprot,
                nsects,
            );
            if is64 {
                vmaddr = cmd.u64_at(24, be);
                vmsize = cmd.u64_at(32, be);
                fileoff = cmd.u64_at(40, be);
                filesize = cmd.u64_at(48, be);
                maxprot = cmd.u32_at(56, be);
                initprot = cmd.u32_at(60, be);
                nsects = cmd.u32_at(64, be) as usize;
            } else {
                vmaddr = cmd.u32_at(24, be) as u64;
                vmsize = cmd.u32_at(28, be) as u64;
                fileoff = cmd.u32_at(32, be) as u64;
                filesize = cmd.u32_at(36, be) as u64;
                maxprot = cmd.u32_at(40, be);
                initprot = cmd.u32_at(44, be);
                nsects = cmd.u32_at(48, be) as usize;
            }
            let _ = (
                &mut vmaddr,
                &mut vmsize,
                &mut fileoff,
                &mut filesize,
                &mut maxprot,
                &mut initprot,
            );
            let sect_size = if is64 { 80 } else { 68 };
            let sect_base = if is64 { 72 } else { 56 };
            let mut sections = Vec::new();
            for i in 0..nsects {
                let off = sect_base + i * sect_size;
                if off + sect_size > cmd.bytes.len() {
                    break;
                }
                let sectname = fixed_name(&cmd.bytes[off..off + 16]);
                let segname = fixed_name(&cmd.bytes[off + 16..off + 32]);
                let (addr, size, offset_u32, flags_u32) = if is64 {
                    (
                        cmd.u64_at(off + 32, be),
                        cmd.u64_at(off + 40, be),
                        cmd.u32_at(off + 48, be),
                        cmd.u32_at(off + 64, be),
                    )
                } else {
                    (
                        cmd.u32_at(off + 32, be) as u64,
                        cmd.u32_at(off + 36, be) as u64,
                        cmd.u32_at(off + 40, be),
                        cmd.u32_at(off + 56, be),
                    )
                };
                sections.push(MachSection {
                    sectname,
                    segname,
                    addr,
                    size,
                    offset: offset_u32,
                    flags: flags_u32,
                });
            }
            out.push(MachSegment {
                name,
                vmaddr,
                vmsize,
                fileoff,
                filesize,
                maxprot,
                initprot,
                sections,
            });
        }
        out
    }

    pub fn dylibs(&self) -> Vec<String> {
        let mut out = Vec::new();
        for cmd in &self.commands {
            if cmd.cmd == LC_LOAD_DYLIB || cmd.cmd == LC_ID_DYLIB || cmd.cmd == LC_LOAD_WEAK_DYLIB {
                let be = !self.little_endian;
                let name_off = cmd.u32_at(8, be) as usize;
                if name_off < cmd.bytes.len() {
                    let raw = &cmd.bytes[name_off..];
                    let nul = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
                    out.push(String::from_utf8_lossy(&raw[..nul]).into_owned());
                }
            }
        }
        out
    }

    pub fn uuid(&self) -> Option<[u8; 16]> {
        for cmd in &self.commands {
            if cmd.cmd == LC_UUID && cmd.bytes.len() >= 24 {
                let mut u = [0u8; 16];
                u.copy_from_slice(&cmd.bytes[8..24]);
                return Some(u);
            }
        }
        None
    }

    pub fn summary(&self) -> String {
        format!(
            "Mach-O {} ({}-bit, {}-endian): cpu=0x{:x} type={} {} load commands, {} segments",
            if self.is_64 { "64" } else { "32" },
            if self.is_64 { 64 } else { 32 },
            if self.little_endian { "little" } else { "big" },
            self.cpu_type,
            self.file_type,
            self.commands.len(),
            self.segments().len()
        )
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct FatArch {
    pub cpu_type: u32,
    pub cpu_subtype: u32,
    pub offset: usize,
    pub size: usize,
    pub align: u32,
}

/// List slices of a fat (universal) Mach-O binary.
pub fn parse_fat(data: &[u8]) -> Result<Vec<FatArch>> {
    let magic = data
        .get(0..4)
        .ok_or_else(|| RvError::invalid_data("input too small for a fat Mach-O header"))?;
    let (be, is64_fat) = match magic {
        [0xCA, 0xFE, 0xBA, 0xBE] => (true, false),
        [0xBE, 0xBA, 0xFE, 0xCA] => (false, false),
        [0xCA, 0xFE, 0xBA, 0xBF] => (true, true),
        [0xBF, 0xBA, 0xFE, 0xCA] => (false, true),
        _ => return Err(RvError::invalid_data("not a fat Mach-O binary")),
    };
    let r = Reader::new(data);
    let u32_at = |off: usize| -> Result<u32> {
        if be {
            r.u32_be_at(off)
        } else {
            r.u32_le_at(off)
        }
    };
    let u64_at = |off: usize| -> Result<u64> {
        if be {
            r.u64_be_at(off)
        } else {
            r.u64_le_at(off)
        }
    };
    let nfat = u32_at(4)? as usize;
    if nfat > 256 {
        return Err(RvError::invalid_data(format!(
            "fat arch count {nfat} implausible"
        )));
    }
    let mut out = Vec::new();
    for i in 0..nfat {
        if is64_fat {
            let base = 8 + i * 32;
            let a = FatArch {
                cpu_type: u32_at(base)?,
                cpu_subtype: u32_at(base + 4)?,
                offset: u64_at(base + 8)? as usize,
                size: u64_at(base + 16)? as usize,
                align: u32_at(base + 24)?,
            };
            if a.offset + a.size > data.len() {
                return Err(RvError::truncated(
                    a.offset,
                    a.size,
                    data.len(),
                    "fat arch slice",
                ));
            }
            out.push(a);
        } else {
            let base = 8 + i * 20;
            let a = FatArch {
                cpu_type: u32_at(base)?,
                cpu_subtype: u32_at(base + 4)?,
                offset: u32_at(base + 8)? as usize,
                size: u32_at(base + 12)? as usize,
                align: u32_at(base + 16)?,
            };
            if a.offset + a.size > data.len() {
                return Err(RvError::truncated(
                    a.offset,
                    a.size,
                    data.len(),
                    "fat arch slice",
                ));
            }
            out.push(a);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::writer::Writer;

    fn minimal_macho64() -> Vec<u8> {
        let mut w = Writer::new();
        // header 32 bytes
        w.bytes(&[0xCF, 0xFA, 0xED, 0xFE]);
        w.u32_le(0x0100_000C);
        w.u32_le(0);
        w.u32_le(2); // MH_EXECUTE
                     // commands: segment64 (72 + 1 section 80 = 152), uuid 24, load_dylib 56
        let seg_size = 72 + 80;
        let total_cmds = seg_size + 24 + 56;
        w.u32_le(3);
        w.u32_le(total_cmds as u32);
        w.u32_le(0);
        w.u32_le(0); // reserved
                     // LC_SEGMENT_64 __TEXT with one section __text
        w.u32_le(0x19);
        w.u32_le(seg_size as u32);
        w.bytes(b"__TEXT\0\0\0\0\0\0\0\0\0\0");
        w.u64_le(0x100000000);
        w.u64_le(0x4000);
        w.u64_le(0);
        w.u64_le(0x4000);
        w.u32_le(7);
        w.u32_le(5);
        w.u32_le(1);
        w.u32_le(0);
        // section
        w.bytes(b"__text\0\0\0\0\0\0\0\0\0\0");
        w.bytes(b"__TEXT\0\0\0\0\0\0\0\0\0\0");
        w.u64_le(0x100000F50);
        w.u64_le(0x123);
        w.u32_le(0xF50);
        w.u32_le(4);
        w.u32_le(0);
        w.u32_le(0);
        w.u32_le(0x80000400);
        w.u32_le(0);
        w.u32_le(0);
        w.u32_le(0);
        // LC_UUID
        w.u32_le(0x1B);
        w.u32_le(24);
        w.bytes(&[0xAAu8; 16]);
        // LC_LOAD_DYLIB /usr/lib/libSystem.B.dylib
        let name = b"/usr/lib/libSystem.B.dylib\0";
        let mut cmdlen = 24usize;
        while (cmdlen - 8) < 16 + name.len() {
            cmdlen += 8;
        }
        w.u32_le(0xC);
        w.u32_le(cmdlen as u32);
        w.u32_le(24); // name offset
        w.u32_le(2);
        w.u32_le(0);
        w.u32_le(0);
        w.bytes(name);
        w.repeat(0, cmdlen - 24 - name.len());
        w.into_vec()
    }

    #[test]
    fn parse_minimal_macho64() {
        let f = MachOFile::parse(&minimal_macho64()).unwrap();
        assert!(f.is_64 && f.little_endian);
        assert_eq!(f.cpu_type, 0x0100_000C);
        assert_eq!(f.commands.len(), 3);
        let segs = f.segments();
        assert_eq!(segs.len(), 1);
        assert_eq!(segs[0].name, "__TEXT");
        assert_eq!(segs[0].sections.len(), 1);
        assert_eq!(segs[0].sections[0].sectname, "__text");
        assert_eq!(f.dylibs(), vec!["/usr/lib/libSystem.B.dylib".to_string()]);
        assert_eq!(f.uuid().unwrap(), [0xAAu8; 16]);
    }

    #[test]
    fn fat_listing_and_thin_rejection() {
        let mut w = Writer::new();
        w.bytes(&[0xCA, 0xFE, 0xBA, 0xBE]);
        w.u32_be(1);
        w.u32_be(0x0100_000C);
        w.u32_be(0);
        w.u32_be(28);
        w.u32_be(32);
        w.u32_be(0);
        w.repeat(0, 32);
        let data = w.into_vec();
        let arches = parse_fat(&data).unwrap();
        assert_eq!(arches.len(), 1);
        assert_eq!(arches[0].offset, 28);
        assert!(MachOFile::parse(&data).is_err());
    }

    #[test]
    fn malformed_macho_errors() {
        assert!(MachOFile::parse(b"").is_err());
        assert!(MachOFile::parse(b"\xCF\xFA").is_err());
        let good = minimal_macho64();
        for cut in 0..good.len() {
            let _ = MachOFile::parse(&good[..cut]);
        }
        let mut bad = good.clone();
        bad[16] = 0xFF; // ncmds huge
        assert!(MachOFile::parse(&bad).is_err());
    }
}
