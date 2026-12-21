use std::fmt::Write as _;

#[inline]
fn u16_le(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn u32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn u64_le(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

fn cstr(tab: &[u8], off: usize) -> String {
    if off >= tab.len() {
        return String::new();
    }
    let slice = &tab[off..];
    let end = memchr::memchr(0, slice).unwrap_or(slice.len().min(512));
    String::from_utf8_lossy(&slice[..end.min(512)]).into_owned()
}

fn machine_name(m: u16) -> &'static str {
    match m {
        0xB7 => "AArch64",
        0x28 => "ARM",
        0x3E => "x86_64",
        0x03 => "x86",
        0x14 => "PowerPC",
        0x08 => "MIPS",
        0x32 => "IA-64",
        _ => "Unknown",
    }
}

struct SecInfo {
    name: String,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_entsize: u64,
}

/// Computes minimum PT_LOAD `p_align` from an ELF32/ELF64 header+phdr buffer (first <= 64 KiB suffices).
pub fn min_pt_load_align(data: &[u8]) -> Result<Option<u64>, String> {
    if data.len() < 52 || &data[0..4] != b"\x7FELF" {
        return Err("Not a valid ELF binary".to_string());
    }
    if data[5] != 1 {
        return Err("Only little-endian ELF supported".to_string());
    }
    let is64 = data[4] == 2;
    let (e_phoff, e_phentsize, e_phnum) = if is64 {
        if data.len() < 64 {
            return Err("Truncated ELF64 header".to_string());
        }
        (
            u64_le(data, 32).unwrap_or(0) as usize,
            u16_le(data, 54).unwrap_or(0) as usize,
            u16_le(data, 56).unwrap_or(0) as usize,
        )
    } else {
        (
            u32_le(data, 28).unwrap_or(0) as usize,
            u16_le(data, 42).unwrap_or(0) as usize,
            u16_le(data, 44).unwrap_or(0) as usize,
        )
    };
    let mut min_align = u64::MAX;
    let mut load_count = 0usize;
    let ph_step = if is64 { e_phentsize.max(56) } else { e_phentsize.max(32) };
    for i in 0..e_phnum.min(128) {
        let Some(off) = i.checked_mul(ph_step).and_then(|x| e_phoff.checked_add(x)) else { break };
        if off + ph_step > data.len() { break; }
        if u32_le(data, off).unwrap_or(0) == 1 {
            load_count += 1;
            let align = if is64 {
                u64_le(data, off + 48).unwrap_or(0)
            } else {
                u32_le(data, off + 28).unwrap_or(0) as u64
            };
            if align > 0 && align < min_align {
                min_align = align;
            }
        }
    }
    if load_count == 0 || min_align == u64::MAX {
        Ok(None)
    } else {
        Ok(Some(min_align))
    }
}

/// Zero-copy ELF32/ELF64 analyzer over mmap/byte slice.
/// Returns structured report matching NativeElfInspectorDialog sections.
pub fn inspect_elf(data: &[u8], file_name: &str, max_syms: usize, max_strs: usize) -> Result<String, String> {
    if data.len() < 52 || &data[0..4] != b"\x7FELF" {
        return Err("Not a valid ELF binary".to_string());
    }
    if data[5] != 1 {
        return Err("Only little-endian ELF supported".to_string());
    }
    let is64 = data[4] == 2;
    let machine = u16_le(data, 18).ok_or("Truncated ELF header")?;

    let (e_entry, _e_phoff, e_shoff, _e_phentsize, _e_phnum, e_shentsize, e_shnum, e_shstrndx) = if is64 {
        if data.len() < 64 {
            return Err("Truncated ELF64 header".to_string());
        }
        (
            u64_le(data, 24).unwrap_or(0),
            u64_le(data, 32).unwrap_or(0) as usize,
            u64_le(data, 40).unwrap_or(0) as usize,
            u16_le(data, 54).unwrap_or(0) as usize,
            u16_le(data, 56).unwrap_or(0) as usize,
            u16_le(data, 58).unwrap_or(0) as usize,
            u16_le(data, 60).unwrap_or(0) as usize,
            u16_le(data, 62).unwrap_or(0) as usize,
        )
    } else {
        (
            u32_le(data, 24).unwrap_or(0) as u64,
            u32_le(data, 28).unwrap_or(0) as usize,
            u32_le(data, 32).unwrap_or(0) as usize,
            u16_le(data, 42).unwrap_or(0) as usize,
            u16_le(data, 44).unwrap_or(0) as usize,
            u16_le(data, 46).unwrap_or(0) as usize,
            u16_le(data, 48).unwrap_or(0) as usize,
            u16_le(data, 50).unwrap_or(0) as usize,
        )
    };

    // 1. PT_LOAD 16 KB page alignment audit
    let align_str = match min_pt_load_align(data)? {
        None => "No PT_LOAD".to_string(),
        Some(min_align) if min_align >= 16384 => format!("PASS ({min_align} B >= 16 KB)"),
        Some(min_align) => format!("LEGACY ({min_align} B < 16 KB)"),
    };

    // 2. Section headers + shstrtab
    let mut raw_sections = Vec::new();
    let sh_step = if is64 { e_shentsize.max(64) } else { e_shentsize.max(40) };
    if e_shoff > 0 && sh_step > 0 {
        for i in 0..e_shnum.min(512) {
            let Some(off) = i.checked_mul(sh_step).and_then(|x| e_shoff.checked_add(x)) else { break };
            if off + sh_step > data.len() { break; }
            let sh_name = u32_le(data, off).unwrap_or(0) as usize;
            let sh_type = u32_le(data, off + 4).unwrap_or(0);
            let (sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsize) = if is64 {
                (
                    u64_le(data, off + 8).unwrap_or(0),
                    u64_le(data, off + 16).unwrap_or(0),
                    u64_le(data, off + 24).unwrap_or(0),
                    u64_le(data, off + 32).unwrap_or(0),
                    u32_le(data, off + 40).unwrap_or(0),
                    u64_le(data, off + 56).unwrap_or(0),
                )
            } else {
                (
                    u32_le(data, off + 8).unwrap_or(0) as u64,
                    u32_le(data, off + 12).unwrap_or(0) as u64,
                    u32_le(data, off + 16).unwrap_or(0) as u64,
                    u32_le(data, off + 20).unwrap_or(0) as u64,
                    u32_le(data, off + 24).unwrap_or(0),
                    u32_le(data, off + 36).unwrap_or(0) as u64,
                )
            };
            raw_sections.push((sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsize));
        }
    }

    let shstr_slice: &[u8] = raw_sections
        .get(e_shstrndx)
        .and_then(|s| {
            let start = s.4 as usize;
            let end = start.saturating_add(s.5 as usize).min(data.len());
            data.get(start..end)
        })
        .unwrap_or(&[]);

    let sections: Vec<SecInfo> = raw_sections
        .into_iter()
        .map(|s| SecInfo {
            name: cstr(shstr_slice, s.0),
            sh_type: s.1,
            sh_flags: s.2,
            sh_addr: s.3,
            sh_offset: s.4,
            sh_size: s.5,
            sh_link: s.6,
            sh_entsize: s.7,
        })
        .collect();

    let find_sec = |target: &str| sections.iter().find(|s| s.name == target);

    // 3. Dynamic SONAME & DT_NEEDED
    let mut soname = String::new();
    let mut needed = Vec::new();
    if let Some(dyn_sec) = find_sec(".dynamic") {
        let dynstr_slice: &[u8] = find_sec(".dynstr")
            .and_then(|s| data.get(s.sh_offset as usize..(s.sh_offset.saturating_add(s.sh_size) as usize).min(data.len())))
            .unwrap_or(&[]);
        let step = if is64 { 16usize } else { 8usize };
        let start = dyn_sec.sh_offset as usize;
        let end = start.saturating_add(dyn_sec.sh_size as usize).min(data.len());
        let mut pos = start;
        while pos + step <= end {
            let (tag, val) = if is64 {
                (u64_le(data, pos).unwrap_or(0), u64_le(data, pos + 8).unwrap_or(0))
            } else {
                (u32_le(data, pos).unwrap_or(0) as u64, u32_le(data, pos + 4).unwrap_or(0) as u64)
            };
            if tag == 0 { break; }
            if tag == 14 {
                soname = cstr(dynstr_slice, val as usize);
            } else if tag == 1 {
                let n = cstr(dynstr_slice, val as usize);
                if !n.is_empty() { needed.push(n); }
            }
            pos += step;
        }
    }

    // 4. Build ID
    let mut build_id = String::from("N/A");
    if let Some(bid) = find_sec(".note.gnu.build-id") {
        let s = bid.sh_offset as usize;
        let e = s.saturating_add((bid.sh_size as usize).min(128)).min(data.len());
        if let Some(note) = data.get(s..e) {
            if note.len() >= 16 {
                let namesz = u32_le(note, 0).unwrap_or(0) as usize;
                let descsz = u32_le(note, 4).unwrap_or(0) as usize;
                let pad = (namesz + 3) & !3;
                let doff = 12 + pad;
                if doff + descsz <= note.len() && descsz > 0 {
                    build_id.clear();
                    for b in &note[doff..doff + descsz] {
                        let _ = write!(build_id, "{b:02x}");
                    }
                }
            }
        }
    }

    // 5. Symbols (.dynsym then .symtab fallback)
    let mut jni_syms = Vec::new();
    let mut exp_syms = Vec::new();
    let sym_sec = find_sec(".dynsym").or_else(|| find_sec(".symtab"));
    if let Some(tbl) = sym_sec {
        let str_slice: &[u8] = sections
            .get(tbl.sh_link as usize)
            .and_then(|st| data.get(st.sh_offset as usize..(st.sh_offset.saturating_add(st.sh_size) as usize).min(data.len())))
            .unwrap_or(&[]);
        let entsize = tbl.sh_entsize.max(if is64 { 24 } else { 16 }) as usize;
        let count = (tbl.sh_size as usize / entsize).min(100_000);
        let base = tbl.sh_offset as usize;
        for i in 0..count {
            let Some(off) = i.checked_mul(entsize).and_then(|x| base.checked_add(x)) else { break };
            if off + entsize > data.len() { break; }
            let name_off = u32_le(data, off).unwrap_or(0) as usize;
            let (st_info, shndx, st_val) = if is64 {
                (
                    *data.get(off + 4).unwrap_or(&0),
                    u16_le(data, off + 6).unwrap_or(0),
                    u64_le(data, off + 8).unwrap_or(0),
                )
            } else {
                (
                    *data.get(off + 12).unwrap_or(&0),
                    u16_le(data, off + 14).unwrap_or(0),
                    u32_le(data, off + 4).unwrap_or(0) as u64,
                )
            };
            let bind = st_info >> 4;
            let stype = st_info & 0xF;
            let name = cstr(str_slice, name_off);
            if name.is_empty() { continue; }
            if name.starts_with("Java_") && jni_syms.len() < max_syms {
                jni_syms.push(format!("{name} @ 0x{st_val:x}"));
            }
            if shndx != 0 && (bind == 1 || bind == 2) && exp_syms.len() < max_syms {
                let kind = match stype {
                    1 => "OBJECT",
                    2 => "FUNC",
                    10 => "IFUNC",
                    _ => "SYM",
                };
                exp_syms.push(format!("{kind} {name} @ 0x{st_val:x}"));
            }
        }
    }

    // 6. Printable strings from .rodata
    let mut ro_strs = Vec::new();
    if let Some(ro) = find_sec(".rodata") {
        let s = ro.sh_offset as usize;
        let len = (ro.sh_size as usize).min(16 * 1024 * 1024);
        if let Some(slice) = data.get(s..s.saturating_add(len).min(data.len())) {
            let mut cur_start: Option<usize> = None;
            for (idx, &b) in slice.iter().enumerate() {
                if (0x20..0x7F).contains(&b) {
                    if cur_start.is_none() { cur_start = Some(idx); }
                } else {
                    if let Some(st) = cur_start {
                        if idx - st >= 5 {
                            ro_strs.push(format!("0x{:x}: {}", ro.sh_addr + st as u64, String::from_utf8_lossy(&slice[st..idx])));
                            if ro_strs.len() >= max_strs { break; }
                        }
                    }
                    cur_start = None;
                }
            }
        }
    }

    // Format delimited sections with ASCII Unit Separator / markers cleanly for NativeElfInspectorDialog
    let mut out = String::with_capacity(4096);
    let _ = writeln!(out, "HEADER");
    let _ = writeln!(out, "Engine:     Rust mmap zero-copy (libap_fastcore.so)");
    let _ = writeln!(out, "File:       {} ({} B)", file_name, data.len());
    let _ = writeln!(out, "Arch:       {} ({})", machine_name(machine), if is64 { "ELF64" } else { "ELF32" });
    let _ = writeln!(out, "Entry VA:   0x{e_entry:x}");
    let _ = writeln!(out, "16KB Align: {align_str}");
    let _ = writeln!(out, "Build-ID:   {build_id}");
    let _ = writeln!(out, "SONAME:     {}", if soname.is_empty() { "(none)" } else { &soname });
    let _ = writeln!(out, "DT_NEEDED:  {}", if needed.is_empty() { "(none)".to_string() } else { needed.join(", ") });

    out.push_str("\n---JNI---\n");
    for s in &jni_syms { let _ = writeln!(out, "{s}"); }
    out.push_str("\n---EXPORTS---\n");
    for s in &exp_syms { let _ = writeln!(out, "{s}"); }
    out.push_str("\n---SECTIONS---\n");
    for s in &sections {
        if s.name.is_empty() || s.sh_type == 0 { continue; }
        let r = if (s.sh_flags & 2) != 0 { 'R' } else { '-' };
        let w = if (s.sh_flags & 1) != 0 { 'W' } else { '-' };
        let x = if (s.sh_flags & 4) != 0 { 'X' } else { '-' };
        let _ = writeln!(out, "{:<18} {}{}{} off=0x{:x} va=0x{:x} size={}", s.name, r, w, x, s.sh_offset, s.sh_addr, s.sh_size);
    }
    out.push_str("\n---STRINGS---\n");
    for s in &ro_strs { let _ = writeln!(out, "{s}"); }
    Ok(out)
}
