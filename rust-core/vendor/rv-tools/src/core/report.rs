use crate::core::magic::{detect, FileKind};
use crate::core::reader::Reader;

/// Escape a string for inclusion inside a JSON string literal.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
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
    out
}

fn hex_preview(data: &[u8]) -> String {
    let n = data.len().min(16);
    let mut parts: Vec<String> = data[..n].iter().map(|b| format!("{b:02x}")).collect();
    if data.len() > n {
        parts.push("..".to_string());
    }
    parts.join(" ")
}

/// Structured result of `rv analyze`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Analysis {
    pub path: Option<String>,
    pub size: u64,
    pub kind: FileKind,
    pub detail: String,
    /// Ordered (key, value) facts extracted for the detected kind.
    pub facts: Vec<(String, String)>,
    pub zip_entries: Vec<String>,
}

impl Analysis {
    pub fn to_text(&self) -> String {
        let mut s = String::new();
        if let Some(p) = &self.path {
            s.push_str(&format!("file: {p}\n"));
        }
        s.push_str(&format!("size: {} bytes\n", self.size));
        s.push_str(&format!(
            "type: {} ({})\n",
            self.kind.as_str(),
            self.kind.display_name()
        ));
        s.push_str(&format!("mime: {}\n", self.kind.mime_type()));
        s.push_str(&format!("detail: {}\n", self.detail));
        for (k, v) in &self.facts {
            s.push_str(&format!("{k}: {v}\n"));
        }
        if !self.zip_entries.is_empty() {
            s.push_str(&format!("zip entries ({}):\n", self.zip_entries.len()));
            for e in &self.zip_entries {
                s.push_str(&format!("  {e}\n"));
            }
        }
        s
    }

    pub fn to_json(&self) -> String {
        let mut s = String::new();
        s.push_str("{\n");
        let mut fields: Vec<String> = Vec::new();
        if let Some(p) = &self.path {
            fields.push(format!("  \"path\": \"{}\"", json_escape(p)));
        }
        fields.push(format!("  \"size\": {}", self.size));
        fields.push(format!("  \"type\": \"{}\"", self.kind.as_str()));
        fields.push(format!(
            "  \"description\": \"{}\"",
            json_escape(self.kind.display_name())
        ));
        fields.push(format!("  \"mime\": \"{}\"", self.kind.mime_type()));
        fields.push(format!("  \"detail\": \"{}\"", json_escape(&self.detail)));
        let facts: Vec<String> = self
            .facts
            .iter()
            .map(|(k, v)| format!("\"{}\": \"{}\"", json_escape(k), json_escape(v)))
            .collect();
        fields.push(format!("  \"facts\": {{{}}}", facts.join(", ")));
        let entries: Vec<String> = self
            .zip_entries
            .iter()
            .map(|e| format!("\"{}\"", json_escape(e)))
            .collect();
        fields.push(format!("  \"zip_entries\": [{}]", entries.join(", ")));
        s.push_str(&fields.join(",\n"));
        s.push_str("\n}\n");
        s
    }
}

fn dex_facts(data: &[u8], facts: &mut Vec<(String, String)>) {
    let r = Reader::new(data);
    let rd = |off: usize| r.u32_le_at(off).ok();
    if let Some(v) = rd(32) {
        facts.push(("dex.file_size(header)".to_string(), v.to_string()));
    }
    if let Some(v) = rd(36) {
        facts.push(("dex.header_size".to_string(), v.to_string()));
    }
    if data.len() >= 12 {
        let cs: Vec<String> = data[8..12].iter().map(|b| format!("{b:02x}")).collect();
        facts.push(("dex.checksum".to_string(), cs.join("")));
    }
    // string_ids: size at 56, off at 60 ; type_ids 64/68 ; proto 72/76 ;
    // field 80/84 ; method 88/92 ; class 96/100
    let names = [
        ("string_ids", 56usize),
        ("type_ids", 64),
        ("proto_ids", 72),
        ("field_ids", 80),
        ("method_ids", 88),
        ("class_defs", 96),
    ];
    for (label, sz_off) in names {
        if let (Some(sz), Some(off)) = (rd(sz_off), rd(sz_off + 4)) {
            facts.push((format!("dex.{label}.size"), sz.to_string()));
            facts.push((format!("dex.{label}.off"), format!("0x{off:x}")));
        }
    }
}

fn elf_facts(data: &[u8], facts: &mut Vec<(String, String)>) {
    if data.len() > 4 {
        let class = match data[4] {
            1 => "32-bit",
            2 => "64-bit",
            other => return mark(facts, "elf.class(raw)", other),
        };
        let _ = class;
        facts.push(("elf.class".to_string(), class.to_string()));
    }
    if data.len() > 5 {
        let enc = match data[5] {
            1 => "little-endian",
            2 => "big-endian",
            other => {
                mark(facts, "elf.data(raw)", other);
                return;
            }
        };
        facts.push(("elf.data_encoding".to_string(), enc.to_string()));
    }
    let r = Reader::new(data);
    // e_type at 16 (u16), e_machine at 18 (u16) — endianness per EI_DATA,
    // fallback little-endian read below guarded by length.
    if data.len() >= 20 {
        let be = data[5] == 2;
        let ty = if be {
            r.u16_be_at(16).ok()
        } else {
            r.u16_le_at(16).ok()
        };
        let mach = if be {
            r.u16_be_at(18).ok()
        } else {
            r.u16_le_at(18).ok()
        };
        if let Some(v) = ty {
            facts.push(("elf.type".to_string(), elf_type_name(v).to_string()));
        }
        if let Some(v) = mach {
            facts.push(("elf.machine".to_string(), elf_machine_name(v).to_string()));
        }
    }
}

fn mark(facts: &mut Vec<(String, String)>, k: &str, v: u8) {
    facts.push((k.to_string(), v.to_string()));
}

fn elf_type_name(v: u16) -> String {
    match v {
        0 => "ET_NONE".to_string(),
        1 => "ET_REL".to_string(),
        2 => "ET_EXEC".to_string(),
        3 => "ET_DYN (shared object / PIE)".to_string(),
        4 => "ET_CORE".to_string(),
        n => format!("ET_{{0x{n:x}}}"),
    }
}

fn elf_machine_name(v: u16) -> String {
    match v {
        0x28 => "EM_ARM".to_string(),
        0xB7 => "EM_AARCH64".to_string(),
        0x03 => "EM_386".to_string(),
        0x3E => "EM_X86_64".to_string(),
        n => format!("0x{n:x}"),
    }
}

fn pe_facts(data: &[u8], facts: &mut Vec<(String, String)>) {
    let r = Reader::new(data);
    if let Ok(off) = r.u32_le_at(0x3C) {
        facts.push(("pe.e_lfanew".to_string(), format!("0x{off:x}")));
        let coff = off as usize + 4;
        if let Ok(machine) = r.u16_le_at(coff) {
            facts.push(("pe.machine".to_string(), pe_machine_name(machine)));
        }
        if let Ok(nsec) = r.u16_le_at(coff + 2) {
            facts.push(("pe.number_of_sections".to_string(), nsec.to_string()));
        }
        if let Ok(opt_size) = r.u16_le_at(coff + 16) {
            facts.push(("pe.optional_header_size".to_string(), opt_size.to_string()));
            let opt = coff + 20;
            if opt_size >= 2 {
                if let Ok(magic) = r.u16_le_at(opt) {
                    let name = match magic {
                        0x10B => "PE32",
                        0x20B => "PE32+ (64-bit)",
                        _ => "unknown",
                    };
                    facts.push(("pe.optional_header_magic".to_string(), name.to_string()));
                }
            }
        }
    }
}

fn pe_machine_name(v: u16) -> String {
    match v {
        0x14C => "I386".to_string(),
        0x8664 => "AMD64".to_string(),
        0x1C0 => "ARM".to_string(),
        0xAA64 => "ARM64".to_string(),
        n => format!("0x{n:x}"),
    }
}

fn macho_facts(data: &[u8], facts: &mut Vec<(String, String)>) {
    if data.len() < 8 {
        return;
    }
    let le = matches!(
        data[0..4],
        [0xCF, 0xFA, 0xED, 0xFE] | [0xCE, 0xFA, 0xED, 0xFE]
    );
    let (cpu, ncmds, sizeofcmds) = if le {
        let r = Reader::new(data);
        (
            r.u32_le_at(4).ok(),
            r.u32_le_at(16).ok(),
            r.u32_le_at(20).ok(),
        )
    } else {
        let r = Reader::new(data);
        (
            r.u32_be_at(4).ok(),
            r.u32_be_at(16).ok(),
            r.u32_be_at(20).ok(),
        )
    };
    if let Some(v) = cpu {
        facts.push(("mach-o.cpu_type".to_string(), macho_cpu_name(v)));
    }
    if let Some(v) = ncmds {
        facts.push(("mach-o.ncmds".to_string(), v.to_string()));
    }
    if let Some(v) = sizeofcmds {
        facts.push(("mach-o.sizeofcmds".to_string(), v.to_string()));
    }
}

fn macho_cpu_name(v: u32) -> String {
    match v {
        0x0100_0007 => "x86_64".to_string(),
        0x0100_000C => "arm64".to_string(),
        7 => "x86".to_string(),
        12 => "arm".to_string(),
        n => format!("0x{n:x}"),
    }
}

/// Analyse raw bytes. Never panics on malformed input.
pub fn analyze_bytes(path: Option<&str>, data: &[u8]) -> Analysis {
    let det = detect(data);
    let mut facts: Vec<(String, String)> = Vec::new();
    facts.push(("size".to_string(), data.len().to_string()));
    facts.push(("magic_hex".to_string(), hex_preview(data)));
    match det.kind {
        FileKind::Dex => dex_facts(data, &mut facts),
        FileKind::Elf => elf_facts(data, &mut facts),
        FileKind::Pe => pe_facts(data, &mut facts),
        FileKind::MachO => macho_facts(data, &mut facts),
        _ => {}
    }
    Analysis {
        path: path.map(|s| s.to_string()),
        size: data.len() as u64,
        kind: det.kind,
        detail: det.detail,
        facts,
        zip_entries: det.zip_entries,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_is_wellformed_for_simple_case() {
        let a = analyze_bytes(Some("x.dex"), b"dex\n039\0rest");
        let j = a.to_json();
        assert!(j.contains("\"type\": \"dex\""), "{j}");
        assert!(j.contains("\"path\": \"x.dex\""), "{j}");
        assert!(j.starts_with('{') && j.trim_end().ends_with('}'));
    }

    #[test]
    fn json_escapes_quotes_and_backslash() {
        assert_eq!(json_escape("a\"b\\c\n"), "a\\\"b\\\\c\\n");
        let a = analyze_bytes(Some("we\"ird\\name"), b"");
        assert!(a.to_json().contains("\\\""));
    }

    #[test]
    fn text_report_contains_kind() {
        let a = analyze_bytes(None, b"\x7fELF\x02\x01");
        let t = a.to_text();
        assert!(t.contains("type: elf"), "{t}");
    }

    #[test]
    fn truncated_everywhere_no_panic() {
        let samples: Vec<Vec<u8>> = vec![
            b"dex\n039\0".to_vec(),
            b"\x7fELF\x02\x01\x01\0".to_vec(),
            b"MZ".to_vec(),
            vec![0xCF, 0xFA, 0xED, 0xFE, 7, 0, 0, 1],
            b"PK\x03\x04".to_vec(),
            Vec::new(),
        ];
        for s in &samples {
            for cut in 0..=s.len() {
                let a = analyze_bytes(None, &s[..cut]);
                let _ = a.to_json();
                let _ = a.to_text();
            }
        }
    }

    #[test]
    fn elf_facts_extracted() {
        let mut d = b"\x7fELF\x02\x01\x01\0".to_vec();
        d.extend_from_slice(&[0u8; 8]);
        d.extend_from_slice(&3u16.to_le_bytes()); // ET_DYN
        d.extend_from_slice(&0xB7u16.to_le_bytes()); // AARCH64
        let a = analyze_bytes(None, &d);
        let t = a.to_text();
        assert!(t.contains("elf.type"), "{t}");
        assert!(t.contains("EM_AARCH64"), "{t}");
        assert!(t.contains("64-bit"), "{t}");
    }
}
