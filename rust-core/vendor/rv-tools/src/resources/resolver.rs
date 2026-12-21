use crate::axml::string_pool::StringPool;
use crate::resources::arsc_reader::{EntryValue, Package, ResValue, ResourceType, ResourcesTable};

#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedEntry {
    pub package_id: u32,
    pub type_name: String,
    pub entry_name: String,
    pub config_summary: String,
    pub value: EntryValue,
}

fn density_name(density: u16) -> &'static str {
    match density {
        0 => "",
        120 => "-ldpi",
        160 => "-mdpi",
        213 => "-tvdpi",
        240 => "-hdpi",
        320 => "-xhdpi",
        480 => "-xxhdpi",
        640 => "-xxxhdpi",
        65_535 => "-anydpi",
        _ => "",
    }
}

/// Best-effort qualifier summary from raw ResTable_config bytes.
/// Layout follows ResTable_config (size, imsi, locale, orientation,
/// touchscreen, density, keyboard, navigation, input flags, screen
/// size, sdk/minor version, ...). Unknown/absent fields are skipped.
pub fn config_summary(config: &[u8]) -> String {
    let u16_at = |off: usize| -> u16 {
        if off + 2 <= config.len() {
            u16::from_le_bytes([config[off], config[off + 1]])
        } else {
            0
        }
    };
    let mut parts: Vec<String> = Vec::new();
    // locale at offset 8: language char16[2], country char16[2]
    let lang_units: Vec<u16> = (0..2).map(|i| u16_at(8 + i * 2)).collect();
    let country_units: Vec<u16> = (0..2).map(|i| u16_at(12 + i * 2)).collect();
    let lang_full = String::from_utf16_lossy(&lang_units);
    let lang = lang_full.trim_end_matches('\0');
    let country_full = String::from_utf16_lossy(&country_units);
    let country = country_full.trim_end_matches('\0');
    if !lang.is_empty() {
        if country.is_empty() {
            parts.push(lang.to_string());
        } else {
            parts.push(format!("{lang}-r{country}"));
        }
    }
    if config.len() > 16 {
        match config[16] {
            1 => parts.push("port".to_string()),
            2 => parts.push("land".to_string()),
            _ => {}
        }
    }
    let density = u16_at(18);
    if !density_name(density).is_empty() {
        parts.push(density_name(density).trim_start_matches('-').to_string());
    }
    let sdk = u16_at(28);
    if sdk > 0 {
        parts.push(format!("v{sdk}"));
    }
    parts.join("-")
}

impl ResourcesTable {
    /// Look up a resource by its 0xPPTTEEEE id.
    pub fn resolve_id(&self, res_id: u32) -> Option<ResolvedEntry> {
        let package_id = (res_id >> 24) & 0xFF;
        let type_byte = (res_id >> 16) & 0xFF;
        let entry_idx = (res_id & 0xFFFF) as usize;
        for pkg in &self.packages {
            if pkg.id != package_id {
                continue;
            }
            for rt in &pkg.types {
                let effective_type = rt.id as u32 + pkg.type_id_offset;
                if effective_type != type_byte {
                    continue;
                }
                let entry = rt.entries.get(entry_idx)?.as_ref()?;
                return Some(self.make_resolved(pkg, rt, entry));
            }
            // package matched but type/entry did not
            return None;
        }
        None
    }

    /// All entries (across configurations) with the given type/entry
    /// names in the given package (by name, or "" for any package).
    pub fn resolve_name(
        &self,
        package_name: &str,
        type_name: &str,
        entry_name: &str,
    ) -> Vec<ResolvedEntry> {
        let mut out = Vec::new();
        for pkg in &self.packages {
            if !package_name.is_empty() && pkg.name != package_name {
                continue;
            }
            out.extend(self.entries_in_package_named(pkg, type_name, entry_name));
        }
        out
    }

    fn entries_in_package_named(
        &self,
        pkg: &Package,
        type_name: &str,
        entry_name: &str,
    ) -> Vec<ResolvedEntry> {
        let mut out = Vec::new();
        for rt in &pkg.types {
            let tname = self.type_name_of(pkg, rt);
            if tname != type_name {
                continue;
            }
            for e in rt.entries.iter().flatten() {
                let ename = pkg
                    .key_strings
                    .get(e.key_idx as usize)
                    .cloned()
                    .unwrap_or_default();
                if ename == entry_name {
                    out.push(self.make_resolved(pkg, rt, e));
                }
            }
        }
        out
    }

    fn type_name_of(&self, pkg: &Package, rt: &ResourceType) -> String {
        let idx = (rt.id as usize).checked_sub(1).unwrap_or(usize::MAX);
        pkg.type_strings.get(idx).cloned().unwrap_or_default()
    }

    fn make_resolved(
        &self,
        pkg: &Package,
        rt: &ResourceType,
        entry: &crate::resources::arsc_reader::ResourceEntry,
    ) -> ResolvedEntry {
        ResolvedEntry {
            package_id: pkg.id,
            type_name: self.type_name_of(pkg, rt),
            entry_name: pkg
                .key_strings
                .get(entry.key_idx as usize)
                .cloned()
                .unwrap_or_default(),
            config_summary: config_summary(&rt.config),
            value: entry.value.clone(),
        }
    }

    /// Type names declared in a package (index 0 => type id 1).
    pub fn type_names(&self, pkg: &Package) -> Vec<String> {
        pkg.type_strings.clone()
    }

    /// Format a ResValue as display text (string refs resolved
    /// against the global pool).
    pub fn format_value(&self, v: &ResValue) -> String {
        let pool = StringPool {
            strings: self.global_strings.clone(),
            utf8: self.global_utf8,
        };
        crate::axml::decoder::resolve_value(&pool, 0xFFFF_FFFF, v.data_type, v.data)
            .unwrap_or_else(|_| format!("0x{:x}", v.data))
    }

    pub fn format_entry_value(&self, v: &EntryValue) -> String {
        match v {
            EntryValue::Simple(rv) => self.format_value(rv),
            EntryValue::Complex { parent, map } => {
                let mut s = format!("complex(parent=0x{parent:08x})[");
                let mut first = true;
                for (name_ref, rv) in map {
                    if !first {
                        s.push_str(", ");
                    }
                    first = false;
                    s.push_str(&format!("0x{name_ref:08x}={}", self.format_value(rv)));
                }
                s.push(']');
                s
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::arsc_reader::{
        EntryValue, Package, ResValue, ResourceEntry, ResourceType, TypeSpec,
    };
    use crate::resources::arsc_writer::encode;

    fn sample_table() -> ResourcesTable {
        ResourcesTable {
            global_strings: vec!["hello".to_string()],
            global_utf8: false,
            packages: vec![Package {
                id: 0x7F,
                name: "com.example".to_string(),
                type_id_offset: 0,
                type_strings: vec!["string".to_string()],
                type_strings_utf8: false,
                key_strings: vec!["app_name".to_string()],
                key_strings_utf8: false,
                type_specs: vec![TypeSpec {
                    id: 1,
                    flags: vec![0],
                }],
                types: vec![ResourceType {
                    id: 1,
                    config: vec![8, 0, 0, 0, 0, 0, 0, 0],
                    entries: vec![Some(ResourceEntry {
                        key_idx: 0,
                        flags: 0,
                        value: EntryValue::Simple(ResValue {
                            data_type: 0x03,
                            data: 0,
                        }),
                    })],
                }],
            }],
        }
    }

    #[test]
    fn resolve_by_id_and_name() {
        let table = sample_table();
        let r = table.resolve_id(0x7F01_0000).expect("resolved");
        assert_eq!(r.type_name, "string");
        assert_eq!(r.entry_name, "app_name");
        assert_eq!(table.format_entry_value(&r.value), "hello");
        assert_eq!(
            table
                .resolve_name("com.example", "string", "app_name")
                .len(),
            1
        );
        assert!(table
            .resolve_name("com.example", "string", "nope")
            .is_empty());
        assert!(table.resolve_id(0x7F01_0009).is_none());
        assert!(table.resolve_id(0x0101_0000).is_none());
    }

    #[test]
    fn config_summary_fields() {
        let mut config = vec![0u8; 64];
        config[0..4].copy_from_slice(&64u32.to_le_bytes());
        // language "en" char16 at 8, country "US" at 12
        for (i, u) in "en".encode_utf16().enumerate() {
            config[8 + i * 2..10 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        for (i, u) in "US".encode_utf16().enumerate() {
            config[12 + i * 2..14 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        config[16] = 2; // land
        config[18..20].copy_from_slice(&320u16.to_le_bytes());
        config[28..30].copy_from_slice(&24u16.to_le_bytes());
        let s = config_summary(&config);
        assert!(s.contains("en-rUS"), "{s}");
        assert!(s.contains("land"), "{s}");
        assert!(s.contains("xhdpi"), "{s}");
        assert!(s.contains("v24"), "{s}");
        assert_eq!(config_summary(&[]), "");
    }

    #[test]
    fn writer_reader_resolver_chain() {
        let table = sample_table();
        let bytes = encode(&table).unwrap();
        let back = crate::resources::arsc_reader::parse(&bytes).unwrap();
        assert_eq!(back, table);
        assert_eq!(back.resolve_id(0x7F01_0000).unwrap().entry_name, "app_name");
    }
}
