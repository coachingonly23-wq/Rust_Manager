use rv_tools::cli::{parse, CliCommand, VERSION};
use rv_tools::core::report::{analyze_bytes, json_escape};
use rv_tools::dex::DexFile;
use rv_tools::smali::disassembler::format_class_smali;
use rv_tools::RvError;
use std::process::ExitCode;

fn scheme_label(v1_only: bool, v2_only: bool, v3_only: bool, with_v3: bool) -> &'static str {
    match (v1_only, v2_only, v3_only, with_v3) {
        (true, _, _, true) => "v1+v3",
        (true, _, _, false) => "v1",
        (_, _, true, _) => "v3",
        (_, true, _, true) => "v2+v3",
        (_, true, _, false) => "v2",
        (_, _, _, true) => "v1+v2+v3",
        _ => "v1+v2",
    }
}

fn print_macho_details(m: &rv_tools::binary::macho::MachOFile) {
    println!("segments:");
    for seg in m.segments() {
        println!(
            "  {} vmaddr=0x{:x} vmsize=0x{:x} fileoff=0x{:x} filesize=0x{:x}",
            seg.name, seg.vmaddr, seg.vmsize, seg.fileoff, seg.filesize
        );
        for s in &seg.sections {
            println!(
                "    {} addr=0x{:x} size=0x{:x} offset={}",
                s.sectname, s.addr, s.size, s.offset
            );
        }
    }
    for lib in m.dylibs() {
        println!("  dylib: {lib}");
    }
    if let Some(uuid) = m.uuid() {
        let hex: String = uuid.iter().map(|b| format!("{b:02x}")).collect();
        println!("uuid: {hex}");
    }
}

fn run() -> Result<(), RvError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cli = parse(&args)?;
    match &cli.command {
        CliCommand::Help => {
            print!("{}", rv_tools::cli::usage());
        }
        CliCommand::Version => {
            println!("rv {VERSION}");
        }
        CliCommand::Analyze { file, json } => {
            let data = std::fs::read(file).map_err(RvError::from)?;
            let report = analyze_bytes(Some(file), &data);
            if *json {
                print!("{}", report.to_json());
            } else {
                print!("{}", report.to_text());
            }
        }
        CliCommand::Disasm { dex, class_desc } => {
            let data = std::fs::read(dex).map_err(RvError::from)?;
            let dexfile = DexFile::parse(&data)?;
            let idx = dexfile
                .class_defs
                .iter()
                .position(|d| {
                    dexfile.types.get(d.class_idx as usize).map(|s| s.as_str())
                        == Some(class_desc.as_str())
                })
                .ok_or_else(|| {
                    RvError::not_found(format!(
                        "class '{class_desc}' not found in {dex} ({} classes)",
                        dexfile.class_defs.len()
                    ))
                })?;
            print!("{}", format_class_smali(&dexfile, idx)?);
        }
        CliCommand::Unpack { apk, out } => {
            let data = std::fs::read(apk).map_err(RvError::from)?;
            let report = rv_tools::apk::unpack::unpack_apk(&data, std::path::Path::new(out))?;
            println!("unpacked {apk} -> {out}");
            println!("entries: {}", report.entries);
            println!("dex files: {}", report.dex_files);
            println!("smali files: {}", report.smali_files);
            println!("raw dex fallbacks: {}", report.raw_dex_fallbacks);
            println!(
                "manifest decoded: {}",
                if report.manifest_decoded { "yes" } else { "no" }
            );
            println!("total uncompressed bytes: {}", report.total_bytes);
        }
        CliCommand::Build { src, out } => {
            let bytes = rv_tools::apk::build::build_apk(std::path::Path::new(src))?;
            std::fs::write(out, &bytes).map_err(RvError::from)?;
            println!("built {src} -> {out} ({} bytes)", bytes.len());
        }
        CliCommand::ZipAlign {
            input,
            output,
            alignment,
        } => {
            let data = std::fs::read(input).map_err(RvError::from)?;
            let aligned = rv_tools::apk::align::align_zip(&data, *alignment)?;
            std::fs::write(output, &aligned).map_err(RvError::from)?;
            println!(
                "aligned {input} -> {output} ({} bytes, alignment {alignment})",
                aligned.len()
            );
        }
        CliCommand::Axml { file } => {
            let data = std::fs::read(file).map_err(RvError::from)?;
            let doc = rv_tools::axml::decoder::decode(&data)?;
            print!("{}", doc.to_text());
        }
        CliCommand::Resources { file } => {
            let data = std::fs::read(file).map_err(RvError::from)?;
            let table = rv_tools::resources::arsc_reader::parse(&data)?;
            println!("file: {file}");
            println!("{}", table.summary());
            for pkg in &table.packages {
                let entries: usize = pkg
                    .types
                    .iter()
                    .map(|t| t.entries.iter().filter(|e| e.is_some()).count())
                    .sum();
                println!(
                    "package 0x{:x} {}: {} types, {} keys, {} entries",
                    pkg.id,
                    pkg.name,
                    pkg.type_strings.len(),
                    pkg.key_strings.len(),
                    entries
                );
                let mut shown = 0usize;
                for t in &pkg.types {
                    let tname = pkg
                        .type_strings
                        .get(t.id as usize - 1)
                        .cloned()
                        .unwrap_or_default();
                    for (idx, e) in t.entries.iter().enumerate() {
                        if shown >= 20 {
                            break;
                        }
                        if let Some(e) = e {
                            let ename = pkg
                                .key_strings
                                .get(e.key_idx as usize)
                                .cloned()
                                .unwrap_or_default();
                            let res_id = ((pkg.id & 0xFF) << 24)
                                | (((t.id as u32) + pkg.type_id_offset) << 16)
                                | (idx as u32 & 0xFFFF);
                            println!(
                                "  0x{res_id:08x} {tname}/{ename} = {}",
                                table.format_entry_value(&e.value)
                            );
                            shown += 1;
                        }
                    }
                    if shown >= 20 {
                        break;
                    }
                }
            }
        }
        CliCommand::Verify { file } => {
            let data = std::fs::read(file).map_err(RvError::from)?;
            let report = rv_tools::signer::verify::verify_apk(&data)?;
            println!("file: {file}");
            match &report.v1 {
                Some(v1) => {
                    println!(
                        "v1 (JAR): verified, {} entries, signer CN={}",
                        v1.entries_checked, v1.subject_cn
                    );
                }
                None => println!("v1 (JAR): not present"),
            }
            match &report.v2 {
                Some(v2) => {
                    println!(
                        "v2 (APK Sig Block): verified, {} signer(s), algorithms {:?}",
                        v2.signers, v2.algorithms
                    );
                }
                None => println!("v2 (APK Sig Block): not present"),
            }
            match &report.v3 {
                Some(v3) => {
                    println!(
                        "v3 (APK Sig Block): verified, {} signer(s), SDK {}..={}, algorithms {:?}",
                        v3.signers, v3.min_sdk, v3.max_sdk, v3.algorithms
                    );
                }
                None => println!("v3 (APK Sig Block): not present"),
            }
        }
        CliCommand::Keygen {
            key_out,
            cert_out,
            bits,
            cn,
            ec,
            dsa,
        } => {
            let serial_bytes = rv_tools::signer::rsa::random_bytes(8);
            let mut serial = 0u64;
            for b in &serial_bytes {
                serial = (serial << 8) | (*b as u64);
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let not_before = now.saturating_sub(86400);
            let not_after = now + 10 * 365 * 86400;
            if *ec {
                let key = rv_tools::signer::ecdsa::generate_ec_keypair()?;
                let cert = rv_tools::signer::x509::build_self_signed_cert_ec(
                    &key, cn, serial, not_before, not_after,
                )?;
                std::fs::write(key_out, rv_tools::signer::ecdsa::encode_pkcs8_ec(&key))
                    .map_err(RvError::from)?;
                std::fs::write(cert_out, &cert).map_err(RvError::from)?;
                println!("generated EC P-256 key -> {key_out}");
            } else if *dsa {
                // 1024/160 legacy parameter set (fast with the naive
                // bignum); signatures verify with SHA-256.
                let key = rv_tools::signer::dsa::generate_dsa_keypair(1024, 160)?;
                let cert = rv_tools::signer::x509::build_self_signed_cert_dsa(
                    &key, cn, serial, not_before, not_after,
                )?;
                std::fs::write(key_out, rv_tools::signer::dsa::encode_pkcs8_dsa(&key))
                    .map_err(RvError::from)?;
                std::fs::write(cert_out, &cert).map_err(RvError::from)?;
                println!("generated DSA 1024/160 key -> {key_out}");
            } else {
                let key = rv_tools::signer::rsa::generate_keypair(*bits)?;
                let cert = rv_tools::signer::x509::build_self_signed_cert(
                    &key, cn, serial, not_before, not_after,
                )?;
                std::fs::write(
                    key_out,
                    rv_tools::signer::rsa::encode_pkcs8_private_key(&key),
                )
                .map_err(RvError::from)?;
                std::fs::write(cert_out, &cert).map_err(RvError::from)?;
                println!("generated {bits}-bit RSA key -> {key_out}");
            }
            println!("self-signed certificate (CN={cn}) -> {cert_out}");
        }
        CliCommand::Sign {
            input,
            output,
            key,
            cert,
            v1_only,
            v2_only,
            v3_only,
            with_v3,
            min_sdk,
            max_sdk,
            signature_alg,
        } => {
            let apk = std::fs::read(input).map_err(RvError::from)?;
            let key_der = std::fs::read(key).map_err(RvError::from)?;
            let cert_der = std::fs::read(cert).map_err(RvError::from)?;
            let priv_key = rv_tools::signer::ecdsa::parse_pkcs8_any(&key_der)?;
            let cert_info = rv_tools::signer::x509::parse_certificate(&cert_der)?;
            if cert_info.public_key != priv_key.public_any() {
                return Err(RvError::invalid_data(
                    "certificate public key does not match the private key",
                ));
            }
            let alg_opt: Option<u32> = match signature_alg.as_str() {
                "" => None,
                "rsa-pkcs1-sha256" => Some(rv_tools::signer::v2::ALG_RSA_PKCS1_SHA256),
                "rsa-pkcs1-sha512" => Some(rv_tools::signer::v2::ALG_RSA_PKCS1_SHA512),
                "rsa-pss-sha256" => Some(rv_tools::signer::v2::ALG_RSA_PSS_SHA256),
                "rsa-pss-sha512" => Some(rv_tools::signer::v2::ALG_RSA_PSS_SHA512),
                "ecdsa-sha256" => Some(rv_tools::signer::v2::ALG_ECDSA_SHA256),
                "ecdsa-sha512" => Some(rv_tools::signer::v2::ALG_ECDSA_SHA512),
                "verity-rsa-sha256" => Some(rv_tools::signer::v2::ALG_VERITY_RSA_PKCS1_SHA256),
                "verity-ecdsa-sha256" => Some(rv_tools::signer::v2::ALG_VERITY_ECDSA_SHA256),
                "dsa-sha256" => Some(rv_tools::signer::v2::ALG_DSA_WITH_SHA256),
                other => {
                    return Err(RvError::invalid_argument(format!(
                        "sign: unknown --alg '{other}'"
                    )))
                }
            };
            let signed = if *v1_only && !*with_v3 {
                rv_tools::signer::v1::sign_v1(&apk, &priv_key, &cert_der, &cert_info)?
            } else if *v3_only {
                rv_tools::signer::v3::sign_v3_with_key(
                    &apk, &priv_key, &cert_der, alg_opt, *min_sdk, *max_sdk,
                )?
            } else if *with_v3 {
                let base = if *v1_only {
                    rv_tools::signer::v1::sign_v1(&apk, &priv_key, &cert_der, &cert_info)?
                } else if *v2_only {
                    rv_tools::signer::v2::sign_v2_with_key(&apk, &priv_key, &cert_der, alg_opt)?
                } else {
                    rv_tools::signer::verify::sign_apk_with_alg(
                        &apk, &priv_key, &cert_der, &cert_info, alg_opt,
                    )?
                };
                rv_tools::signer::v3::add_v3_block(
                    &base, &priv_key, &cert_der, alg_opt, *min_sdk, *max_sdk,
                )?
            } else if *v2_only {
                rv_tools::signer::v2::sign_v2_with_key(&apk, &priv_key, &cert_der, alg_opt)?
            } else {
                rv_tools::signer::verify::sign_apk_with_alg(
                    &apk, &priv_key, &cert_der, &cert_info, alg_opt,
                )?
            };
            std::fs::write(output, &signed).map_err(RvError::from)?;
            println!(
                "signed {input} -> {output} ({} bytes, scheme: {})",
                signed.len(),
                scheme_label(*v1_only, *v2_only, *v3_only, *with_v3)
            );
        }
        CliCommand::Binary { file } => {
            let data = std::fs::read(file).map_err(RvError::from)?;
            let kind = rv_tools::core::report::analyze_bytes(Some(file), &data).kind;
            use rv_tools::core::magic::FileKind;
            match kind {
                FileKind::Elf => {
                    let elf = rv_tools::binary::elf::ElfFile::parse(&data)?;
                    println!("file: {file}");
                    println!("{}", elf.summary());
                    println!("program headers:");
                    for ph in &elf.program_headers {
                        println!(
                            "  type={} offset=0x{:x} vaddr=0x{:x} filesz=0x{:x} memsz=0x{:x} flags={}",
                            ph.typ, ph.offset, ph.vaddr, ph.filesz, ph.memsz, ph.flags
                        );
                    }
                    println!("sections:");
                    for s in &elf.sections {
                        println!(
                            "  {} type={} addr=0x{:x} offset=0x{:x} size=0x{:x}",
                            if s.name.is_empty() { "(null)" } else { &s.name },
                            s.sh_type,
                            s.addr,
                            s.offset,
                            s.size
                        );
                    }
                    if !elf.symbols().is_empty() {
                        println!("symbols (first 20 of {}):", elf.symbols().len());
                        for sym in elf.symbols().iter().take(20) {
                            if !sym.name.is_empty() {
                                println!(
                                    "  {} value=0x{:x} size={}",
                                    sym.name, sym.value, sym.size
                                );
                            }
                        }
                    }
                }
                FileKind::Pe => {
                    let pe = rv_tools::binary::pe::PeFile::parse(&data)?;
                    println!("file: {file}");
                    println!("{}", pe.summary());
                    println!("timestamp: 0x{:08x}", pe.timestamp);
                    println!("sections:");
                    for s in &pe.sections {
                        println!(
                            "  {} va=0x{:x} vsize=0x{:x} raw=0x{:x}@0x{:x}",
                            s.name,
                            s.virtual_address,
                            s.virtual_size,
                            s.size_of_raw_data,
                            s.pointer_to_raw_data
                        );
                    }
                    let dir_names = [
                        "export",
                        "import",
                        "resource",
                        "exception",
                        "security",
                        "basereloc",
                        "debug",
                        "architecture",
                        "globalptr",
                        "tls",
                        "load_config",
                        "bound_import",
                        "iat",
                        "delay_import",
                        "clr_runtime",
                    ];
                    for (i, (rva, size)) in pe.data_directories.iter().enumerate() {
                        if *rva != 0 || *size != 0 {
                            let name = dir_names.get(i).copied().unwrap_or("?");
                            println!("  directory {i} ({name}): rva=0x{rva:x} size=0x{size:x}");
                        }
                    }
                }
                FileKind::MachO => {
                    println!("file: {file}");
                    match rv_tools::binary::macho::parse_fat(&data) {
                        Ok(arches) => {
                            println!("fat Mach-O: {} slices", arches.len());
                            for a in &arches {
                                println!(
                                    "  slice cpu=0x{:x} subcpu=0x{:x} offset={} size={} align={}",
                                    a.cpu_type, a.cpu_subtype, a.offset, a.size, a.align
                                );
                                match rv_tools::binary::macho::MachOFile::parse_at(&data, a.offset)
                                {
                                    Ok(m) => {
                                        println!("    {}", m.summary());
                                        print_macho_details(&m);
                                    }
                                    Err(e) => {
                                        println!("    (slice parse failed: {e})");
                                    }
                                }
                            }
                        }
                        Err(_) => {
                            let m = rv_tools::binary::macho::MachOFile::parse(&data)?;
                            println!("{}", m.summary());
                            print_macho_details(&m);
                        }
                    }
                }
                _ => {
                    return Err(RvError::invalid_data(format!(
                        "file is not an ELF, PE or Mach-O binary (detected as {})",
                        kind.as_str()
                    )))
                }
            }
        }
        CliCommand::Decompile {
            dex,
            class_desc,
            all,
        } => {
            let data = std::fs::read(dex).map_err(RvError::from)?;
            let dexfile = DexFile::parse(&data)?;
            if *all {
                for idx in 0..dexfile.class_defs.len() {
                    print!(
                        "{}",
                        rv_tools::decompiler::java_writer::decompile_class(&dexfile, idx)?
                    );
                    println!();
                }
            } else {
                let class_desc = class_desc.as_deref().unwrap_or_default();
                let idx = dexfile
                    .class_defs
                    .iter()
                    .position(|d| {
                        dexfile.types.get(d.class_idx as usize).map(|s| s.as_str())
                            == Some(class_desc)
                    })
                    .ok_or_else(|| {
                        RvError::not_found(format!(
                            "class '{class_desc}' not found in {dex} ({} classes)",
                            dexfile.class_defs.len()
                        ))
                    })?;
                print!(
                    "{}",
                    rv_tools::decompiler::java_writer::decompile_class(&dexfile, idx)?
                );
            }
        }
        CliCommand::Mcp => {
            let stdin = std::io::BufReader::new(std::io::stdin());
            let mut stdout = std::io::stdout();
            let server = rv_tools::mcp::server::McpServer::new();
            server.serve(stdin, &mut stdout)?;
        }
        CliCommand::DexInfo { file, json } => {
            let data = std::fs::read(file).map_err(RvError::from)?;
            let dex = DexFile::parse(&data)?;
            if *json {
                println!(
                    "{{\"path\":\"{}\",\"version\":\"{}\",\"strings\":{},\"types\":{},\"protos\":{},\"fields\":{},\"methods\":{},\"classes\":{},\"file_size\":{}}}",
                    json_escape(file),
                    json_escape(&dex.header.version),
                    dex.strings.len(),
                    dex.types.len(),
                    dex.protos.len(),
                    dex.fields.len(),
                    dex.methods.len(),
                    dex.class_defs.len(),
                    dex.header.file_size
                );
            } else {
                println!("file: {file}");
                println!("version: {}", dex.header.version);
                println!(
                    "file_size: {} bytes (buffer {} bytes)",
                    dex.header.file_size,
                    data.len()
                );
                println!("checksum: {:08x}", dex.header.checksum);
                println!("strings: {}", dex.strings.len());
                println!("types: {}", dex.types.len());
                println!("protos: {}", dex.protos.len());
                println!("fields: {}", dex.fields.len());
                println!("methods: {}", dex.methods.len());
                println!("classes: {}", dex.class_defs.len());
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
