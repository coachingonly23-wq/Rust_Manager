use crate::error::{Result, RvError};

pub const VERSION: &str = "0.1.0";
pub const BINARY_NAME: &str = "rv";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    Analyze {
        file: String,
        json: bool,
    },
    DexInfo {
        file: String,
        json: bool,
    },
    Disasm {
        dex: String,
        class_desc: String,
    },
    Unpack {
        apk: String,
        out: String,
    },
    Build {
        src: String,
        out: String,
    },
    ZipAlign {
        input: String,
        output: String,
        alignment: usize,
    },
    Axml {
        file: String,
    },
    Resources {
        file: String,
    },
    Verify {
        file: String,
    },
    Binary {
        file: String,
    },
    Decompile {
        dex: String,
        class_desc: Option<String>,
        all: bool,
    },
    Mcp,
    Keygen {
        key_out: String,
        cert_out: String,
        bits: usize,
        cn: String,
        ec: bool,
        dsa: bool,
    },
    Sign {
        input: String,
        output: String,
        key: String,
        cert: String,
        v1_only: bool,
        v2_only: bool,
        v3_only: bool,
        with_v3: bool,
        min_sdk: u32,
        max_sdk: u32,
        signature_alg: String,
    },
    Help,
    Version,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cli {
    pub command: CliCommand,
}

pub fn usage() -> String {
    format!(
        "{BINARY_NAME} {VERSION} - independent Rust reverse-engineering toolkit\n\
         \n\
         USAGE:\n\
         \x20 rv analyze <file> [--json]\n\
         \x20 rv dex-info <file> [--json]\n\
         \x20 rv disasm <dex-file> <class-descriptor>\n\
         \x20 rv unpack <apk> <out-dir>\n\
         \x20 rv build <src-dir> <out.apk>\n\
         \x20 rv zipalign <in.apk> <out.apk> [--align N]\n\
         \x20 rv axml <binary-xml-file>\n\
         \x20 rv resources <resources.arsc>\n\
         \x20 rv verify <apk>\n\
         \x20 rv binary <elf|pe|mach-o file>\n\
         \x20 rv decompile <dex-file> <class-descriptor> [--all]\n\
         \x20 rv mcp\n\
         \x20 rv keygen --key-out <pk8.der> --cert-out <cert.der> [--bits N] [--cn NAME] [--ec] [--dsa]\n\
         \x20 rv sign <in.apk> <out.apk> --key <pk8.der> --cert <cert.der> [--v1-only|--v2-only|--v3-only] [--with-v3] [--min-sdk N] [--max-sdk N] [--alg ALG]\n\
         \x20 rv --help\n\
         \x20 rv --version\n\
         \n\
         COMMANDS:\n\
         \x20 analyze <file> [--json]   Identify file type by magic bytes and print a report\n\
         \x20 dex-info <file> [--json]  Parse a DEX file and print section counts\n\
         \x20 disasm <dex> <class>      Disassemble one class to smali text\n\
         \x20 unpack <apk> <out-dir>    Unpack an APK (manifest text + smali + raw files)\n\
         \x20 build <src-dir> <out.apk> Build an APK from an unpacked source directory\n\
         \x20 zipalign <in> <out>       Align ZIP entry data offsets (default 4)\n\
         \x20 axml <file>               Decode binary Android XML to text\n\
         \x20 resources <arsc>          Summarize a binary resources.arsc table\n\
         \x20 verify <apk>              Verify APK v1/v2/v3 signatures\n\
         \x20 binary <file>            Parse ELF / PE / Mach-O binary structure\n\
         \x20 decompile <dex> <class>   Decompile a class to Java-like source (--all for whole DEX)\n\
         \x20 mcp                       Run the MCP server on stdio\n\
         \x20 keygen --key-out K --cert-out C [--ec|--dsa]  Generate RSA/EC/DSA key + self-signed cert\n\
         \x20 sign <in> <out> --key K --cert C [--v1-only|--v2-only|--v3-only] [--with-v3] [--alg ALG]  Sign APK (v1+v2 by default)\n"
    )
}

/// Parse argv (without the program name). Malformed usage is an
/// `InvalidArgument` error, never a panic.
pub fn parse(args: &[String]) -> Result<Cli> {
    if args.is_empty() {
        return Ok(Cli {
            command: CliCommand::Help,
        });
    }
    match args[0].as_str() {
        "--help" | "-h" | "help" => Ok(Cli {
            command: CliCommand::Help,
        }),
        "--version" | "-V" | "version" => Ok(Cli {
            command: CliCommand::Version,
        }),
        "analyze" => parse_analyze(&args[1..]),
        "dex-info" => parse_dex_info(&args[1..]),
        "disasm" => parse_disasm(&args[1..]),
        "unpack" => parse_two_args(&args[1..], "unpack"),
        "build" => parse_two_args(&args[1..], "build"),
        "zipalign" => parse_zipalign(&args[1..]),
        "axml" => parse_one_arg(&args[1..], "axml"),
        "resources" => parse_one_arg(&args[1..], "resources"),
        "verify" => parse_one_arg(&args[1..], "verify"),
        "binary" => parse_one_arg(&args[1..], "binary"),
        "decompile" => parse_decompile(&args[1..]),
        "mcp" => parse_mcp(&args[1..]),
        "keygen" => parse_keygen(&args[1..]),
        "sign" => parse_sign(&args[1..]),
        other => Err(RvError::invalid_argument(format!(
            "unknown command '{other}'\n{}",
            usage()
        ))),
    }
}

fn parse_two_args(rest: &[String], cmd: &str) -> Result<Cli> {
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(Cli {
            command: CliCommand::Help,
        });
    }
    let mut pos: Vec<String> = Vec::new();
    for a in rest {
        if a.starts_with('-') && a.len() > 1 {
            return Err(RvError::invalid_argument(format!(
                "{cmd}: unknown option '{a}'"
            )));
        }
        pos.push(a.clone());
    }
    if pos.len() != 2 {
        return Err(RvError::invalid_argument(format!(
            "{cmd}: expected exactly 2 arguments"
        )));
    }
    Ok(Cli {
        command: match cmd {
            "unpack" => CliCommand::Unpack {
                apk: pos[0].clone(),
                out: pos[1].clone(),
            },
            _ => CliCommand::Build {
                src: pos[0].clone(),
                out: pos[1].clone(),
            },
        },
    })
}

fn parse_one_arg(rest: &[String], cmd: &str) -> Result<Cli> {
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(Cli {
            command: CliCommand::Help,
        });
    }
    let mut pos: Vec<String> = Vec::new();
    for a in rest {
        if a.starts_with('-') && a.len() > 1 {
            return Err(RvError::invalid_argument(format!(
                "{cmd}: unknown option '{a}'"
            )));
        }
        pos.push(a.clone());
    }
    if pos.len() != 1 {
        return Err(RvError::invalid_argument(format!(
            "{cmd}: expected exactly 1 argument"
        )));
    }
    Ok(Cli {
        command: match cmd {
            "resources" => CliCommand::Resources {
                file: pos[0].clone(),
            },
            "verify" => CliCommand::Verify {
                file: pos[0].clone(),
            },
            "binary" => CliCommand::Binary {
                file: pos[0].clone(),
            },
            _ => CliCommand::Axml {
                file: pos[0].clone(),
            },
        },
    })
}

fn parse_zipalign(rest: &[String]) -> Result<Cli> {
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(Cli {
            command: CliCommand::Help,
        });
    }
    let mut pos: Vec<String> = Vec::new();
    let mut alignment: usize = 4;
    let mut i = 0usize;
    while i < rest.len() {
        let a = &rest[i];
        if a == "--align" {
            i += 1;
            let v = rest.get(i).ok_or_else(|| {
                RvError::invalid_argument("zipalign: --align requires a value".to_string())
            })?;
            alignment = v.parse().map_err(|_| {
                RvError::invalid_argument(format!("zipalign: invalid --align value '{v}'"))
            })?;
        } else if let Some(v) = a.strip_prefix("--align=") {
            alignment = v.parse().map_err(|_| {
                RvError::invalid_argument(format!("zipalign: invalid --align value '{v}'"))
            })?;
        } else if a.starts_with('-') && a.len() > 1 {
            return Err(RvError::invalid_argument(format!(
                "zipalign: unknown option '{a}'"
            )));
        } else {
            pos.push(a.clone());
        }
        i += 1;
    }
    if pos.len() != 2 {
        return Err(RvError::invalid_argument(
            "zipalign: expected <in.apk> <out.apk>".to_string(),
        ));
    }
    if alignment == 0 {
        return Err(RvError::invalid_argument(
            "zipalign: alignment must be non-zero".to_string(),
        ));
    }
    Ok(Cli {
        command: CliCommand::ZipAlign {
            input: pos[0].clone(),
            output: pos[1].clone(),
            alignment,
        },
    })
}

fn opt_value(rest: &[String], i: &mut usize, inline: Option<&str>, name: &str) -> Result<String> {
    if let Some(v) = inline {
        return Ok(v.to_string());
    }
    *i += 1;
    rest.get(*i)
        .cloned()
        .ok_or_else(|| RvError::invalid_argument(format!("missing value for --{name}")))
}

fn parse_keygen(rest: &[String]) -> Result<Cli> {
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(Cli {
            command: CliCommand::Help,
        });
    }
    let mut key_out: Option<String> = None;
    let mut cert_out: Option<String> = None;
    let mut bits: usize = 2048;
    let mut cn = "rv-tools".to_string();
    let mut ec = false;
    let mut dsa = false;
    let mut i = 0usize;
    while i < rest.len() {
        let a = &rest[i];
        let (name, inline) = match a.split_once('=') {
            Some((n, v)) => (n.to_string(), Some(v.to_string())),
            None => (a.clone(), None),
        };
        match name.as_str() {
            "--key-out" => key_out = Some(opt_value(rest, &mut i, inline.as_deref(), "key-out")?),
            "--cert-out" => {
                cert_out = Some(opt_value(rest, &mut i, inline.as_deref(), "cert-out")?)
            }
            "--bits" => {
                let v = opt_value(rest, &mut i, inline.as_deref(), "bits")?;
                bits = v.parse().map_err(|_| {
                    RvError::invalid_argument(format!("keygen: invalid --bits value '{v}'"))
                })?;
            }
            "--cn" => cn = opt_value(rest, &mut i, inline.as_deref(), "cn")?,
            "--ec" => ec = true,
            "--dsa" => dsa = true,
            other => {
                return Err(RvError::invalid_argument(format!(
                    "keygen: unknown option '{other}'"
                )))
            }
        }
        i += 1;
    }
    if ec && dsa {
        return Err(RvError::invalid_argument(
            "keygen: --ec and --dsa are mutually exclusive".to_string(),
        ));
    }
    match (key_out, cert_out) {
        (Some(k), Some(c)) => Ok(Cli {
            command: CliCommand::Keygen {
                key_out: k,
                cert_out: c,
                bits,
                cn,
                ec,
                dsa,
            },
        }),
        _ => Err(RvError::invalid_argument(
            "keygen: --key-out and --cert-out are required".to_string(),
        )),
    }
}

fn parse_sign(rest: &[String]) -> Result<Cli> {
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(Cli {
            command: CliCommand::Help,
        });
    }
    let mut pos: Vec<String> = Vec::new();
    let mut key: Option<String> = None;
    let mut cert: Option<String> = None;
    let mut v1_only = false;
    let mut v2_only = false;
    let mut v3_only = false;
    let mut with_v3 = false;
    let mut min_sdk: u32 = 24;
    let mut max_sdk: u32 = 0x7fff_ffff;
    let mut signature_alg = String::new();
    let mut i = 0usize;
    while i < rest.len() {
        let a = rest[i].clone();
        match a.as_str() {
            "--v1-only" => v1_only = true,
            "--v2-only" => v2_only = true,
            "--v3-only" => v3_only = true,
            "--with-v3" => with_v3 = true,
            _ => {
                let (name, inline) = match a.split_once('=') {
                    Some((n, v)) => (n.to_string(), Some(v.to_string())),
                    None => (a.clone(), None),
                };
                match name.as_str() {
                    "--key" => key = Some(opt_value(rest, &mut i, inline.as_deref(), "key")?),
                    "--cert" => cert = Some(opt_value(rest, &mut i, inline.as_deref(), "cert")?),
                    "--alg" => signature_alg = opt_value(rest, &mut i, inline.as_deref(), "alg")?,
                    "--min-sdk" => {
                        let v = opt_value(rest, &mut i, inline.as_deref(), "min-sdk")?;
                        min_sdk = v.parse().map_err(|_| {
                            RvError::invalid_argument(format!(
                                "sign: invalid --min-sdk value '{v}'"
                            ))
                        })?;
                    }
                    "--max-sdk" => {
                        let v = opt_value(rest, &mut i, inline.as_deref(), "max-sdk")?;
                        max_sdk = v.parse().map_err(|_| {
                            RvError::invalid_argument(format!(
                                "sign: invalid --max-sdk value '{v}'"
                            ))
                        })?;
                    }
                    _ if name.starts_with('-') => {
                        return Err(RvError::invalid_argument(format!(
                            "sign: unknown option '{name}'"
                        )))
                    }
                    _ => pos.push(name),
                }
            }
        }
        i += 1;
    }
    if pos.len() != 2 {
        return Err(RvError::invalid_argument(
            "sign: expected <in.apk> <out.apk>".to_string(),
        ));
    }
    let only_count = [v1_only, v2_only, v3_only].iter().filter(|b| **b).count();
    if only_count > 1 {
        return Err(RvError::invalid_argument(
            "sign: --v1-only, --v2-only and --v3-only are mutually exclusive".to_string(),
        ));
    }
    if v3_only && with_v3 {
        return Err(RvError::invalid_argument(
            "sign: --v3-only and --with-v3 are mutually exclusive".to_string(),
        ));
    }
    if min_sdk > max_sdk {
        return Err(RvError::invalid_argument(format!(
            "sign: --min-sdk ({min_sdk}) must not exceed --max-sdk ({max_sdk})"
        )));
    }
    match (key, cert) {
        (Some(k), Some(c)) => Ok(Cli {
            command: CliCommand::Sign {
                input: pos[0].clone(),
                output: pos[1].clone(),
                key: k,
                cert: c,
                v1_only,
                v2_only,
                v3_only,
                with_v3,
                min_sdk,
                max_sdk,
                signature_alg,
            },
        }),
        _ => Err(RvError::invalid_argument(
            "sign: --key and --cert are required".to_string(),
        )),
    }
}

fn parse_mcp(rest: &[String]) -> Result<Cli> {
    if rest.is_empty() {
        return Ok(Cli {
            command: CliCommand::Mcp,
        });
    }
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(Cli {
            command: CliCommand::Help,
        });
    }
    Err(RvError::invalid_argument(
        "mcp: unexpected arguments (server runs on stdio with no flags)".to_string(),
    ))
}

fn parse_decompile(rest: &[String]) -> Result<Cli> {
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(Cli {
            command: CliCommand::Help,
        });
    }
    let mut pos: Vec<String> = Vec::new();
    let mut all = false;
    for a in rest {
        if a == "--all" {
            all = true;
        } else if a.starts_with('-') && a.len() > 1 {
            return Err(RvError::invalid_argument(format!(
                "decompile: unknown option '{a}'"
            )));
        } else {
            pos.push(a.clone());
        }
    }
    match (pos.len(), all) {
        (2, false) => Ok(Cli {
            command: CliCommand::Decompile {
                dex: pos[0].clone(),
                class_desc: Some(pos[1].clone()),
                all: false,
            },
        }),
        (1, true) => Ok(Cli {
            command: CliCommand::Decompile {
                dex: pos[0].clone(),
                class_desc: None,
                all: true,
            },
        }),
        _ => Err(RvError::invalid_argument(
            "decompile: expected <dex-file> <class-descriptor> or <dex-file> --all".to_string(),
        )),
    }
}

fn parse_disasm(rest: &[String]) -> Result<Cli> {
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(Cli {
            command: CliCommand::Help,
        });
    }
    let mut pos: Vec<String> = Vec::new();
    for a in rest {
        if a.starts_with('-') && a.len() > 1 {
            return Err(RvError::invalid_argument(format!(
                "disasm: unknown option '{a}'"
            )));
        }
        pos.push(a.clone());
    }
    match pos.len() {
        2 => Ok(Cli {
            command: CliCommand::Disasm {
                dex: pos[0].clone(),
                class_desc: pos[1].clone(),
            },
        }),
        _ => Err(RvError::invalid_argument(
            "disasm: expected <dex-file> <class-descriptor>".to_string(),
        )),
    }
}

fn parse_dex_info(rest: &[String]) -> Result<Cli> {
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(Cli {
            command: CliCommand::Help,
        });
    }
    let (file, json) = parse_file_and_json(rest, "dex-info")?;
    Ok(Cli {
        command: CliCommand::DexInfo { file, json },
    })
}

fn parse_analyze(rest: &[String]) -> Result<Cli> {
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(Cli {
            command: CliCommand::Help,
        });
    }
    let (file, json) = parse_file_and_json(rest, "analyze")?;
    Ok(Cli {
        command: CliCommand::Analyze { file, json },
    })
}

fn parse_file_and_json(rest: &[String], cmd: &str) -> Result<(String, bool)> {
    let mut file: Option<String> = None;
    let mut json = false;
    for arg in rest {
        match arg.as_str() {
            "--json" => {
                if json {
                    return Err(RvError::invalid_argument("duplicate --json flag"));
                }
                json = true;
            }
            s if s.starts_with('-') && s.len() > 1 => {
                return Err(RvError::invalid_argument(format!(
                    "{cmd}: unknown option '{s}'"
                )));
            }
            s => {
                if file.is_some() {
                    return Err(RvError::invalid_argument(format!(
                        "{cmd}: unexpected extra argument '{s}'"
                    )));
                }
                file = Some(s.to_string());
            }
        }
    }
    match file {
        Some(f) => Ok((f, json)),
        None => Err(RvError::invalid_argument(format!(
            "{cmd}: missing <file> argument"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parse_analyze_plain_and_json() {
        assert!(matches!(
            parse(&args(&["analyze", "a.apk"])).unwrap().command,
            CliCommand::Analyze { json: false, .. }
        ));
        assert!(matches!(
            parse(&args(&["analyze", "a.apk", "--json"]))
                .unwrap()
                .command,
            CliCommand::Analyze { json: true, .. }
        ));
        // --json before the file also works
        assert!(matches!(
            parse(&args(&["analyze", "--json", "a.apk"]))
                .unwrap()
                .command,
            CliCommand::Analyze { json: true, .. }
        ));
    }

    #[test]
    fn parse_disasm_and_dex_info() {
        assert!(matches!(
            parse(&args(&["disasm", "a.dex", "LTest;"]))
                .unwrap()
                .command,
            CliCommand::Disasm { .. }
        ));
        assert!(parse(&args(&["disasm", "a.dex"])).is_err());
        assert!(parse(&args(&["disasm", "a.dex", "LTest;", "extra"])).is_err());
        assert!(matches!(
            parse(&args(&["dex-info", "a.dex", "--json"]))
                .unwrap()
                .command,
            CliCommand::DexInfo { json: true, .. }
        ));
    }

    #[test]
    fn parse_help_and_version() {
        assert_eq!(parse(&args(&[])).unwrap().command, CliCommand::Help);
        assert_eq!(parse(&args(&["--help"])).unwrap().command, CliCommand::Help);
        assert_eq!(parse(&args(&["-h"])).unwrap().command, CliCommand::Help);
        assert_eq!(
            parse(&args(&["--version"])).unwrap().command,
            CliCommand::Version
        );
        assert_eq!(parse(&args(&["-V"])).unwrap().command, CliCommand::Version);
    }

    #[test]
    fn parse_errors_are_errors_not_panics() {
        assert!(parse(&args(&["analyze"])).is_err());
        assert!(parse(&args(&["analyze", "a", "b"])).is_err());
        assert!(parse(&args(&["analyze", "a", "--bogus"])).is_err());
        assert!(parse(&args(&["analyze", "a", "--json", "--json"])).is_err());
        assert!(parse(&args(&["frobnicate"])).is_err());
        assert!(parse(&args(&["analyze", "-"])).is_ok()); // single dash treated as file name
    }

    #[test]
    fn parse_sign_v3_and_keygen_dsa() {
        match parse(&args(&[
            "sign",
            "in.apk",
            "out.apk",
            "--key",
            "k.der",
            "--cert",
            "c.der",
            "--with-v3",
            "--min-sdk",
            "28",
            "--max-sdk=34",
            "--alg=verity-rsa-sha256",
        ]))
        .unwrap()
        .command
        {
            CliCommand::Sign {
                with_v3,
                min_sdk,
                max_sdk,
                signature_alg,
                ..
            } => {
                assert!(with_v3);
                assert_eq!(min_sdk, 28);
                assert_eq!(max_sdk, 34);
                assert_eq!(signature_alg, "verity-rsa-sha256");
            }
            other => panic!("expected Sign, got {other:?}"),
        }
        // mutually exclusive scheme flags
        assert!(parse(&args(&[
            "sign",
            "in.apk",
            "out.apk",
            "--key",
            "k",
            "--cert",
            "c",
            "--v2-only",
            "--v3-only",
        ]))
        .is_err());
        assert!(parse(&args(&[
            "sign",
            "in.apk",
            "out.apk",
            "--key",
            "k",
            "--cert",
            "c",
            "--min-sdk",
            "30",
            "--max-sdk",
            "28",
        ]))
        .is_err());
        match parse(&args(&[
            "keygen",
            "--key-out",
            "k.der",
            "--cert-out",
            "c.der",
            "--dsa",
        ]))
        .unwrap()
        .command
        {
            CliCommand::Keygen { dsa, ec, .. } => {
                assert!(dsa);
                assert!(!ec);
            }
            other => panic!("expected Keygen, got {other:?}"),
        }
        assert!(parse(&args(&[
            "keygen",
            "--key-out",
            "k",
            "--cert-out",
            "c",
            "--ec",
            "--dsa",
        ]))
        .is_err());
    }

    #[test]
    fn usage_mentions_analyze() {
        assert!(usage().contains("analyze"));
        assert!(usage().contains(VERSION));
    }
}
