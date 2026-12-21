use std::fmt::Write as _;

/// Fast pure-Rust Smali -> pseudo-Java / pseudo-C / pseudo-Python transpiler.
/// Gives instant readable output in all 3 languages with zero JVM overhead.
pub fn transpile_smali(smali: &str, target: &str) -> String {
    let lang = target.trim().to_ascii_lowercase();
    match lang.as_str() {
        "py" | "python" => to_python(smali),
        "c" | "cpp" | "c++" => to_c(smali),
        _ => to_java(smali),
    }
}

fn clean_type(desc: &str) -> String {
    let d = desc.trim();
    match d {
        "V" => "void".to_string(),
        "Z" => "boolean".to_string(),
        "B" => "byte".to_string(),
        "S" => "short".to_string(),
        "C" => "char".to_string(),
        "I" => "int".to_string(),
        "J" => "long".to_string(),
        "F" => "float".to_string(),
        "D" => "double".to_string(),
        _ if d.starts_with('[') => format!("{}[]", clean_type(&d[1..])),
        _ if d.starts_with('L') && d.ends_with(';') => {
            d[1..d.len() - 1].rsplit('/').next().unwrap_or(d).to_string()
        }
        _ => d.to_string(),
    }
}

fn to_java(smali: &str) -> String {
    let mut out = String::with_capacity(smali.len());
    out.push_str("// [Rust Manager] Fast Smali -> Java View\n");
    let mut in_method = false;
    for raw in smali.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(".line") || line.starts_with(".registers") || line.starts_with(".locals") {
            continue;
        }
        if let Some(rest) = line.strip_prefix(".class ") {
            let cls = rest.split_whitespace().last().unwrap_or("Unknown");
            let _ = writeln!(out, "public class {} {{", clean_type(cls));
        } else if let Some(rest) = line.strip_prefix(".super ") {
            let _ = writeln!(out, "    // extends {}", clean_type(rest));
        } else if let Some(rest) = line.strip_prefix(".field ") {
            let _ = writeln!(out, "    // field: {rest}");
        } else if let Some(rest) = line.strip_prefix(".method ") {
            let sig = rest.split_whitespace().last().unwrap_or("method()V");
            let name = sig.split('(').next().unwrap_or(sig);
            let ret = sig.rsplit(')').next().unwrap_or("V");
            let _ = writeln!(out, "\n    public {} {name}(...) {{", clean_type(ret));
            in_method = true;
        } else if line == ".end method" {
            out.push_str("    }\n");
            in_method = false;
        } else if in_method {
            let _ = writeln!(out, "        {}", translate_stmt(line, ";"));
        }
    }
    out.push_str("}\n");
    out
}

fn to_c(smali: &str) -> String {
    let mut out = String::with_capacity(smali.len());
    out.push_str("/* [Rust Manager] Fast Smali -> Pseudo-C View */\n#include <stdint.h>\n#include <stdbool.h>\n\n");
    let mut in_method = false;
    for raw in smali.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(".line") || line.starts_with(".registers") || line.starts_with(".locals") {
            continue;
        }
        if let Some(rest) = line.strip_prefix(".class ") {
            let cls = rest.split_whitespace().last().unwrap_or("Unknown");
            let _ = writeln!(out, "// Class: {}", clean_type(cls));
        } else if let Some(rest) = line.strip_prefix(".method ") {
            let sig = rest.split_whitespace().last().unwrap_or("fn()V");
            let name = sig.split('(').next().unwrap_or(sig).replace('<', "_").replace('>', "_");
            let ret = match sig.rsplit(')').next().unwrap_or("V") {
                "Z" => "bool",
                "I" => "int32_t",
                "J" => "int64_t",
                "F" => "float",
                "D" => "double",
                "V" => "void",
                _ => "void*",
            };
            let _ = writeln!(out, "\n{ret} {name}(void* self /*, args... */) {{");
            in_method = true;
        } else if line == ".end method" {
            out.push_str("}\n");
            in_method = false;
        } else if in_method {
            let _ = writeln!(out, "    {}", translate_stmt(line, ";"));
        }
    }
    out
}

fn to_python(smali: &str) -> String {
    let mut out = String::with_capacity(smali.len());
    out.push_str("# [Rust Manager] Fast Smali -> Pseudo-Python View\n\n");
    let mut in_method = false;
    let mut has_body = false;
    for raw in smali.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(".line") || line.starts_with(".registers") || line.starts_with(".locals") {
            continue;
        }
        if let Some(rest) = line.strip_prefix(".class ") {
            let cls = rest.split_whitespace().last().unwrap_or("Unknown");
            let _ = writeln!(out, "class {}:", clean_type(cls));
        } else if let Some(rest) = line.strip_prefix(".method ") {
            let sig = rest.split_whitespace().last().unwrap_or("fn()V");
            let name = sig.split('(').next().unwrap_or(sig).replace('<', "_").replace('>', "_");
            let _ = writeln!(out, "\n    def {name}(self, *args):");
            in_method = true;
            has_body = false;
        } else if line == ".end method" {
            if !has_body {
                out.push_str("        pass\n");
            }
            in_method = false;
        } else if in_method {
            has_body = true;
            let _ = writeln!(out, "        {}", translate_stmt(line, ""));
        }
    }
    out
}

fn translate_stmt(line: &str, semi: &str) -> String {
    if line == "return-void" {
        return format!("return{semi}");
    }
    if let Some(r) = line.strip_prefix("return ") {
        return format!("return {r}{semi}");
    }
    if let Some(r) = line.strip_prefix("return-object ") {
        return format!("return {r}{semi}");
    }
    if let Some(rest) = line.strip_prefix("const-string ") {
        if let Some((reg, val)) = rest.split_once(',') {
            return format!("{} = {}{semi}", reg.trim(), val.trim());
        }
    }
    if let Some(rest) = line.strip_prefix("const/4 ").or_else(|| line.strip_prefix("const/16 ")).or_else(|| line.strip_prefix("const ")) {
        if let Some((reg, val)) = rest.split_once(',') {
            return format!("{} = {}{semi}", reg.trim(), val.trim());
        }
    }
    if line.starts_with("invoke-") {
        if let Some((_, call)) = line.split_once("}, ") {
            return format!("{call}{semi}");
        }
    }
    if semi.is_empty() {
        format!("# {line}")
    } else {
        format!("// {line}")
    }
}
