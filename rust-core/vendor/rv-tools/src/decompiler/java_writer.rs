use crate::decompiler::cfg::Cfg;
use crate::decompiler::ir::{lower_body, Cond, Expr, MethodContext};
use crate::decompiler::ssa;
use crate::decompiler::structurer::{structure, SStmt};
use crate::decompiler::types;
use crate::dex::DexFile;
use crate::error::{Result, RvError};
use std::collections::{HashMap, HashSet};

pub fn java_var_name(ssa_name: &str) -> String {
    // SSA versioned names like v3_1 / p0_2 / __result_1: first version
    // keeps the base name, later versions keep the suffix.
    if let Some((base, ver)) = ssa_name.rsplit_once('_') {
        if ver.chars().all(|c| c.is_ascii_digit()) && !ver.is_empty() {
            if ver == "1" {
                return base.to_string();
            }
            return ssa_name.to_string();
        }
    }
    ssa_name.to_string()
}

fn base_var(ssa_name: &str) -> String {
    if let Some((base, ver)) = ssa_name.rsplit_once('_') {
        if !ver.is_empty() && ver.chars().all(|c| c.is_ascii_digit()) {
            return base.to_string();
        }
    }
    ssa_name.to_string()
}

fn escape_java_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

struct Writer<'a> {
    var_types: &'a HashMap<String, String>,
    declared: HashSet<String>,
}

impl<'a> Writer<'a> {
    fn ty_of(&self, ssa_name: &str) -> Option<String> {
        self.var_types.get(&base_var(ssa_name)).cloned()
    }
    fn declare_type(&self, explicit: &Option<String>, expr: &Expr, dest: &str) -> String {
        if let Some(t) = explicit {
            return t.clone();
        }
        if let Some(t) = crate::decompiler::ir::java_type_of_expr(expr, self.var_types) {
            return t;
        }
        let _ = dest;
        "var".to_string()
    }

    fn expr(&self, e: &Expr) -> String {
        match e {
            Expr::Reg(v) => java_var_name(v),
            Expr::Lit(s) => s.clone(),
            Expr::StringLit(s) => escape_java_string(s),
            Expr::TypeLit(t) => format!("{t}.class"),
            Expr::NullLit => "null".to_string(),
            Expr::Result => "/*result*/ null".to_string(),
            Expr::CatchException => "e".to_string(),
            Expr::FieldGet { target, field, .. } => {
                let t = self.expr(target);
                if t == "this" {
                    field.clone()
                } else {
                    format!("{t}.{field}")
                }
            }
            Expr::StaticGet {
                owner_java, field, ..
            } => format!("{owner_java}.{field}"),
            Expr::Call {
                kind,
                target,
                owner_java,
                method,
                args,
                ..
            } => {
                let arg_strs: Vec<String> = args.iter().map(|a| self.expr(a)).collect();
                let joined = arg_strs.join(", ");
                let simple_owner = owner_java
                    .rsplit('.')
                    .next()
                    .unwrap_or(owner_java)
                    .to_string();
                match kind {
                    crate::decompiler::ir::CallKind::Static => {
                        format!("{owner_java}.{method}({joined})")
                    }
                    crate::decompiler::ir::CallKind::Super => {
                        let _ = simple_owner;
                        format!("super.{method}({joined})")
                    }
                    crate::decompiler::ir::CallKind::Direct if method == "<init>" => {
                        format!("new {owner_java}({joined})")
                    }
                    crate::decompiler::ir::CallKind::Custom => format!("{method}({joined})"),
                    _ => match target {
                        Some(t) => {
                            let ts = self.expr(t);
                            if ts == "this" {
                                format!("{method}({joined})")
                            } else {
                                format!("{ts}.{method}({joined})")
                            }
                        }
                        None => format!("{method}({joined})"),
                    },
                }
            }
            Expr::New { java_type, args } => {
                let joined: Vec<String> = args.iter().map(|a| self.expr(a)).collect();
                format!("new {java_type}({})", joined.join(", "))
            }
            Expr::NewArray {
                java_type,
                elements,
            } => {
                let base = java_type.strip_suffix("[]").unwrap_or(java_type);
                let joined: Vec<String> = elements.iter().map(|a| self.expr(a)).collect();
                format!("new {base}[]{{{}}}", joined.join(", "))
            }
            Expr::ArrayData {
                java_type,
                elements,
            } => {
                let base = java_type.strip_suffix("[]").unwrap_or(java_type);
                let joined: Vec<String> = elements.iter().map(|a| self.expr(a)).collect();
                format!("new {base}[]{{{}}}", joined.join(", "))
            }
            Expr::NewArraySized { java_type, size } => {
                let base = java_type.strip_suffix("[]").unwrap_or(java_type);
                format!("new {base}[{}]", self.expr(size))
            }
            Expr::ArrayGet { array, index, .. } => {
                format!("{}[{}]", self.expr(array), self.expr(index))
            }
            Expr::ArrayLength(inner) => format!("{}.length", self.expr(inner)),
            Expr::Cast { java_type, expr } => format!("(({java_type}) {})", self.expr(expr)),
            Expr::BinOp {
                op, left, right, ..
            } => format!("({} {} {})", self.expr(left), op, self.expr(right)),
            Expr::UnOp { op, expr } => {
                if op.is_empty() {
                    self.expr(expr)
                } else {
                    format!("({op}{})", self.expr(expr))
                }
            }
            Expr::Compare { kind, left, right } => {
                let _ = kind;
                format!(
                    "({} < {} ? -1 : ({} == {} ? 0 : 1))",
                    self.expr(left),
                    self.expr(right),
                    self.expr(left),
                    self.expr(right)
                )
            }
            Expr::InstanceOf { expr, java_type } => {
                format!("({} instanceof {} ? 1 : 0)", self.expr(expr), java_type)
            }
        }
    }

    fn cond(&self, c: &Cond) -> String {
        match c {
            Cond::Compare { left, op, right } => {
                format!("{} {} {}", self.expr(left), op, self.expr(right))
            }
            Cond::TestZero { expr, op } => format!("{} {} 0", self.expr(expr), op),
            Cond::FromCmp { compare, test } => {
                if let Expr::Compare { left, right, .. } = &**compare {
                    let op = match test.as_str() {
                        "eq" => "==",
                        "ne" => "!=",
                        "lt" => "<",
                        "ge" => ">=",
                        "gt" => ">",
                        "le" => "<=",
                        _ => "!=",
                    };
                    format!("{} {} {}", self.expr(left), op, self.expr(right))
                } else {
                    format!("{} != 0", self.expr(compare))
                }
            }
        }
    }

    fn stmts(&mut self, body: &[SStmt], indent: usize, out: &mut String) {
        let pad = "    ".repeat(indent);
        for s in body {
            self.stmt(s, indent, out);
            let _ = &pad;
        }
    }

    fn stmt(&mut self, s: &SStmt, indent: usize, out: &mut String) {
        let pad = "    ".repeat(indent);
        match s {
            SStmt::Assign { dest, expr, ty } => {
                let name = java_var_name(dest);
                let value = self.expr(expr);
                if self.declared.contains(&name) {
                    out.push_str(&format!("{pad}{name} = {value};\n"));
                } else {
                    self.declared.insert(name.clone());
                    let dtype = self.declare_type(ty, expr, dest);
                    out.push_str(&format!("{pad}{dtype} {name} = {value};\n"));
                }
            }
            SStmt::Decl { var, ty } => {
                let name = java_var_name(var);
                if !self.declared.contains(&name) {
                    self.declared.insert(name.clone());
                    let dtype = ty
                        .clone()
                        .unwrap_or_else(|| self.ty_of(var).unwrap_or_else(|| "var".to_string()));
                    out.push_str(&format!("{pad}{dtype} {name};\n"));
                }
            }
            SStmt::Invoke { expr } => {
                out.push_str(&format!("{pad}{};\n", self.expr(expr)));
            }
            SStmt::Return(None) => out.push_str(&format!("{pad}return;\n")),
            SStmt::Return(Some(e)) => {
                out.push_str(&format!("{pad}return {};\n", self.expr(e)));
            }
            SStmt::Throw(e) => out.push_str(&format!("{pad}throw {};\n", self.expr(e))),
            SStmt::ArraySet {
                array,
                index,
                value,
            } => {
                out.push_str(&format!(
                    "{pad}{}[{}] = {};\n",
                    self.expr(array),
                    self.expr(index),
                    self.expr(value)
                ));
            }
            SStmt::FieldSet {
                target,
                field,
                value,
                ..
            } => {
                let t = self.expr(target);
                if t == "this" {
                    out.push_str(&format!("{pad}{field} = {};\n", self.expr(value)));
                } else {
                    out.push_str(&format!("{pad}{t}.{field} = {};\n", self.expr(value)));
                }
            }
            SStmt::StaticSet {
                owner_java,
                field,
                value,
            } => {
                out.push_str(&format!(
                    "{pad}{owner_java}.{field} = {};\n",
                    self.expr(value)
                ));
            }
            SStmt::Synchronized { expr, body } => {
                out.push_str(&format!("{pad}synchronized ({}) {{\n", self.expr(expr)));
                self.stmts(body, indent + 1, out);
                out.push_str(&format!("{pad}}}\n"));
            }
            SStmt::MonitorEnter(e) => {
                out.push_str(&format!("{pad}/* monitor-enter {} */\n", self.expr(e)));
            }
            SStmt::MonitorExit(e) => {
                out.push_str(&format!("{pad}/* monitor-exit {} */\n", self.expr(e)));
            }
            SStmt::If {
                cond,
                then_body,
                else_body,
            } => {
                out.push_str(&format!("{pad}if ({}) {{\n", self.cond(cond)));
                self.stmts(then_body, indent + 1, out);
                if else_body.is_empty() {
                    out.push_str(&format!("{pad}}}\n"));
                } else {
                    out.push_str(&format!("{pad}}} else {{\n"));
                    self.stmts(else_body, indent + 1, out);
                    out.push_str(&format!("{pad}}}\n"));
                }
            }
            SStmt::While { cond, body } => {
                out.push_str(&format!("{pad}while ({}) {{\n", self.cond(cond)));
                self.stmts(body, indent + 1, out);
                out.push_str(&format!("{pad}}}\n"));
            }
            SStmt::DoWhile { body, cond } => {
                out.push_str(&format!("{pad}do {{\n"));
                self.stmts(body, indent + 1, out);
                out.push_str(&format!("{pad}}} while ({});\n", self.cond(cond)));
            }
            SStmt::Switch { expr, cases } => {
                out.push_str(&format!("{pad}switch ({}) {{\n", self.expr(expr)));
                for (keys, body) in cases {
                    for k in keys {
                        out.push_str(&format!("{}case {}:\n", "    ".repeat(indent + 1), k));
                    }
                    if !body.is_empty() {
                        self.stmts(body, indent + 2, out);
                        let ends_control = matches!(
                            body.last(),
                            Some(
                                SStmt::Return(_)
                                    | SStmt::Throw(_)
                                    | SStmt::Goto(_)
                                    | SStmt::While { .. }
                                    | SStmt::DoWhile { .. }
                            )
                        );
                        if !ends_control {
                            out.push_str(&format!("{}break;\n", "    ".repeat(indent + 1)));
                        }
                    }
                }
                out.push_str(&format!("{pad}}}\n"));
            }
            SStmt::TryCatch { body, catches } => {
                out.push_str(&format!("{pad}try {{\n"));
                self.stmts(body, indent + 1, out);
                out.push_str(&format!("{pad}}}\n"));
                for (ty, var, cbody) in catches {
                    let cty = ty
                        .as_ref()
                        .map(|t| crate::decompiler::types::descriptor_to_java(t))
                        .unwrap_or_else(|| "java.lang.Throwable".to_string());
                    let vname = java_var_name(var);
                    self.declared.insert(vname.clone());
                    out.push_str(&format!("{pad}catch ({cty} {vname}) {{\n"));
                    self.stmts(cbody, indent + 1, out);
                    out.push_str(&format!("{pad}}}\n"));
                }
            }
            SStmt::Goto(label) => {
                out.push_str(&format!("{pad}goto {label};\n"));
            }
            SStmt::CondGoto { cond, target } => {
                out.push_str(&format!("{pad}if ({}) goto {target};\n", self.cond(cond)));
            }
            SStmt::Label(label) => {
                out.push_str(&format!("{pad}{label}:\n"));
            }
        }
    }
}

fn access_modifiers(flags: u32, is_method: bool) -> String {
    let mut parts: Vec<String> = Vec::new();
    if flags & 0x1 != 0 {
        parts.push("public".into());
    } else if flags & 0x2 != 0 {
        parts.push("private".into());
    } else if flags & 0x4 != 0 {
        parts.push("protected".into());
    }
    if flags & 0x8 != 0 {
        parts.push("static".into());
    }
    if flags & 0x10 != 0 {
        parts.push("final".into());
    }
    if is_method {
        if flags & 0x20 != 0 {
            parts.push("synchronized".into());
        }
        if flags & 0x100 != 0 {
            parts.push("native".into());
        }
        if flags & 0x400 != 0 {
            parts.push("abstract".into());
        }
        if flags & 0x800 != 0 {
            parts.push("strictfp".into());
        }
    } else {
        if flags & 0x40 != 0 {
            parts.push("volatile".into());
        }
        if flags & 0x80 != 0 {
            parts.push("transient".into());
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("{} ", parts.join(" "))
    }
}

/// Decompile one class from a DEX file to Java-like source text.
pub fn decompile_class(dex: &DexFile, class_index: usize) -> Result<String> {
    let def = dex
        .class_defs
        .get(class_index)
        .ok_or_else(|| RvError::invalid_data(format!("class index {class_index} out of range")))?;
    let class_desc = dex.type_name(def.class_idx)?.to_string();
    let class_java = types::descriptor_to_java(&class_desc);
    let simple_name = class_java
        .rsplit('.')
        .next()
        .unwrap_or(&class_java)
        .to_string();
    let package = match class_java.rfind('.') {
        Some(pos) => &class_java[..pos],
        None => "",
    };
    let mut out = String::new();
    out.push_str("// Decompiled by rv (RV-Tools)\n");
    if !package.is_empty() {
        out.push_str(&format!("package {package};\n\n"));
    }
    let is_interface = def.access_flags & 0x200 != 0;
    let is_enum = def.access_flags & 0x4000 != 0;
    let is_annotation = def.access_flags & 0x2000 != 0;
    let kind_word = if is_annotation {
        "@interface"
    } else if is_interface {
        "interface"
    } else if is_enum {
        "enum"
    } else {
        "class"
    };
    let class_mods = access_modifiers(def.access_flags, false);
    let class_mods = class_mods
        .replace("volatile ", "")
        .replace("transient ", "");
    out.push_str(&format!("{class_mods}{kind_word} {simple_name}"));
    if let Some(sup) = def.superclass_idx {
        let sup_java = types::descriptor_to_java(dex.type_name(sup)?);
        if sup_java != "java.lang.Object" && !is_interface {
            out.push_str(&format!(" extends {sup_java}"));
        }
    }
    let ifaces: Vec<String> = def
        .interfaces
        .iter()
        .filter_map(|i| dex.type_name(*i as u32).ok())
        .map(types::descriptor_to_java)
        .collect();
    if !ifaces.is_empty() {
        if is_interface {
            out.push_str(&format!(" extends {}", ifaces.join(", ")));
        } else {
            out.push_str(&format!(" implements {}", ifaces.join(", ")));
        }
    }
    out.push_str(" {\n");

    let cdata = dex.class_data(class_index)?;
    for f in cdata
        .static_fields
        .iter()
        .chain(cdata.instance_fields.iter())
    {
        let fid = dex.fields.get(f.field_idx as usize).ok_or_else(|| {
            RvError::invalid_data(format!("field index {} out of range", f.field_idx))
        })?;
        let name = dex.string(fid.name_idx)?;
        let ty = types::descriptor_to_java(dex.type_name(fid.type_idx as u32)?);
        let mods = access_modifiers(f.access_flags, false);
        out.push_str(&format!("    {mods}{ty} {name};\n"));
    }

    for m in cdata
        .direct_methods
        .iter()
        .chain(cdata.virtual_methods.iter())
    {
        let mid = dex.methods.get(m.method_idx as usize).ok_or_else(|| {
            RvError::invalid_data(format!("method index {} out of range", m.method_idx))
        })?;
        let mname = dex.string(mid.name_idx)?.to_string();
        let proto = dex.protos.get(mid.proto_idx as usize).ok_or_else(|| {
            RvError::invalid_data(format!("proto index {} out of range", mid.proto_idx))
        })?;
        let params_desc: Vec<String> = proto
            .parameters
            .iter()
            .filter_map(|p| dex.type_name(*p as u32).ok().map(|s| s.to_string()))
            .collect();
        let ret_desc = dex.type_name(proto.return_type_idx)?.to_string();
        let is_constructor = mname == "<init>";
        let mods = access_modifiers(m.access_flags, true);
        let is_static = m.access_flags & 0x8 != 0;
        // debug param names (excluding `this`)
        let mut param_names: Vec<Option<String>> = vec![None; params_desc.len()];
        let mut code_opt = None;
        if m.code_off != 0 {
            if let Ok(code) = dex.code_for(m) {
                if let Ok(dbg) = dex.debug_for(&code) {
                    for (i, n) in dbg.parameter_names.iter().enumerate() {
                        if let Some(si) = n {
                            if let Ok(s) = dex.string(*si) {
                                if i < param_names.len() {
                                    param_names[i] = Some(s.to_string());
                                }
                            }
                        }
                    }
                }
                code_opt = Some(code);
            }
        }
        let mut param_decls: Vec<String> = Vec::new();
        for (i, pd) in params_desc.iter().enumerate() {
            let ty = types::descriptor_to_java(pd);
            let pname = param_names[i].clone().unwrap_or_else(|| format!("p{i}"));
            let ty =
                if i + 1 == params_desc.len() && m.access_flags & 0x80 != 0 && ty.ends_with("[]") {
                    format!("{}...", &ty[..ty.len() - 2])
                } else {
                    ty
                };
            param_decls.push(format!("{ty} {pname}"));
        }
        let header = if is_constructor {
            format!("    {mods}{simple_name}({})", param_decls.join(", "))
        } else {
            format!(
                "    {mods}{} {}({})",
                types::descriptor_to_java(&ret_desc),
                mname,
                param_decls.join(", ")
            )
        };
        if let Some(code) = code_opt {
            let dis = crate::smali::disassembler::disassemble(dex, &code)?;
            let ctx = MethodContext {
                registers: code.registers_size as usize,
                ins_size: code.ins_size as usize,
                is_static,
                this_desc: if is_static {
                    None
                } else {
                    Some(class_desc.clone())
                },
                params: params_desc.clone(),
                ret_desc: ret_desc.clone(),
                param_names: param_names.clone(),
            };
            #[allow(clippy::type_complexity)]
            let tries_in: Vec<(String, String, Vec<(Option<String>, String)>)> = dis
                .tries
                .iter()
                .map(|t| {
                    (
                        t.start_label.clone(),
                        t.end_label.clone(),
                        t.catches
                            .iter()
                            .map(|(ty, l)| (ty.clone(), l.clone()))
                            .collect(),
                    )
                })
                .collect();
            let lowered = lower_body(&dis.items, &ctx, &tries_in)?;
            let cfg = Cfg::build(&lowered.items)?;
            let mut params_vars: Vec<String> = Vec::new();
            if !is_static {
                params_vars.push("this".to_string());
            }
            for (i, _) in params_desc.iter().enumerate() {
                params_vars.push(param_names[i].clone().unwrap_or_else(|| format!("p{i}")));
            }
            let ssa_fn = ssa::rename(&cfg, &params_vars);
            let structured = structure(&ssa_fn, &cfg, &lowered.tries, lowered.var_types.clone());
            let mut writer = Writer {
                var_types: &lowered.var_types,
                declared: HashSet::new(),
            };
            // parameters are already declared in the signature
            for pv in &params_vars {
                writer.declared.insert(java_var_name(&format!("{pv}_1")));
                writer.declared.insert(pv.clone());
            }
            writer.declared.insert("this".to_string());
            out.push_str(&format!("{header} {{\n"));
            let mut body_text = String::new();
            writer.stmts(&structured, 2, &mut body_text);
            out.push_str(&body_text);
            out.push_str("    }\n");
        } else {
            out.push_str(&format!("{header};\n"));
        }
    }
    out.push_str("}\n");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decompile_class_with_loops_and_try() {
        let src = ".class public LTest;\n\
                   .super Ljava/lang/Object;\n\n\
                   .field public count:I\n\n\
                   .method public static sum(I)I\n\
                   \x20   .registers 3\n\
                   \x20   const/4 v0, 0x0\n\
                   \x20   :loop_start\n\
                   \x20   if-lez p0, :loop_end\n\
                   \x20   add-int v0, v0, p0\n\
                   \x20   add-int/lit8 p0, p0, -0x1\n\
                   \x20   goto :loop_start\n\
                   \x20   :loop_end\n\
                   \x20   return v0\n\
                   .end method\n\n\
                   .method public static max(II)I\n\
                   \x20   .registers 2\n\
                   \x20   if-gt p0, p1, :return_p0\n\
                   \x20   return p1\n\
                   \x20   :return_p0\n\
                   \x20   return p0\n\
                   .end method\n\n\
                   .method public static sync()V\n\
                   \x20   .registers 1\n\
                   \x20   const-class v0, LTest;\n\
                   \x20   monitor-enter v0\n\
                   \x20   monitor-exit v0\n\
                   \x20   return-void\n\
                   .end method\n\n\
                   .method public static parseIt(Ljava/lang/String;)I\n\
                   \x20   .registers 3\n\
                   \x20   :try_start\n\
                   \x20   invoke-static {p0}, Ljava/lang/Integer;->parseInt(Ljava/lang/String;)I\n\
                   \x20   move-result v0\n\
                   \x20   goto :try_end\n\
                   \x20   :catch_0\n\
                   \x20   move-exception v1\n\
                   \x20   const/4 v0, -0x1\n\
                   \x20   :try_end\n\
                   \x20   return v0\n\
                   \x20   .catch Ljava/lang/Exception; {:try_start .. :try_end} :catch_0\n\
                   .end method\n";
        let file = crate::smali::parser::parse_smali_file(src).unwrap();
        let dex_bytes = crate::apk::build::build_dex(&[file]).unwrap();
        let dex = crate::dex::DexFile::parse(&dex_bytes).unwrap();
        let java = decompile_class(&dex, 0).unwrap();
        assert!(java.contains("class Test"), "{java}");
        assert!(java.contains("public int count;"), "{java}");
        assert!(java.contains("while ("), "expected a while loop:\n{java}");
        assert!(java.contains("if ("), "expected an if:\n{java}");
        assert!(java.contains("try {"), "expected try:\n{java}");
        assert!(
            java.contains("catch (java.lang.Exception"),
            "expected catch:\n{java}"
        );
        assert!(
            java.contains("Integer.parseInt"),
            "expected fused invoke:\n{java}"
        );
        assert!(
            java.contains("synchronized ("),
            "expected synchronized block:\n{java}"
        );
    }

    #[test]
    fn var_name_mapping() {
        assert_eq!(java_var_name("v3_1"), "v3");
        assert_eq!(java_var_name("v3_2"), "v3_2");
        assert_eq!(java_var_name("p0"), "p0");
        assert_eq!(java_var_name("this"), "this");
        assert_eq!(java_var_name("__result_1"), "__result");
    }
}
