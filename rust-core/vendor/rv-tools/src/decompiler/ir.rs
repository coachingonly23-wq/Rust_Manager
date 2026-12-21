use crate::decompiler::types;
use crate::error::{Result, RvError};
use crate::smali::disassembler::fmt_literal;
use crate::smali::parser::{BodyItem, Insn, Operand, Payload};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Reg(String),
    Lit(String),
    StringLit(String),
    TypeLit(String),
    NullLit,
    Result,
    CatchException,
    FieldGet {
        target: Box<Expr>,
        field: String,
        ty: Option<String>,
    },
    StaticGet {
        owner_java: String,
        field: String,
        ty: Option<String>,
    },
    Call {
        kind: CallKind,
        target: Option<Box<Expr>>,
        owner_java: String,
        method: String,
        args: Vec<Expr>,
        ret_ty: Option<String>,
    },
    New {
        java_type: String,
        args: Vec<Expr>,
    },
    NewArray {
        java_type: String,
        elements: Vec<Expr>,
    },
    NewArraySized {
        java_type: String,
        size: Box<Expr>,
    },
    ArrayData {
        java_type: String,
        elements: Vec<Expr>,
    },
    ArrayGet {
        array: Box<Expr>,
        index: Box<Expr>,
        ty: Option<String>,
    },
    ArrayLength(Box<Expr>),
    Cast {
        java_type: String,
        expr: Box<Expr>,
    },
    BinOp {
        op: String,
        left: Box<Expr>,
        right: Box<Expr>,
        ty: Option<String>,
    },
    UnOp {
        op: String,
        expr: Box<Expr>,
    },
    Compare {
        kind: String,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    InstanceOf {
        expr: Box<Expr>,
        java_type: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallKind {
    Virtual,
    Super,
    Interface,
    Direct,
    Static,
    Polymorphic,
    Custom,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Cond {
    Compare {
        left: Expr,
        op: String,
        right: Expr,
    },
    TestZero {
        expr: Expr,
        op: String, // "==", "!=", "<", ">=", ">", "<="
    },
    FromCmp {
        compare: Box<Expr>,
        test: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub enum Stmt {
    Assign {
        dest: String,
        expr: Expr,
        ty: Option<String>,
    },
    Invoke {
        expr: Expr,
    },
    Return(Option<Expr>),
    Throw(Expr),
    ArraySet {
        array: Expr,
        index: Expr,
        value: Expr,
    },
    FieldSet {
        target: Expr,
        field: String,
        value: Expr,
        owner_java: String,
    },
    StaticSet {
        owner_java: String,
        field: String,
        value: Expr,
    },
    MonitorEnter(Expr),
    MonitorExit(Expr),
    Goto(String),
    CondBranch {
        cond: Cond,
        target: String,
    },
    Switch {
        expr: Expr,
        cases: Vec<(Vec<i64>, String)>,
    },
}

#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum FlatItem {
    Label(String),
    Stmt(Stmt),
}

#[derive(Debug, Clone, PartialEq)]
pub struct IrTry {
    pub start_label: String,
    pub end_label: String,
    pub catches: Vec<(Option<String>, String)>, // (java type or None catch-all, label)
}

#[derive(Debug, Clone)]
pub struct MethodContext {
    pub registers: usize,
    pub ins_size: usize,
    pub is_static: bool,
    pub this_desc: Option<String>,
    pub params: Vec<String>,
    pub ret_desc: String,
    pub param_names: Vec<Option<String>>,
}

#[derive(Debug, Clone)]
pub struct LoweredMethod {
    pub items: Vec<FlatItem>,
    pub tries: Vec<IrTry>,
    pub var_types: HashMap<String, String>,
    pub return_java: String,
}

pub fn java_type_of_expr(expr: &Expr, var_types: &HashMap<String, String>) -> Option<String> {
    match expr {
        Expr::Reg(v) => var_types.get(v).cloned(),
        Expr::Lit(_) => Some("int".to_string()),
        Expr::StringLit(_) => Some("java.lang.String".to_string()),
        Expr::TypeLit(_) => Some("java.lang.Class".to_string()),
        Expr::NullLit => Some("java.lang.Object".to_string()),
        Expr::FieldGet { ty, .. } => ty.clone(),
        Expr::StaticGet { ty, .. } => ty.clone(),
        Expr::Call { ret_ty, .. } => ret_ty.clone(),
        Expr::New { java_type, .. } => Some(java_type.clone()),
        Expr::NewArray { java_type, .. } => Some(java_type.clone()),
        Expr::NewArraySized { java_type, .. } => Some(java_type.clone()),
        Expr::ArrayData { java_type, .. } => Some(java_type.clone()),
        Expr::ArrayGet { ty, .. } => ty.clone(),
        Expr::Cast { java_type, .. } => Some(java_type.clone()),
        Expr::BinOp { ty, .. } => ty.clone(),
        Expr::Compare { .. } | Expr::InstanceOf { .. } | Expr::ArrayLength(_) => {
            Some("int".to_string())
        }
        Expr::UnOp { .. } => None,
        Expr::Result | Expr::CatchException => None,
    }
}

struct Lowerer {
    reg_names: HashMap<usize, String>,
    param_base: usize,
    var_types: HashMap<String, String>,
    items: Vec<FlatItem>,
    pending_invoke: Option<usize>, // index into items of Invoke stmt awaiting move-result
    pending_new: HashMap<String, usize>, // var -> items index of New assign
    move_origin: HashMap<String, String>, // copy dest var -> source var
    last_cmp: Option<(String, Expr)>, // var -> compare expr if last stmt was its assign
    payloads: HashMap<String, Payload>,
    ret_java: String,
}

impl Lowerer {
    fn var_of_regnum(&self, regnum: usize) -> String {
        self.reg_names
            .get(&regnum)
            .cloned()
            .unwrap_or_else(|| format!("v{regnum}"))
    }
    fn reg_expr(&self, op: &Operand) -> Result<Expr> {
        match op {
            Operand::Reg(n) => Ok(Expr::Reg(self.var_of_regnum(*n as usize))),
            Operand::ParamReg(n) => {
                Ok(Expr::Reg(self.var_of_regnum(self.param_base + *n as usize)))
            }
            other => Err(RvError::invalid_data(format!(
                "expected register operand, found {other:?}"
            ))),
        }
    }
    fn reg_var(&self, op: &Operand) -> Result<String> {
        match self.reg_expr(op)? {
            Expr::Reg(v) => Ok(v),
            _ => Err(RvError::invalid_data("expected register")),
        }
    }
    fn lit_expr(op: &Operand) -> Result<i64> {
        match op {
            Operand::Lit(v) => Ok(*v),
            other => Err(RvError::invalid_data(format!(
                "expected literal operand, found {other:?}"
            ))),
        }
    }
    fn emit(&mut self, stmt: Stmt) {
        // Track cmp fusion eligibility: only an Assign of a Compare
        // as the immediately preceding statement qualifies.
        match &stmt {
            Stmt::Assign { dest, expr, .. } => {
                if matches!(expr, Expr::Compare { .. }) {
                    self.last_cmp = Some((dest.clone(), expr.clone()));
                } else {
                    self.last_cmp = None;
                }
            }
            _ => {
                self.last_cmp = None;
            }
        }
        self.items.push(FlatItem::Stmt(stmt));
    }
    fn emit_assign(&mut self, dest: String, expr: Expr, ty: Option<String>) {
        if let Some(t) = &ty {
            self.var_types.insert(dest.clone(), t.clone());
        }
        self.emit(Stmt::Assign { dest, expr, ty });
    }
    fn regs_of(&self, op: &Operand) -> Result<Vec<Expr>> {
        match op {
            Operand::RegList(list) => {
                let mut out = Vec::new();
                for r in list {
                    let name = match r {
                        crate::smali::parser::RegOp::V(n) => self.var_of_regnum(*n as usize),
                        crate::smali::parser::RegOp::P(n) => {
                            self.var_of_regnum(self.param_base + *n as usize)
                        }
                    };
                    out.push(Expr::Reg(name));
                }
                Ok(out)
            }
            Operand::RegRange { first, count } => Ok((0..*count)
                .map(|k| Expr::Reg(self.var_of_regnum((*first + k) as usize)))
                .collect()),
            other => Err(RvError::invalid_data(format!(
                "expected register list, found {other:?}"
            ))),
        }
    }
    fn expr_ty(&self, e: &Expr) -> Option<String> {
        java_type_of_expr(e, &self.var_types)
    }

    fn lower_insn(&mut self, insn: &Insn) -> Result<()> {
        let op = insn.opcode;
        let m = insn.mnemonic.as_str();
        let ops = &insn.operands;
        let need = |n: usize| -> Result<()> {
            if ops.len() != n {
                Err(RvError::invalid_data(format!(
                    "{m}: expected {n} operands for decompilation, found {}",
                    ops.len()
                )))
            } else {
                Ok(())
            }
        };
        match op {
            0x00 => Ok(()), // nop (payloads handled as BodyItems)
            0x01..=0x09 => {
                need(2)?;
                let dest = self.reg_var(&ops[0])?;
                let src = self.reg_expr(&ops[1])?;
                let ty = self.expr_ty(&src);
                if let Expr::Reg(sv) = &src {
                    self.move_origin.insert(dest.clone(), sv.clone());
                }
                self.emit_assign(dest, src, ty);
                Ok(())
            }
            0x0A..=0x0C => {
                need(1)?;
                let dest = self.reg_var(&ops[0])?;
                // Fuse with the pending invoke statement if present.
                if let Some(idx) = self.pending_invoke.take() {
                    if let Some(FlatItem::Stmt(Stmt::Invoke { expr })) =
                        self.items.get(idx).cloned()
                    {
                        let ty = java_type_of_expr(&expr, &self.var_types);
                        self.items[idx] = FlatItem::Stmt(Stmt::Assign {
                            dest: dest.clone(),
                            expr,
                            ty: ty.clone(),
                        });
                        if let Some(t) = ty {
                            self.var_types.insert(dest, t);
                        }
                        self.last_cmp = None;
                        return Ok(());
                    }
                }
                let ty = if op == 0x0B {
                    Some("long".to_string())
                } else if op == 0x0C {
                    Some("java.lang.Object".to_string())
                } else {
                    Some("int".to_string())
                };
                self.emit_assign(dest, Expr::Result, ty);
                Ok(())
            }
            0x0D => {
                need(1)?;
                let dest = self.reg_var(&ops[0])?;
                self.emit_assign(dest, Expr::CatchException, None);
                Ok(())
            }
            0x0E => {
                self.pending_invoke = None;
                self.emit(Stmt::Return(None));
                Ok(())
            }
            0x0F..=0x11 => {
                need(1)?;
                let mut e = self.reg_expr(&ops[0])?;
                if self.ret_java != "void" {
                    if let Some(t) = self.expr_ty(&e) {
                        if t != self.ret_java {
                            e = Expr::Cast {
                                java_type: self.ret_java.clone(),
                                expr: Box::new(e),
                            };
                        }
                    }
                }
                self.emit(Stmt::Return(Some(e)));
                Ok(())
            }
            0x12 => {
                need(2)?;
                let dest = self.reg_var(&ops[0])?;
                let v = Self::lit_expr(&ops[1])?;
                self.emit_assign(dest, Expr::Lit(v.to_string()), Some("int".into()));
                Ok(())
            }
            0x13 | 0x14 => {
                need(2)?;
                let dest = self.reg_var(&ops[0])?;
                let v = Self::lit_expr(&ops[1])?;
                self.emit_assign(dest, Expr::Lit(fmt_literal(v)), Some("int".into()));
                Ok(())
            }
            0x15 => {
                need(2)?;
                let dest = self.reg_var(&ops[0])?;
                let v = Self::lit_expr(&ops[1])?;
                self.emit_assign(dest, Expr::Lit(fmt_literal(v)), Some("int".into()));
                Ok(())
            }
            0x16 | 0x17 => {
                need(2)?;
                let dest = self.reg_var(&ops[0])?;
                let v = Self::lit_expr(&ops[1])?;
                self.emit_assign(
                    dest,
                    Expr::Lit(format!("{}L", fmt_literal(v))),
                    Some("long".into()),
                );
                Ok(())
            }
            0x18 => {
                need(2)?;
                let dest = self.reg_var(&ops[0])?;
                let v = Self::lit_expr(&ops[1])?;
                self.emit_assign(
                    dest,
                    Expr::Lit(format!("0x{:x}L", v as u64)),
                    Some("long".into()),
                );
                Ok(())
            }
            0x19 => {
                need(2)?;
                let dest = self.reg_var(&ops[0])?;
                let v = Self::lit_expr(&ops[1])?;
                self.emit_assign(
                    dest,
                    Expr::Lit(format!("0x{:x}L", v as u64)),
                    Some("long".into()),
                );
                Ok(())
            }
            0x1A | 0x1B => {
                need(2)?;
                let dest = self.reg_var(&ops[0])?;
                match &ops[1] {
                    Operand::Str(s) => {
                        self.emit_assign(
                            dest,
                            Expr::StringLit(s.clone()),
                            Some("java.lang.String".into()),
                        );
                        Ok(())
                    }
                    other => Err(RvError::invalid_data(format!(
                        "const-string operand expected, found {other:?}"
                    ))),
                }
            }
            0x1C => {
                need(2)?;
                let dest = self.reg_var(&ops[0])?;
                match &ops[1] {
                    Operand::Type(t) => {
                        self.emit_assign(
                            dest,
                            Expr::TypeLit(types::descriptor_to_java(t)),
                            Some("java.lang.Class".into()),
                        );
                        Ok(())
                    }
                    other => Err(RvError::invalid_data(format!(
                        "const-class operand expected, found {other:?}"
                    ))),
                }
            }
            0x1D => {
                need(1)?;
                let e = self.reg_expr(&ops[0])?;
                self.emit(Stmt::MonitorEnter(e));
                Ok(())
            }
            0x1E => {
                need(1)?;
                let e = self.reg_expr(&ops[0])?;
                self.emit(Stmt::MonitorExit(e));
                Ok(())
            }
            0x1F => {
                need(2)?;
                let dest = self.reg_var(&ops[0])?;
                match &ops[1] {
                    Operand::Type(t) => {
                        let jt = types::descriptor_to_java(t);
                        self.emit_assign(
                            dest.clone(),
                            Expr::Cast {
                                java_type: jt.clone(),
                                expr: Box::new(Expr::Reg(dest)),
                            },
                            Some(jt),
                        );
                        Ok(())
                    }
                    other => Err(RvError::invalid_data(format!(
                        "check-cast operand expected, found {other:?}"
                    ))),
                }
            }
            0x20 => {
                need(3)?;
                let dest = self.reg_var(&ops[0])?;
                let e = self.reg_expr(&ops[1])?;
                match &ops[2] {
                    Operand::Type(t) => {
                        self.emit_assign(
                            dest,
                            Expr::InstanceOf {
                                expr: Box::new(e),
                                java_type: types::descriptor_to_java(t),
                            },
                            Some("int".into()),
                        );
                        Ok(())
                    }
                    other => Err(RvError::invalid_data(format!(
                        "instance-of operand expected, found {other:?}"
                    ))),
                }
            }
            0x21 => {
                need(2)?;
                let dest = self.reg_var(&ops[0])?;
                let e = self.reg_expr(&ops[1])?;
                self.emit_assign(dest, Expr::ArrayLength(Box::new(e)), Some("int".into()));
                Ok(())
            }
            0x22 => {
                need(2)?;
                let dest = self.reg_var(&ops[0])?;
                match &ops[1] {
                    Operand::Type(t) => {
                        let jt = types::descriptor_to_java(t);
                        let idx = self.items.len();
                        self.pending_new.insert(dest.clone(), idx);
                        self.emit_assign(
                            dest,
                            Expr::New {
                                java_type: jt.clone(),
                                args: Vec::new(),
                            },
                            Some(jt),
                        );
                        Ok(())
                    }
                    other => Err(RvError::invalid_data(format!(
                        "new-instance operand expected, found {other:?}"
                    ))),
                }
            }
            0x23 => {
                need(3)?;
                let dest = self.reg_var(&ops[0])?;
                let size = self.reg_expr(&ops[1])?;
                match &ops[2] {
                    Operand::Type(t) => {
                        let jt = types::descriptor_to_java(t);
                        let idx = self.items.len();
                        self.pending_new.insert(dest.clone(), idx);
                        self.emit_assign(
                            dest,
                            Expr::NewArraySized {
                                java_type: jt.clone(),
                                size: Box::new(size),
                            },
                            Some(format!("{jt}[]")),
                        );
                        Ok(())
                    }
                    other => Err(RvError::invalid_data(format!(
                        "new-array operand expected, found {other:?}"
                    ))),
                }
            }
            0x24 | 0x25 => {
                need(2)?;
                let elements = self.regs_of(&ops[0])?;
                match &ops[1] {
                    Operand::Type(t) => {
                        let jt = types::descriptor_to_java(t);
                        let expr = Expr::NewArray {
                            java_type: jt.clone(),
                            elements,
                        };
                        let idx = self.items.len();
                        self.emit(Stmt::Invoke { expr });
                        self.pending_invoke = Some(idx);
                        // move-result-object fusion handles the type
                        let _ = jt;
                        Ok(())
                    }
                    other => Err(RvError::invalid_data(format!(
                        "filled-new-array operand expected, found {other:?}"
                    ))),
                }
            }
            0x26 => {
                need(2)?;
                let dest = self.reg_var(&ops[0])?;
                let label = match &ops[1] {
                    Operand::Label(l) => l.clone(),
                    other => {
                        return Err(RvError::invalid_data(format!(
                            "fill-array-data operand expected, found {other:?}"
                        )))
                    }
                };
                let elements = match self.payloads.get(&label) {
                    Some(Payload::ArrayData { width, elements }) => {
                        let jt = match width {
                            1 => "byte[]".to_string(),
                            2 => "short[]".to_string(),
                            4 => "int[]".to_string(),
                            _ => "long[]".to_string(),
                        };
                        let elems: Vec<Expr> = elements
                            .iter()
                            .map(|e| Expr::Lit(fmt_literal(*e as i64)))
                            .collect();
                        Some((jt, elems))
                    }
                    _ => None,
                };
                if let Some((jt, elems)) = elements {
                    // Fuse into a preceding sized-new-array assign of
                    // the same variable when present.
                    let mut fused = false;
                    if let Some(&idx) = self.pending_new.get(&dest) {
                        if let Some(FlatItem::Stmt(Stmt::Assign { expr, .. })) =
                            self.items.get(idx).cloned()
                        {
                            if matches!(expr, Expr::NewArraySized { .. }) {
                                self.items[idx] = FlatItem::Stmt(Stmt::Assign {
                                    dest: dest.clone(),
                                    expr: Expr::ArrayData {
                                        java_type: jt.clone(),
                                        elements: elems.clone(),
                                    },
                                    ty: Some(jt.clone()),
                                });
                                fused = true;
                            }
                        }
                    }
                    if !fused {
                        self.emit_assign(
                            dest.clone(),
                            Expr::ArrayData {
                                java_type: jt.clone(),
                                elements: elems,
                            },
                            Some(jt),
                        );
                    }
                } else {
                    self.emit(Stmt::Invoke {
                        expr: Expr::Lit(format!("/* fill-array-data {dest} */")),
                    });
                }
                Ok(())
            }
            0x27 => {
                need(1)?;
                let e = self.reg_expr(&ops[0])?;
                self.emit(Stmt::Throw(e));
                Ok(())
            }
            0x28..=0x2A => {
                need(1)?;
                match &ops[0] {
                    Operand::Label(l) => {
                        self.emit(Stmt::Goto(l.clone()));
                        Ok(())
                    }
                    other => Err(RvError::invalid_data(format!(
                        "goto operand expected, found {other:?}"
                    ))),
                }
            }
            0x2B | 0x2C => {
                need(2)?;
                let e = self.reg_expr(&ops[0])?;
                let label = match &ops[1] {
                    Operand::Label(l) => l.clone(),
                    other => {
                        return Err(RvError::invalid_data(format!(
                            "switch operand expected, found {other:?}"
                        )))
                    }
                };
                let mut cases: Vec<(Vec<i64>, String)> = Vec::new();
                match self.payloads.get(&label) {
                    Some(Payload::Packed { first_key, targets }) => {
                        for (i, t) in targets.iter().enumerate() {
                            cases.push((vec![first_key + i as i64], t.clone()));
                        }
                    }
                    Some(Payload::Sparse { entries }) => {
                        for (k, t) in entries {
                            cases.push((vec![*k], t.clone()));
                        }
                    }
                    _ => {
                        return Err(RvError::invalid_data(format!(
                            "switch payload ':{label}' not found in method body"
                        )))
                    }
                }
                self.emit(Stmt::Switch { expr: e, cases });
                Ok(())
            }
            0x2D..=0x31 => {
                need(3)?;
                let dest = self.reg_var(&ops[0])?;
                let left = self.reg_expr(&ops[1])?;
                let right = self.reg_expr(&ops[2])?;
                self.emit_assign(
                    dest,
                    Expr::Compare {
                        kind: m.to_string(),
                        left: Box::new(left),
                        right: Box::new(right),
                    },
                    Some("int".into()),
                );
                Ok(())
            }
            0x32..=0x37 => {
                need(3)?;
                let cond = self.make_if_cond(&ops[0], &ops[1], m)?;
                let target = label_of(&ops[2])?;
                self.emit(Stmt::CondBranch { cond, target });
                Ok(())
            }
            0x38..=0x3D => {
                need(2)?;
                let e = self.reg_expr(&ops[0])?;
                let op_str = match m {
                    "if-eqz" => "==",
                    "if-nez" => "!=",
                    "if-ltz" => "<",
                    "if-gez" => ">=",
                    "if-gtz" => ">",
                    "if-lez" => "<=",
                    _ => "!=",
                };
                // Fuse with a preceding cmp* assign on the same var.
                let cond = if let Some((var, cmp_expr)) = &self.last_cmp {
                    if let Expr::Reg(v) = &e {
                        if v == var {
                            let test = match m {
                                "if-eqz" => "eq",
                                "if-nez" => "ne",
                                "if-ltz" => "lt",
                                "if-gez" => "ge",
                                "if-gtz" => "gt",
                                "if-lez" => "le",
                                _ => "ne",
                            };
                            Cond::FromCmp {
                                compare: Box::new(cmp_expr.clone()),
                                test: test.to_string(),
                            }
                        } else {
                            Cond::TestZero {
                                expr: e,
                                op: op_str.to_string(),
                            }
                        }
                    } else {
                        Cond::TestZero {
                            expr: e,
                            op: op_str.to_string(),
                        }
                    }
                } else {
                    Cond::TestZero {
                        expr: e,
                        op: op_str.to_string(),
                    }
                };
                let target = label_of(&ops[1])?;
                // Drop the fused cmp assign statement.
                if matches!(cond, Cond::FromCmp { .. }) {
                    if let Some(last) = self.items.last_mut() {
                        if matches!(
                            last,
                            FlatItem::Stmt(Stmt::Assign {
                                expr: Expr::Compare { .. },
                                ..
                            })
                        ) {
                            self.items.pop();
                        }
                    }
                }
                self.emit(Stmt::CondBranch { cond, target });
                Ok(())
            }
            0x44..=0x4A => {
                need(3)?;
                let dest = self.reg_var(&ops[0])?;
                let array = self.reg_expr(&ops[1])?;
                let index = self.reg_expr(&ops[2])?;
                let ty = types::primitive_of_op_suffix(m).map(|s| s.to_string());
                self.emit_assign(
                    dest,
                    Expr::ArrayGet {
                        array: Box::new(array),
                        index: Box::new(index),
                        ty: ty.clone(),
                    },
                    ty,
                );
                Ok(())
            }
            0x4B..=0x51 => {
                need(3)?;
                let value = self.reg_expr(&ops[0])?;
                let array = self.reg_expr(&ops[1])?;
                let index = self.reg_expr(&ops[2])?;
                self.emit(Stmt::ArraySet {
                    array,
                    index,
                    value,
                });
                Ok(())
            }
            0x52..=0x58 => {
                need(3)?;
                let dest = self.reg_var(&ops[0])?;
                let target = self.reg_expr(&ops[1])?;
                match &ops[2] {
                    Operand::Field { name, ty, .. } => {
                        let jt = types::descriptor_to_java(ty);
                        self.emit_assign(
                            dest,
                            Expr::FieldGet {
                                target: Box::new(target),
                                field: name.clone(),
                                ty: Some(jt.clone()),
                            },
                            Some(jt),
                        );
                        Ok(())
                    }
                    other => Err(RvError::invalid_data(format!(
                        "iget operand expected, found {other:?}"
                    ))),
                }
            }
            0x59..=0x5F => {
                need(3)?;
                let value = self.reg_expr(&ops[0])?;
                let target = self.reg_expr(&ops[1])?;
                match &ops[2] {
                    Operand::Field { owner, name, .. } => {
                        self.emit(Stmt::FieldSet {
                            target,
                            field: name.clone(),
                            value,
                            owner_java: types::descriptor_to_java(owner),
                        });
                        Ok(())
                    }
                    other => Err(RvError::invalid_data(format!(
                        "iput operand expected, found {other:?}"
                    ))),
                }
            }
            0x60..=0x66 => {
                need(2)?;
                let dest = self.reg_var(&ops[0])?;
                match &ops[1] {
                    Operand::Field { owner, name, ty } => {
                        let jt = types::descriptor_to_java(ty);
                        self.emit_assign(
                            dest,
                            Expr::StaticGet {
                                owner_java: types::descriptor_to_java(owner),
                                field: name.clone(),
                                ty: Some(jt.clone()),
                            },
                            Some(jt),
                        );
                        Ok(())
                    }
                    other => Err(RvError::invalid_data(format!(
                        "sget operand expected, found {other:?}"
                    ))),
                }
            }
            0x67..=0x6D => {
                need(2)?;
                let value = self.reg_expr(&ops[0])?;
                match &ops[1] {
                    Operand::Field { owner, name, .. } => {
                        self.emit(Stmt::StaticSet {
                            owner_java: types::descriptor_to_java(owner),
                            field: name.clone(),
                            value,
                        });
                        Ok(())
                    }
                    other => Err(RvError::invalid_data(format!(
                        "sput operand expected, found {other:?}"
                    ))),
                }
            }
            0x6E..=0x72 | 0x74..=0x78 | 0xFA | 0xFB | 0xFC | 0xFD => self.lower_invoke(insn),
            0x7B..=0x8F => {
                need(2)?;
                let dest = self.reg_var(&ops[0])?;
                let src = self.reg_expr(&ops[1])?;
                let expr = unary_expr(m, src);
                let ty = java_type_of_expr(&expr, &self.var_types);
                self.emit_assign(dest, expr, ty);
                Ok(())
            }
            0x90..=0xAF => {
                need(3)?;
                let dest = self.reg_var(&ops[0])?;
                let left = self.reg_expr(&ops[1])?;
                let right = self.reg_expr(&ops[2])?;
                let ty = types::primitive_of_op_suffix(m).map(|s| s.to_string());
                self.emit_assign(
                    dest,
                    Expr::BinOp {
                        op: binop_symbol(m),
                        left: Box::new(left),
                        right: Box::new(right),
                        ty: ty.clone(),
                    },
                    ty,
                );
                Ok(())
            }
            0xB0..=0xCF => {
                need(2)?;
                let dest = self.reg_var(&ops[0])?;
                let right = self.reg_expr(&ops[1])?;
                let base_mnemonic = m.strip_suffix("/2addr").unwrap_or(m);
                let ty = types::primitive_of_op_suffix(base_mnemonic).map(|s| s.to_string());
                self.emit_assign(
                    dest.clone(),
                    Expr::BinOp {
                        op: binop_symbol(base_mnemonic),
                        left: Box::new(Expr::Reg(dest)),
                        right: Box::new(right),
                        ty: ty.clone(),
                    },
                    ty,
                );
                Ok(())
            }
            0xD0..=0xE2 => {
                need(3)?;
                let dest = self.reg_var(&ops[0])?;
                let src = self.reg_expr(&ops[1])?;
                let lit = Self::lit_expr(&ops[2])?;
                let (sym, left, right) = if m.starts_with("rsub") {
                    ("-".to_string(), Expr::Lit(fmt_literal(lit)), src)
                } else {
                    (binop_symbol(m), src, Expr::Lit(fmt_literal(lit)))
                };
                self.emit_assign(
                    dest,
                    Expr::BinOp {
                        op: sym,
                        left: Box::new(left),
                        right: Box::new(right),
                        ty: Some("int".to_string()),
                    },
                    Some("int".into()),
                );
                Ok(())
            }
            0xFE => {
                need(2)?;
                let dest = self.reg_var(&ops[0])?;
                self.emit_assign(
                    dest,
                    Expr::Lit("null /* method_handle */".to_string()),
                    Some("java.lang.Object".into()),
                );
                Ok(())
            }
            0xFF => {
                need(2)?;
                let dest = self.reg_var(&ops[0])?;
                self.emit_assign(
                    dest,
                    Expr::Lit("null /* method_type */".to_string()),
                    Some("java.lang.Class".into()),
                );
                Ok(())
            }
            _ => Err(RvError::unsupported(format!(
                "decompiler: unsupported opcode 0x{op:02x} ({m})"
            ))),
        }
    }

    fn make_if_cond(&self, a: &Operand, b: &Operand, m: &str) -> Result<Cond> {
        let left = self.reg_expr(a)?;
        let right = self.reg_expr(b)?;
        let op = match m {
            "if-eq" => "==",
            "if-ne" => "!=",
            "if-lt" => "<",
            "if-ge" => ">=",
            "if-gt" => ">",
            "if-le" => "<=",
            _ => "!=",
        };
        Ok(Cond::Compare {
            left,
            op: op.to_string(),
            right,
        })
    }

    fn resolve_new_origin(&self, var: &str) -> Option<(String, usize)> {
        // Follow move copies back to a pending-new variable.
        let mut cur = var.to_string();
        for _ in 0..16 {
            if self.pending_new.contains_key(&cur) {
                return Some((cur.clone(), self.pending_new[&cur]));
            }
            {
                let src = self.move_origin.get(&cur)?;
                cur = src.clone()
            }
        }
        None
    }

    fn lower_invoke(&mut self, insn: &Insn) -> Result<()> {
        let op = insn.opcode;
        let ops = &insn.operands;
        // Parse operands per format family.
        let (args, method_op, proto_op) = match op {
            0x6E..=0x72 => {
                if ops.len() != 2 {
                    return Err(RvError::invalid_data("invoke: expected 2 operands"));
                }
                (self.regs_of(&ops[0])?, Some(&ops[1]), None)
            }
            0x74..=0x78 => {
                if ops.len() != 2 {
                    return Err(RvError::invalid_data("invoke/range: expected 2 operands"));
                }
                (self.regs_of(&ops[0])?, Some(&ops[1]), None)
            }
            0xFA | 0xFB => {
                if ops.len() != 3 {
                    return Err(RvError::invalid_data(
                        "invoke-polymorphic: expected 3 operands",
                    ));
                }
                (self.regs_of(&ops[0])?, Some(&ops[1]), Some(&ops[2]))
            }
            0xFC | 0xFD => {
                if ops.len() != 2 {
                    return Err(RvError::invalid_data("invoke-custom: expected 2 operands"));
                }
                (self.regs_of(&ops[0])?, Some(&ops[1]), None)
            }
            _ => unreachable!(),
        };
        let kind = match op {
            0x6E | 0x74 => CallKind::Virtual,
            0x6F | 0x75 => CallKind::Super,
            0x70 | 0x76 => CallKind::Direct,
            0x71 | 0x77 => CallKind::Static,
            0x72 | 0x78 => CallKind::Interface,
            0xFA | 0xFB => CallKind::Polymorphic,
            _ => CallKind::Custom,
        };
        let (owner_java, method_name, ret_ty) = match method_op {
            Some(Operand::Method { owner, name, proto }) => {
                let (_, ret) = types::split_proto(proto);
                (
                    types::descriptor_to_java(owner),
                    name.clone(),
                    if ret == "V" {
                        None
                    } else {
                        Some(types::descriptor_to_java(&ret))
                    },
                )
            }
            Some(Operand::CallSite(idx)) => (String::new(), format!("invokeCustom{idx}"), None),
            other => {
                return Err(RvError::invalid_data(format!(
                    "invoke method operand expected, found {other:?}"
                )))
            }
        };
        let _ = proto_op;
        // Constructor fusion: invoke-direct <init> on a pending new.
        if kind == CallKind::Direct && method_name == "<init>" && !args.is_empty() {
            if let Expr::Reg(recv) = &args[0] {
                if let Some((origin_var, stmt_idx)) = self.resolve_new_origin(recv) {
                    let ctor_args: Vec<Expr> = args[1..].to_vec();
                    if let Some(FlatItem::Stmt(Stmt::Assign {
                        dest,
                        expr: Expr::New { java_type, .. },
                        ty,
                    })) = self.items.get(stmt_idx).cloned()
                    {
                        self.items[stmt_idx] = FlatItem::Stmt(Stmt::Assign {
                            dest,
                            expr: Expr::New {
                                java_type,
                                args: ctor_args,
                            },
                            ty,
                        });
                        self.pending_new.remove(&origin_var);
                        self.last_cmp = None;
                        return Ok(());
                    }
                }
            }
        }
        let (target, call_args) = if kind == CallKind::Static || args.is_empty() {
            (None, args)
        } else {
            let (first, rest) = args.split_at(1);
            (Some(Box::new(first[0].clone())), rest.to_vec())
        };
        let expr = Expr::Call {
            kind,
            target,
            owner_java,
            method: method_name,
            args: call_args,
            ret_ty,
        };
        let idx = self.items.len();
        self.emit(Stmt::Invoke { expr });
        if self.items[idx..]
            .iter()
            .any(|i| matches!(i, FlatItem::Stmt(Stmt::Invoke { .. })))
        {
            self.pending_invoke = Some(idx);
        }
        Ok(())
    }
}

fn label_of(op: &Operand) -> Result<String> {
    match op {
        Operand::Label(l) => Ok(l.clone()),
        other => Err(RvError::invalid_data(format!(
            "expected label operand, found {other:?}"
        ))),
    }
}

fn binop_symbol(mnemonic: &str) -> String {
    let base = mnemonic
        .strip_suffix("/2addr")
        .unwrap_or(mnemonic)
        .split('/')
        .next()
        .unwrap_or(mnemonic);
    let opname = base.split('-').nth(1).unwrap_or("int");
    match opname {
        "add" => "+",
        "sub" => "-",
        "mul" => "*",
        "div" => "/",
        "rem" => "%",
        "and" => "&",
        "or" => "|",
        "xor" => "^",
        "shl" => "<<",
        "shr" => ">>",
        "ushr" => ">>>",
        _ => "+",
    }
    .to_string()
}

fn unary_expr(mnemonic: &str, src: Expr) -> Expr {
    match mnemonic {
        "neg-int" | "neg-long" | "neg-float" | "neg-double" => Expr::UnOp {
            op: "-".to_string(),
            expr: Box::new(src),
        },
        "not-int" | "not-long" => Expr::UnOp {
            op: "~".to_string(),
            expr: Box::new(src),
        },
        "int-to-long" => Expr::Cast {
            java_type: "long".to_string(),
            expr: Box::new(src),
        },
        "int-to-float" => Expr::Cast {
            java_type: "float".to_string(),
            expr: Box::new(src),
        },
        "int-to-double" => Expr::Cast {
            java_type: "double".to_string(),
            expr: Box::new(src),
        },
        "long-to-int" => Expr::Cast {
            java_type: "int".to_string(),
            expr: Box::new(src),
        },
        "long-to-float" => Expr::Cast {
            java_type: "float".to_string(),
            expr: Box::new(src),
        },
        "long-to-double" => Expr::Cast {
            java_type: "double".to_string(),
            expr: Box::new(src),
        },
        "float-to-int" => Expr::Cast {
            java_type: "int".to_string(),
            expr: Box::new(src),
        },
        "float-to-long" => Expr::Cast {
            java_type: "long".to_string(),
            expr: Box::new(src),
        },
        "float-to-double" => Expr::Cast {
            java_type: "double".to_string(),
            expr: Box::new(src),
        },
        "double-to-int" => Expr::Cast {
            java_type: "int".to_string(),
            expr: Box::new(src),
        },
        "double-to-long" => Expr::Cast {
            java_type: "long".to_string(),
            expr: Box::new(src),
        },
        "double-to-float" => Expr::Cast {
            java_type: "float".to_string(),
            expr: Box::new(src),
        },
        "int-to-byte" => Expr::Cast {
            java_type: "byte".to_string(),
            expr: Box::new(src),
        },
        "int-to-char" => Expr::Cast {
            java_type: "char".to_string(),
            expr: Box::new(src),
        },
        "int-to-short" => Expr::Cast {
            java_type: "short".to_string(),
            expr: Box::new(src),
        },
        _ => Expr::UnOp {
            op: String::new(),
            expr: Box::new(src),
        },
    }
}

/// Lower smali body items to flat IR.
#[allow(clippy::type_complexity)]
pub fn lower_body(
    items: &[BodyItem],
    ctx: &MethodContext,
    tries_in: &[(String, String, Vec<(Option<String>, String)>)],
) -> Result<LoweredMethod> {
    if ctx.ins_size > ctx.registers {
        return Err(RvError::invalid_data(format!(
            "ins_size {} exceeds registers {}",
            ctx.ins_size, ctx.registers
        )));
    }
    let param_base = ctx.registers - ctx.ins_size;
    let mut reg_names: HashMap<usize, String> = HashMap::new();
    let mut var_types: HashMap<String, String> = HashMap::new();
    let mut incoming = param_base;
    if !ctx.is_static {
        if let Some(desc) = &ctx.this_desc {
            reg_names.insert(incoming, "this".to_string());
            var_types.insert("this".to_string(), types::descriptor_to_java(desc));
            incoming += 1;
        }
    }
    for (i, pdesc) in ctx.params.iter().enumerate() {
        let name = ctx
            .param_names
            .get(i)
            .and_then(|n| n.clone())
            .unwrap_or_else(|| format!("p{i}"));
        reg_names.insert(incoming, name.clone());
        var_types.insert(name, types::descriptor_to_java(pdesc));
        incoming += if types::is_wide_descriptor(pdesc) {
            2
        } else {
            1
        };
    }
    // payload map: label definition immediately preceding a payload
    let mut payloads: HashMap<String, Payload> = HashMap::new();
    for pair in items.windows(2) {
        if let (BodyItem::Label(l), BodyItem::Payload(p)) = (&pair[0], &pair[1]) {
            payloads.insert(l.clone(), p.clone());
        }
    }
    let ret_java = types::descriptor_to_java(&ctx.ret_desc);
    let mut lowerer = Lowerer {
        reg_names,
        param_base,
        var_types,
        items: Vec::new(),
        pending_invoke: None,
        pending_new: HashMap::new(),
        move_origin: HashMap::new(),
        last_cmp: None,
        payloads,
        ret_java: ret_java.clone(),
    };
    for item in items {
        match item {
            BodyItem::Label(l) => {
                lowerer.items.push(FlatItem::Label(l.clone()));
                lowerer.last_cmp = None;
            }
            BodyItem::Payload(_) => {}
            BodyItem::Insn(insn) => {
                // A non-move-result statement cancels invoke fusion.
                if insn.opcode != 0x0A
                    && insn.opcode != 0x0B
                    && insn.opcode != 0x0C
                    && lowerer.pending_invoke.is_some()
                {
                    // keep the Invoke stmt; fusion only applies to
                    // an immediately following move-result
                    lowerer.pending_invoke = None;
                }
                lowerer.lower_insn(insn)?;
            }
        }
    }
    let var_types = lowerer.var_types.clone();
    let tries = tries_in
        .iter()
        .map(|(s, e, catches)| IrTry {
            start_label: s.clone(),
            end_label: e.clone(),
            catches: catches.clone(),
        })
        .collect();
    Ok(LoweredMethod {
        items: lowerer.items,
        tries,
        var_types,
        return_java: ret_java,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smali::parser::parse_body_text;

    fn ctx() -> MethodContext {
        MethodContext {
            registers: 4,
            ins_size: 2,
            is_static: true,
            this_desc: None,
            params: vec!["I".to_string(), "Ljava/lang/String;".to_string()],
            ret_desc: "I".to_string(),
            param_names: vec![None, Some("name".to_string())],
        }
    }

    #[test]
    fn lowers_moves_and_consts() {
        let items = parse_body_text("move v0, p0\nconst/4 v1, 0x5\nreturn v0\n").unwrap();
        let lowered = lower_body(&items, &ctx(), &[]).unwrap();
        let text = format!("{:?}", lowered.items);
        assert!(text.contains("Assign"), "{text}");
        assert!(text.contains("p0"), "{text}");
        assert_eq!(lowered.return_java, "int");
        assert_eq!(
            lowered.var_types.get("name").map(|s| s.as_str()),
            Some("java.lang.String")
        );
    }

    #[test]
    fn invoke_result_fusion() {
        let items = parse_body_text(
            "invoke-static {p1}, Ljava/lang/Integer;->parseInt(Ljava/lang/String;)I\nmove-result v2\nreturn v2\n",
        )
        .unwrap();
        let lowered = lower_body(&items, &ctx(), &[]).unwrap();
        // invoke+move-result fused into a single Assign (no Invoke stmt)
        let has_invoke = lowered
            .items
            .iter()
            .any(|i| matches!(i, FlatItem::Stmt(Stmt::Invoke { .. })));
        assert!(!has_invoke, "{:?}", lowered.items);
    }

    #[test]
    fn new_init_fusion() {
        let items = parse_body_text(
            "new-instance v2, Ljava/util/ArrayList;\ninvoke-direct {v2}, Ljava/util/ArrayList;-><init>()V\nreturn-void\n",
        )
        .unwrap();
        let mut c = ctx();
        c.ret_desc = "V".to_string();
        let lowered = lower_body(&items, &c, &[]).unwrap();
        let text = format!("{:?}", lowered.items);
        assert!(text.contains("New"), "{text}");
        assert!(!text.contains("Invoke"), "{text}");
    }
}
