use crate::decompiler::cfg::{Cfg, Terminator};
use crate::decompiler::ir::IrTry;
use crate::decompiler::ir::{Cond, Expr, Stmt};
use crate::decompiler::ssa::{Phi, SsaBlock, SsaFunction};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq)]
pub enum SStmt {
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
    Decl {
        var: String,
        ty: Option<String>,
    },
    If {
        cond: Cond,
        then_body: Vec<SStmt>,
        else_body: Vec<SStmt>,
    },
    While {
        cond: Cond,
        body: Vec<SStmt>,
    },
    DoWhile {
        body: Vec<SStmt>,
        cond: Cond,
    },
    Switch {
        expr: Expr,
        cases: Vec<(Vec<i64>, Vec<SStmt>)>,
    },
    TryCatch {
        body: Vec<SStmt>,
        catches: Vec<(Option<String>, String, Vec<SStmt>)>,
    },
    Synchronized {
        expr: Expr,
        body: Vec<SStmt>,
    },
    Goto(String),
    CondGoto {
        cond: Cond,
        target: String,
    },
    Label(String),
}

fn convert_stmt(s: &Stmt) -> Option<SStmt> {
    Some(match s {
        Stmt::Assign { dest, expr, ty } => SStmt::Assign {
            dest: dest.clone(),
            expr: expr.clone(),
            ty: ty.clone(),
        },
        Stmt::Invoke { expr } => SStmt::Invoke { expr: expr.clone() },
        Stmt::Return(e) => SStmt::Return(e.clone()),
        Stmt::Throw(e) => SStmt::Throw(e.clone()),
        Stmt::ArraySet {
            array,
            index,
            value,
        } => SStmt::ArraySet {
            array: array.clone(),
            index: index.clone(),
            value: value.clone(),
        },
        Stmt::FieldSet {
            target,
            field,
            value,
            owner_java,
        } => SStmt::FieldSet {
            target: target.clone(),
            field: field.clone(),
            value: value.clone(),
            owner_java: owner_java.clone(),
        },
        Stmt::StaticSet {
            owner_java,
            field,
            value,
        } => SStmt::StaticSet {
            owner_java: owner_java.clone(),
            field: field.clone(),
            value: value.clone(),
        },
        Stmt::MonitorEnter(e) => SStmt::MonitorEnter(e.clone()),
        Stmt::MonitorExit(e) => SStmt::MonitorExit(e.clone()),
        Stmt::Goto(l) => SStmt::Goto(l.clone()),
        Stmt::CondBranch { cond, target } => SStmt::CondGoto {
            cond: cond.clone(),
            target: target.clone(),
        },
        Stmt::Switch { .. } => return None,
    })
}

fn negate_cond(c: &Cond) -> Cond {
    fn neg_op(op: &str) -> String {
        match op {
            "==" => "!=",
            "!=" => "==",
            "<" => ">=",
            ">=" => "<",
            ">" => "<=",
            "<=" => ">",
            _ => op,
        }
        .to_string()
    }
    match c {
        Cond::Compare { left, op, right } => Cond::Compare {
            left: left.clone(),
            op: neg_op(op),
            right: right.clone(),
        },
        Cond::TestZero { expr, op } => Cond::TestZero {
            expr: expr.clone(),
            op: neg_op(op),
        },
        Cond::FromCmp { compare, test } => {
            let nt = match test.as_str() {
                "eq" => "ne",
                "ne" => "eq",
                "lt" => "ge",
                "ge" => "lt",
                "gt" => "le",
                "le" => "gt",
                _ => "ne",
            };
            Cond::FromCmp {
                compare: compare.clone(),
                test: nt.to_string(),
            }
        }
    }
}

struct RegionResult {
    stmts: Vec<SStmt>,
    last: Option<usize>,
    stop: Option<usize>,
    back_cond: Option<Cond>,
}

pub struct Structurer<'a> {
    blocks: &'a [SsaBlock],
    cfg: &'a Cfg,
    ipdom: Vec<Option<usize>>,
    dom: Vec<HashSet<usize>>,
    visited: HashSet<usize>,
    handled_phis: HashSet<usize>,
    loop_headers_done: HashSet<usize>,
    tries: &'a [IrTry],
    emitted_tries: HashSet<usize>,
    var_types: HashMap<String, String>,
}

impl<'a> Structurer<'a> {
    pub fn new(
        func: &'a SsaFunction,
        cfg: &'a Cfg,
        tries: &'a [IrTry],
        var_types: HashMap<String, String>,
    ) -> Self {
        let n = cfg.blocks.len();
        let raw_ipdom = cfg.immediate_postdominators();
        let ipdom: Vec<Option<usize>> = raw_ipdom
            .iter()
            .map(|o| match o {
                Some(v) if *v < n => Some(*v),
                _ => None,
            })
            .collect();
        Structurer {
            blocks: &func.blocks,
            cfg,
            ipdom,
            dom: cfg.dominators(),
            visited: HashSet::new(),
            handled_phis: HashSet::new(),
            loop_headers_done: HashSet::new(),
            tries,
            emitted_tries: HashSet::new(),
            var_types,
        }
    }

    fn is_dominated_by(&self, node: usize, dominator: usize) -> bool {
        self.dom
            .get(node)
            .map(|s| s.contains(&dominator))
            .unwrap_or(false)
    }

    fn phi_decls(&self, block: usize) -> Vec<SStmt> {
        self.blocks[block]
            .phis
            .iter()
            .map(|p| SStmt::Decl {
                var: p.dest.clone(),
                ty: self.var_types.get(&p.base).cloned(),
            })
            .collect()
    }

    fn phi_assigns(&self, block: usize, pred: usize) -> Vec<SStmt> {
        let mut out = Vec::new();
        for phi in &self.blocks[block].phis {
            if let Some((_, expr)) = phi.operands.iter().find(|(p, _)| *p == pred) {
                out.push(SStmt::Assign {
                    dest: phi.dest.clone(),
                    expr: expr.clone(),
                    ty: self.var_types.get(&phi.base).cloned(),
                });
            }
        }
        out
    }

    fn emit_unhandled_phi_decls(&mut self, bid: usize, out: &mut Vec<SStmt>) {
        if !self.blocks[bid].phis.is_empty() && !self.handled_phis.contains(&bid) {
            self.handled_phis.insert(bid);
            out.extend(self.phi_decls(bid));
        }
    }

    pub fn run(&mut self) -> Vec<SStmt> {
        let mut out = Vec::new();
        if !self.blocks.is_empty() {
            let res = self.structure_from(0, None);
            out.extend(res.stmts);
        }
        // Leftover blocks (exception handlers not consumed, irreducible
        // regions): emit as labelled sections so nothing is lost.
        for b in 0..self.blocks.len() {
            if self.visited.contains(&b) {
                continue;
            }
            self.visited.insert(b);
            let label = self.blocks[b]
                .label
                .clone()
                .unwrap_or_else(|| format!("block_{b}"));
            out.push(SStmt::Label(label));
            self.emit_unhandled_phi_decls(b, &mut out);
            for s in &self.blocks[b].stmts {
                if let Some(cs) = convert_stmt(s) {
                    out.push(cs);
                }
            }
            match &self.blocks[b].terminator {
                Terminator::Return(e) => out.push(SStmt::Return(e.clone())),
                Terminator::Throw(e) => out.push(SStmt::Throw(e.clone())),
                Terminator::Goto(t) => out.push(SStmt::Goto(t.clone())),
                Terminator::Branch { cond, target } => out.push(SStmt::CondGoto {
                    cond: cond.clone(),
                    target: target.clone(),
                }),
                Terminator::Switch { expr, cases } => {
                    out.push(SStmt::Switch {
                        expr: expr.clone(),
                        cases: cases
                            .iter()
                            .map(|(k, t)| (k.clone(), vec![SStmt::Goto(t.clone())]))
                            .collect(),
                    });
                }
                Terminator::Next => {}
            }
        }
        out
    }

    fn structure_from(&mut self, entry: usize, exit: Option<usize>) -> RegionResult {
        let mut out: Vec<SStmt> = Vec::new();
        let mut cur: Option<usize> = Some(entry);
        let mut last: Option<usize> = None;
        while let Some(bid) = cur {
            if Some(bid) == exit {
                return RegionResult {
                    stmts: out,
                    last,
                    stop: Some(bid),
                    back_cond: None,
                };
            }
            if bid >= self.blocks.len() {
                return RegionResult {
                    stmts: out,
                    last,
                    stop: exit,
                    back_cond: None,
                };
            }
            if self.visited.contains(&bid) {
                return RegionResult {
                    stmts: out,
                    last,
                    stop: Some(bid),
                    back_cond: None,
                };
            }
            // try region starting here?
            if let Some(try_stmts) = self.try_handle(bid, exit, &mut last) {
                out.extend(try_stmts.0);
                cur = try_stmts.1;
                continue;
            }
            // loop header?
            if self.is_loop_header(bid) && !self.loop_headers_done.contains(&bid) {
                if let Some((loop_stmts, next)) = self.handle_loop(bid, exit) {
                    out.extend(loop_stmts);
                    cur = next;
                    continue;
                }
            }
            self.visited.insert(bid);
            last = Some(bid);
            self.emit_unhandled_phi_decls(bid, &mut out);
            for s in &self.blocks[bid].stmts {
                if let Some(cs) = convert_stmt(s) {
                    out.push(cs);
                }
            }
            match self.blocks[bid].terminator.clone() {
                Terminator::Next => {
                    cur = if bid + 1 < self.blocks.len() {
                        Some(bid + 1)
                    } else {
                        None
                    };
                }
                Terminator::Return(e) => {
                    out.push(SStmt::Return(e));
                    return RegionResult {
                        stmts: out,
                        last,
                        stop: None,
                        back_cond: None,
                    };
                }
                Terminator::Throw(e) => {
                    out.push(SStmt::Throw(e));
                    return RegionResult {
                        stmts: out,
                        last,
                        stop: None,
                        back_cond: None,
                    };
                }
                Terminator::Goto(t) => {
                    let target = self.cfg.block_of_label(&t).unwrap_or(usize::MAX);
                    if Some(target) == exit {
                        return RegionResult {
                            stmts: out,
                            last,
                            stop: Some(target),
                            back_cond: None,
                        };
                    }
                    if self.visited.contains(&target) {
                        return RegionResult {
                            stmts: out,
                            last,
                            stop: Some(target),
                            back_cond: None,
                        };
                    }
                    cur = Some(target);
                }
                Terminator::Branch { cond, target } => {
                    let then_id = self.cfg.block_of_label(&target).unwrap_or(usize::MAX);
                    let else_id = bid + 1;
                    let has_else = else_id < self.blocks.len();
                    // Back-edge to the enclosing region exit (loop latch)?
                    if Some(then_id) == exit || (Some(else_id) == exit && has_else) {
                        let back_cond = if Some(then_id) == exit {
                            cond
                        } else {
                            negate_cond(&cond)
                        };
                        return RegionResult {
                            stmts: out,
                            last,
                            stop: exit,
                            back_cond: Some(back_cond),
                        };
                    }
                    let merge = self.ipdom.get(bid).copied().flatten().filter(|m| *m != bid);
                    // phi declarations for the merge block go before the if
                    let mut decls: Vec<SStmt> = Vec::new();
                    if let Some(m) = merge {
                        if !self.blocks[m].phis.is_empty() && !self.handled_phis.contains(&m) {
                            self.handled_phis.insert(m);
                            decls = self.phi_decls(m);
                        }
                    }
                    out.extend(decls);
                    let (mut then_body, then_last) =
                        if Some(then_id) == merge || then_id >= self.blocks.len() {
                            (Vec::new(), bid)
                        } else {
                            let r = self.structure_from(then_id, merge);
                            let l = r.last.unwrap_or(then_id);
                            (r.stmts, l)
                        };
                    let (mut else_body, else_last) = if !has_else || Some(else_id) == merge {
                        (Vec::new(), bid)
                    } else {
                        let r = self.structure_from(else_id, merge);
                        let l = r.last.unwrap_or(bid);
                        (r.stmts, l)
                    };
                    if let Some(m) = merge {
                        let mut a = self.phi_assigns(m, then_last);
                        then_body.append(&mut a);
                        let mut b = self.phi_assigns(m, else_last);
                        else_body.append(&mut b);
                    }
                    let stmt = if then_body.is_empty() && !else_body.is_empty() {
                        SStmt::If {
                            cond: negate_cond(&cond),
                            then_body: else_body,
                            else_body: Vec::new(),
                        }
                    } else {
                        SStmt::If {
                            cond: cond.clone(),
                            then_body,
                            else_body,
                        }
                    };
                    out.push(stmt);
                    cur = merge;
                    if merge.is_none() {
                        return RegionResult {
                            stmts: out,
                            last,
                            stop: None,
                            back_cond: None,
                        };
                    }
                }
                Terminator::Switch { expr, cases } => {
                    let merge = self.ipdom.get(bid).copied().flatten().filter(|m| *m != bid);
                    if let Some(m) = merge {
                        if !self.blocks[m].phis.is_empty() && !self.handled_phis.contains(&m) {
                            self.handled_phis.insert(m);
                            let decls = self.phi_decls(m);
                            out.extend(decls);
                        }
                    }
                    // fallthrough target (next block) is the default exit
                    let mut case_bodies: Vec<(Vec<i64>, Vec<SStmt>)> = Vec::new();
                    for (keys, t) in &cases {
                        let target = self.cfg.block_of_label(t).unwrap_or(usize::MAX);
                        if target >= self.blocks.len() || self.visited.contains(&target) {
                            case_bodies.push((keys.clone(), Vec::new()));
                            continue;
                        }
                        if Some(target) == merge {
                            case_bodies.push((keys.clone(), Vec::new()));
                            continue;
                        }
                        let r = self.structure_from(target, merge);
                        let mut body = r.stmts;
                        if let Some(m) = merge {
                            let pred = r.last.unwrap_or(target);
                            let mut a = self.phi_assigns(m, pred);
                            body.append(&mut a);
                        }
                        case_bodies.push((keys.clone(), body));
                    }
                    out.push(SStmt::Switch {
                        expr,
                        cases: case_bodies,
                    });
                    cur = merge;
                    if merge.is_none() {
                        return RegionResult {
                            stmts: out,
                            last,
                            stop: None,
                            back_cond: None,
                        };
                    }
                }
            }
        }
        RegionResult {
            stmts: out,
            last,
            stop: cur,
            back_cond: None,
        }
    }

    fn is_loop_header(&self, bid: usize) -> bool {
        if bid >= self.cfg.pred.len() {
            return false;
        }
        self.cfg.pred[bid]
            .iter()
            .any(|p| self.is_dominated_by(*p, bid))
    }

    fn handle_loop(
        &mut self,
        bid: usize,
        exit: Option<usize>,
    ) -> Option<(Vec<SStmt>, Option<usize>)> {
        self.loop_headers_done.insert(bid);
        let term = self.blocks[bid].terminator.clone();
        match term {
            Terminator::Branch { cond, target } => self.handle_while_loop(bid, cond, &target, exit),
            Terminator::Next | Terminator::Goto(_) => self.handle_do_while_loop(bid, exit),
            _ => None,
        }
    }

    fn handle_while_loop(
        &mut self,
        bid: usize,
        cond: Cond,
        target: &str,
        _exit: Option<usize>,
    ) -> Option<(Vec<SStmt>, Option<usize>)> {
        let then_id = self.cfg.block_of_label(target)?;
        let else_id = bid + 1;
        if else_id >= self.blocks.len() {
            return None;
        }
        // Body side is the successor that dominates a latch (a
        // back-edge source into the header); the exit side may also
        // be dominated by the header but dominates no latch.
        let mut latches: Vec<usize> = Vec::new();
        for p in &self.cfg.pred[bid] {
            if self.is_dominated_by(*p, bid) {
                latches.push(*p);
            }
        }
        let dominates_latch = |side: usize, s: &Self| -> bool {
            side != bid && latches.iter().any(|l| s.is_dominated_by(*l, side))
        };
        let then_is_body = dominates_latch(then_id, self);
        let else_is_body = dominates_latch(else_id, self);
        if then_is_body == else_is_body {
            return None; // both or neither: not a clean while loop
        }
        let (body_id, exit_id, while_cond) = if then_is_body {
            (then_id, else_id, cond.clone())
        } else {
            (else_id, then_id, negate_cond(&cond))
        };
        // phi declarations before the loop
        let mut out: Vec<SStmt> = Vec::new();
        if !self.blocks[bid].phis.is_empty() && !self.handled_phis.contains(&bid) {
            self.handled_phis.insert(bid);
            out.extend(self.phi_decls(bid));
        }
        self.visited.insert(bid);
        let header_stmts: Vec<SStmt> = self.blocks[bid]
            .stmts
            .iter()
            .filter_map(convert_stmt)
            .collect();
        let body_res = self.structure_from(body_id, Some(bid));
        let mut body = body_res.stmts;
        // phi assigns at the latch (end of body)
        if let Some(latch) = body_res.last {
            let mut a = self.phi_assigns(bid, latch);
            body.append(&mut a);
        }
        if header_stmts.is_empty() {
            out.push(SStmt::While {
                cond: while_cond,
                body,
            });
        } else {
            // Rotate: header statements run before the loop and at
            // the end of each iteration.
            out.extend(header_stmts.clone());
            let mut rotated = body;
            rotated.extend(header_stmts);
            out.push(SStmt::While {
                cond: while_cond,
                body: rotated,
            });
        }
        Some((out, Some(exit_id)))
    }

    fn handle_do_while_loop(
        &mut self,
        bid: usize,
        _exit: Option<usize>,
    ) -> Option<(Vec<SStmt>, Option<usize>)> {
        // body starts at the successor of the header block
        let body_start = match &self.blocks[bid].terminator {
            Terminator::Next => bid + 1,
            Terminator::Goto(t) => self.cfg.block_of_label(t)?,
            _ => return None,
        };
        if body_start >= self.blocks.len()
            || body_start == bid
            || self.visited.contains(&body_start)
        {
            return None;
        }
        let mut out: Vec<SStmt> = Vec::new();
        if !self.blocks[bid].phis.is_empty() && !self.handled_phis.contains(&bid) {
            self.handled_phis.insert(bid);
            out.extend(self.phi_decls(bid));
        }
        self.visited.insert(bid);
        let header_stmts: Vec<SStmt> = self.blocks[bid]
            .stmts
            .iter()
            .filter_map(convert_stmt)
            .collect();
        let body_res = self.structure_from(body_start, Some(bid));
        let mut body = header_stmts;
        body.extend(body_res.stmts);
        if let Some(latch) = body_res.last {
            let mut a = self.phi_assigns(bid, latch);
            body.append(&mut a);
        }
        let cond = body_res.back_cond?;
        // continuation: the latch's other successor (not the header)
        let next = body_res
            .last
            .and_then(|latch| self.cfg.succ[latch].iter().copied().find(|s| *s != bid))
            .or_else(|| self.ipdom.get(bid).copied().flatten());
        out.push(SStmt::DoWhile { body, cond });
        Some((out, next))
    }

    fn try_handle(
        &mut self,
        bid: usize,
        _exit: Option<usize>,
        last: &mut Option<usize>,
    ) -> Option<(Vec<SStmt>, Option<usize>)> {
        // find an unemitted try starting at bid
        let mut found: Option<usize> = None;
        for (idx, t) in self.tries.iter().enumerate() {
            if self.emitted_tries.contains(&idx) {
                continue;
            }
            if self.cfg.block_of_label(&t.start_label) == Some(bid) {
                found = Some(idx);
                break;
            }
        }
        let tidx = found?;
        self.emitted_tries.insert(tidx);
        let t = self.tries[tidx].clone();
        let end_block = self.cfg.block_of_label(&t.end_label);
        let body_res = self.structure_from(bid, end_block);
        if let Some(l) = body_res.last {
            *last = Some(l);
        }
        let mut body = body_res.stmts;
        // remove a leading stray phi decl set already included; handlers:
        let continuation = body_res.stop.or(end_block);
        let mut catches: Vec<(Option<String>, String, Vec<SStmt>)> = Vec::new();
        for (ty, label) in &t.catches {
            let handler_block = match self.cfg.block_of_label(label) {
                Some(h) => h,
                None => continue,
            };
            if self.visited.contains(&handler_block) {
                continue;
            }
            let hres = self.structure_from(handler_block, continuation);
            let mut hbody = hres.stmts;
            // catch variable: first Assign(dest, CatchException) if present
            let mut catch_var = "e".to_string();
            if let Some(pos) = hbody.iter().position(|s| {
                matches!(
                    s,
                    SStmt::Assign {
                        expr: Expr::CatchException,
                        ..
                    }
                )
            }) {
                if let SStmt::Assign { dest, .. } = &hbody[pos] {
                    catch_var = dest.clone();
                }
                hbody.remove(pos);
            }
            catches.push((ty.clone(), catch_var, hbody));
        }
        if catches.is_empty() {
            return Some((body, continuation));
        }
        let stmt = SStmt::TryCatch {
            body: std::mem::take(&mut body),
            catches,
        };
        Some((vec![stmt], continuation))
    }
}

/// Pair monitor-enter/exit statements at each nesting level into
/// `synchronized` blocks (unmatched enters/exits are left as-is and
/// rendered as comments by the Java writer).
pub fn pair_monitors(stmts: Vec<SStmt>) -> Vec<SStmt> {
    // recurse into child bodies first
    let processed: Vec<SStmt> = stmts
        .into_iter()
        .map(|s| match s {
            SStmt::If {
                cond,
                then_body,
                else_body,
            } => SStmt::If {
                cond,
                then_body: pair_monitors(then_body),
                else_body: pair_monitors(else_body),
            },
            SStmt::While { cond, body } => SStmt::While {
                cond,
                body: pair_monitors(body),
            },
            SStmt::DoWhile { body, cond } => SStmt::DoWhile {
                body: pair_monitors(body),
                cond,
            },
            SStmt::Switch { expr, cases } => SStmt::Switch {
                expr,
                cases: cases
                    .into_iter()
                    .map(|(k, b)| (k, pair_monitors(b)))
                    .collect(),
            },
            SStmt::TryCatch { body, catches } => SStmt::TryCatch {
                body: pair_monitors(body),
                catches: catches
                    .into_iter()
                    .map(|(t, v, b)| (t, v, pair_monitors(b)))
                    .collect(),
            },
            SStmt::Synchronized { expr, body } => SStmt::Synchronized {
                expr,
                body: pair_monitors(body),
            },
            other => other,
        })
        .collect();

    let mut out: Vec<SStmt> = Vec::new();
    let mut i = 0usize;
    while i < processed.len() {
        if let SStmt::MonitorEnter(expr) = &processed[i] {
            // find matching exit at this level (depth counting, any expr)
            let mut depth = 1i32;
            let mut j = i + 1;
            let mut matched: Option<usize> = None;
            while j < processed.len() {
                match &processed[j] {
                    SStmt::MonitorEnter(_) => depth += 1,
                    SStmt::MonitorExit(_) => {
                        depth -= 1;
                        if depth == 0 {
                            matched = Some(j);
                            break;
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            if let Some(j) = matched {
                let body: Vec<SStmt> = pair_monitors(processed[i + 1..j].to_vec());
                out.push(SStmt::Synchronized {
                    expr: expr.clone(),
                    body,
                });
                i = j + 1;
                continue;
            }
        }
        out.push(processed[i].clone());
        i += 1;
    }
    out
}

pub fn structure(
    func: &SsaFunction,
    cfg: &Cfg,
    tries: &[IrTry],
    var_types: HashMap<String, String>,
) -> Vec<SStmt> {
    let mut s = Structurer::new(func, cfg, tries, var_types);
    pair_monitors(s.run())
}

#[allow(dead_code)]
fn _phi_unused(p: &Phi) -> usize {
    p.operands.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairs_monitors_into_synchronized() {
        let stmts = vec![
            SStmt::Assign {
                dest: "v0".into(),
                expr: Expr::Lit("1".into()),
                ty: Some("int".into()),
            },
            SStmt::MonitorEnter(Expr::Reg("v1".into())),
            SStmt::MonitorEnter(Expr::Reg("v2".into())),
            SStmt::Return(None),
            SStmt::MonitorExit(Expr::Reg("v2".into())),
            SStmt::MonitorExit(Expr::Reg("v1".into())),
            SStmt::Return(None),
        ];
        let out = pair_monitors(stmts);
        assert_eq!(out.len(), 3);
        match &out[1] {
            SStmt::Synchronized { expr, body } => {
                assert_eq!(expr, &Expr::Reg("v1".into()));
                assert_eq!(body.len(), 1);
                assert!(matches!(body[0], SStmt::Synchronized { .. }));
            }
            other => panic!("expected synchronized block, got {other:?}"),
        }
        // unmatched enter stays as-is
        let lone = vec![SStmt::MonitorEnter(Expr::Reg("v1".into()))];
        assert_eq!(pair_monitors(lone).len(), 1);
    }
}
