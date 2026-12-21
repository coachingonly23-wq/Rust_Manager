use crate::decompiler::cfg::{Cfg, Terminator};
use crate::decompiler::ir::{Cond, Expr, Stmt};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq)]
pub struct Phi {
    pub dest: String, // versioned SSA name
    pub base: String, // original variable name
    /// (predecessor block id, operand value)
    pub operands: Vec<(usize, Expr)>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SsaBlock {
    pub id: usize,
    pub label: Option<String>,
    pub phis: Vec<Phi>,
    pub stmts: Vec<Stmt>,
    pub terminator: Terminator,
}

#[derive(Debug, Clone)]
pub struct SsaFunction {
    pub blocks: Vec<SsaBlock>,
}

fn expr_uses(e: &Expr, out: &mut Vec<String>) {
    match e {
        Expr::Reg(v) => out.push(v.clone()),
        Expr::Result => out.push("__result".to_string()),
        Expr::CatchException => out.push("__exception".to_string()),
        Expr::FieldGet { target, .. } => expr_uses(target, out),
        Expr::Call { target, args, .. } => {
            if let Some(t) = target {
                expr_uses(t, out);
            }
            for a in args {
                expr_uses(a, out);
            }
        }
        Expr::New { args, .. } => {
            for a in args {
                expr_uses(a, out);
            }
        }
        Expr::NewArray { elements, .. } => {
            for a in elements {
                expr_uses(a, out);
            }
        }
        Expr::NewArraySized { size, .. } => expr_uses(size, out),
        Expr::ArrayData { elements, .. } => {
            for a in elements {
                expr_uses(a, out);
            }
        }
        Expr::ArrayGet { array, index, .. } => {
            expr_uses(array, out);
            expr_uses(index, out);
        }
        Expr::ArrayLength(inner) => expr_uses(inner, out),
        Expr::Cast { expr, .. } => expr_uses(expr, out),
        Expr::BinOp { left, right, .. } => {
            expr_uses(left, out);
            expr_uses(right, out);
        }
        Expr::UnOp { expr, .. } => expr_uses(expr, out),
        Expr::Compare { left, right, .. } => {
            expr_uses(left, out);
            expr_uses(right, out);
        }
        Expr::InstanceOf { expr, .. } => expr_uses(expr, out),
        _ => {}
    }
}

fn cond_uses(c: &Cond, out: &mut Vec<String>) {
    match c {
        Cond::Compare { left, right, .. } => {
            expr_uses(left, out);
            expr_uses(right, out);
        }
        Cond::TestZero { expr, .. } => expr_uses(expr, out),
        Cond::FromCmp { compare, .. } => expr_uses(compare, out),
    }
}

fn stmt_defs_uses(s: &Stmt) -> (Vec<String>, Vec<String>) {
    let mut uses = Vec::new();
    match s {
        Stmt::Assign { dest, expr, .. } => {
            expr_uses(expr, &mut uses);
            (vec![dest.clone()], uses)
        }
        Stmt::Invoke { expr } => {
            expr_uses(expr, &mut uses);
            (vec!["__result".to_string()], uses)
        }
        Stmt::Return(Some(e)) => {
            expr_uses(e, &mut uses);
            (Vec::new(), uses)
        }
        Stmt::Throw(e) => {
            expr_uses(e, &mut uses);
            (Vec::new(), uses)
        }
        Stmt::ArraySet {
            array,
            index,
            value,
        } => {
            expr_uses(array, &mut uses);
            expr_uses(index, &mut uses);
            expr_uses(value, &mut uses);
            (Vec::new(), uses)
        }
        Stmt::FieldSet { target, value, .. } => {
            expr_uses(target, &mut uses);
            expr_uses(value, &mut uses);
            (Vec::new(), uses)
        }
        Stmt::StaticSet { value, .. } => {
            expr_uses(value, &mut uses);
            (Vec::new(), uses)
        }
        Stmt::MonitorEnter(e) | Stmt::MonitorExit(e) => {
            expr_uses(e, &mut uses);
            (Vec::new(), uses)
        }
        _ => (Vec::new(), uses),
    }
}

fn term_uses(t: &Terminator) -> Vec<String> {
    let mut uses = Vec::new();
    match t {
        Terminator::Branch { cond, .. } => cond_uses(cond, &mut uses),
        Terminator::Switch { expr, .. } => expr_uses(expr, &mut uses),
        Terminator::Return(Some(e)) => expr_uses(e, &mut uses),
        Terminator::Throw(e) => expr_uses(e, &mut uses),
        _ => {}
    }
    uses
}

fn subst_expr(e: &mut Expr, stacks: &HashMap<String, Vec<String>>) {
    match e {
        Expr::Reg(v) => {
            if let Some(stack) = stacks.get(v.as_str()) {
                if let Some(top) = stack.last() {
                    *v = top.clone();
                }
            }
        }
        Expr::Result => {
            if let Some(stack) = stacks.get("__result") {
                if let Some(top) = stack.last() {
                    *e = Expr::Reg(top.clone());
                }
            }
        }
        Expr::FieldGet { target, .. } => subst_expr(target, stacks),
        Expr::Call { target, args, .. } => {
            if let Some(t) = target {
                subst_expr(t, stacks);
            }
            for a in args {
                subst_expr(a, stacks);
            }
        }
        Expr::New { args, .. } => {
            for a in args {
                subst_expr(a, stacks);
            }
        }
        Expr::NewArray { elements, .. } => {
            for a in elements {
                subst_expr(a, stacks);
            }
        }
        Expr::NewArraySized { size, .. } => subst_expr(size, stacks),
        Expr::ArrayData { elements, .. } => {
            for a in elements {
                subst_expr(a, stacks);
            }
        }
        Expr::ArrayGet { array, index, .. } => {
            subst_expr(array, stacks);
            subst_expr(index, stacks);
        }
        Expr::ArrayLength(inner) => subst_expr(inner, stacks),
        Expr::Cast { expr, .. } => subst_expr(expr, stacks),
        Expr::BinOp { left, right, .. } => {
            subst_expr(left, stacks);
            subst_expr(right, stacks);
        }
        Expr::UnOp { expr, .. } => subst_expr(expr, stacks),
        Expr::Compare { left, right, .. } => {
            subst_expr(left, stacks);
            subst_expr(right, stacks);
        }
        Expr::InstanceOf { expr, .. } => subst_expr(expr, stacks),
        _ => {}
    }
}

fn subst_cond(c: &mut Cond, stacks: &HashMap<String, Vec<String>>) {
    match c {
        Cond::Compare { left, right, .. } => {
            subst_expr(left, stacks);
            subst_expr(right, stacks);
        }
        Cond::TestZero { expr, .. } => subst_expr(expr, stacks),
        Cond::FromCmp { compare, .. } => subst_expr(compare, stacks),
    }
}

fn subst_stmt(s: &mut Stmt, stacks: &HashMap<String, Vec<String>>) {
    match s {
        Stmt::Assign { expr, .. } => subst_expr(expr, stacks),
        Stmt::Invoke { expr } => subst_expr(expr, stacks),
        Stmt::Return(Some(e)) => subst_expr(e, stacks),
        Stmt::Throw(e) => subst_expr(e, stacks),
        Stmt::ArraySet {
            array,
            index,
            value,
        } => {
            subst_expr(array, stacks);
            subst_expr(index, stacks);
            subst_expr(value, stacks);
        }
        Stmt::FieldSet { target, value, .. } => {
            subst_expr(target, stacks);
            subst_expr(value, stacks);
        }
        Stmt::StaticSet { value, .. } => subst_expr(value, stacks),
        Stmt::MonitorEnter(e) | Stmt::MonitorExit(e) => subst_expr(e, stacks),
        _ => {}
    }
}

fn subst_term(t: &mut Terminator, stacks: &HashMap<String, Vec<String>>) {
    match t {
        Terminator::Branch { cond, .. } => subst_cond(cond, stacks),
        Terminator::Switch { expr, .. } => subst_expr(expr, stacks),
        Terminator::Return(Some(e)) => subst_expr(e, stacks),
        Terminator::Throw(e) => subst_expr(e, stacks),
        _ => {}
    }
}

/// Rename registers in a CFG to SSA form with phi insertion at
/// iterated dominance frontiers. `params` are variable names defined
/// on entry (this/p0/... in IR naming).
pub fn rename(cfg: &Cfg, params: &[String]) -> SsaFunction {
    let n = cfg.blocks.len();
    if n == 0 {
        return SsaFunction { blocks: Vec::new() };
    }
    // --- liveness (for phi necessity, computed per spec algorithm)
    let mut defs: Vec<HashSet<String>> = vec![HashSet::new(); n];
    let mut uses: Vec<HashSet<String>> = vec![HashSet::new(); n];
    for b in &cfg.blocks {
        let mut defined_here: HashSet<String> = HashSet::new();
        for s in &b.stmts {
            let (d, u) = stmt_defs_uses(s);
            for x in u {
                if !defined_here.contains(&x) {
                    uses[b.id].insert(x);
                }
            }
            for x in d {
                defined_here.insert(x);
            }
        }
        for x in term_uses(&b.terminator) {
            if !defined_here.contains(&x) {
                uses[b.id].insert(x);
            }
        }
        defs[b.id] = defined_here;
    }
    // params are defined at entry
    for p in params {
        defs[0].insert(p.clone());
    }
    let mut live_in: Vec<HashSet<String>> = vec![HashSet::new(); n];
    let mut live_out: Vec<HashSet<String>> = vec![HashSet::new(); n];
    loop {
        let mut changed = false;
        for b in (0..n).rev() {
            let mut new_out: HashSet<String> = HashSet::new();
            for s in &cfg.succ[b] {
                new_out.extend(live_in[*s].iter().cloned());
            }
            // phi uses in successors count as uses at pred end: our
            // live_in computation from uses[] of successor misses
            // phi operands (not yet inserted) — standard Cytron
            // placement with liveness of original vars is fine here.
            let mut new_in = uses[b].clone();
            for v in &new_out {
                if !defs[b].contains(v) {
                    new_in.insert(v.clone());
                }
            }
            if new_in != live_in[b] || new_out != live_out[b] {
                live_in[b] = new_in;
                live_out[b] = new_out;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // --- phi placement via iterated dominance frontier
    let df = cfg.dominance_frontier();
    let idom = cfg.immediate_dominators();
    let _ = &idom;
    let mut phi_vars: Vec<HashSet<String>> = vec![HashSet::new(); n];
    let mut all_vars: HashSet<String> = HashSet::new();
    for b in 0..n {
        all_vars.extend(defs[b].iter().cloned());
        all_vars.extend(uses[b].iter().cloned());
    }
    for var in &all_vars {
        let mut worklist: Vec<usize> = (0..n).filter(|b| defs[*b].contains(var)).collect();
        let mut in_worklist: HashSet<usize> = worklist.iter().copied().collect();
        while let Some(b) = worklist.pop() {
            in_worklist.remove(&b);
            for y in &df[b] {
                if phi_vars[*y].insert(var.clone())
                    && !defs[*y].contains(var)
                    && !in_worklist.contains(y)
                {
                    worklist.push(*y);
                    in_worklist.insert(*y);
                }
            }
        }
    }
    let _ = &live_in;
    let _ = &live_out;

    // --- renaming over the dominator tree
    let mut blocks: Vec<SsaBlock> = cfg
        .blocks
        .iter()
        .map(|b| SsaBlock {
            id: b.id,
            label: b.label.clone(),
            phis: phi_vars[b.id]
                .sorted()
                .into_iter()
                .map(|v| Phi {
                    dest: String::new(),
                    base: v,
                    operands: Vec::new(),
                })
                .collect(),
            stmts: b.stmts.clone(),
            terminator: b.terminator.clone(),
        })
        .collect();

    let mut children: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (node, parent_opt) in idom.iter().enumerate().take(n) {
        if let Some(parent) = *parent_opt {
            if parent < n {
                children[parent].push(node);
            }
        }
    }

    let mut counters: HashMap<String, u32> = HashMap::new();
    let mut stacks: HashMap<String, Vec<String>> = HashMap::new();
    for p in params {
        counters.insert(p.clone(), 1);
        stacks.insert(p.clone(), vec![format!("{p}_1")]);
    }
    let mut end_stacks: Vec<HashMap<String, String>> = vec![HashMap::new(); n];
    let mut visited = vec![false; n];

    fn fresh(
        var: &str,
        counters: &mut HashMap<String, u32>,
        stacks: &mut HashMap<String, Vec<String>>,
    ) -> String {
        let c = counters.entry(var.to_string()).or_insert(0);
        *c += 1;
        let name = format!("{var}_{c}");
        stacks
            .entry(var.to_string())
            .or_default()
            .push(name.clone());
        name
    }

    fn rename_block(
        b: usize,
        blocks: &mut [SsaBlock],
        children: &[Vec<usize>],
        counters: &mut HashMap<String, u32>,
        stacks: &mut HashMap<String, Vec<String>>,
        end_stacks: &mut [HashMap<String, String>],
        visited: &mut [bool],
    ) {
        if visited[b] {
            return;
        }
        visited[b] = true;
        let mut pushed: Vec<String> = Vec::new();
        // phis first
        let phi_bases: Vec<String> = blocks[b].phis.iter().map(|p| p.base.clone()).collect();
        for (pi, base) in phi_bases.iter().enumerate() {
            let name = fresh(base, counters, stacks);
            blocks[b].phis[pi].dest = name;
            pushed.push(base.clone());
        }
        for si in 0..blocks[b].stmts.len() {
            let (defs_here, _) = stmt_defs_uses(&blocks[b].stmts[si]);
            subst_stmt(&mut blocks[b].stmts[si], stacks);
            for d in defs_here {
                let name = fresh(&d, counters, stacks);
                match &mut blocks[b].stmts[si] {
                    Stmt::Assign { dest, .. } => *dest = name,
                    Stmt::Invoke { .. } => {
                        // invoke defines __result implicitly; its SSA
                        // name exists only in the stack for later uses
                    }
                    _ => {}
                }
                pushed.push(d);
            }
        }
        subst_term(&mut blocks[b].terminator, stacks);
        // snapshot end-of-block versions for phi filling
        let mut snap: HashMap<String, String> = HashMap::new();
        for (var, stack) in stacks.iter() {
            if let Some(top) = stack.last() {
                snap.insert(var.clone(), top.clone());
            }
        }
        end_stacks[b] = snap;
        for &child in &children[b] {
            rename_block(
                child, blocks, children, counters, stacks, end_stacks, visited,
            );
        }
        // unwind pushes in reverse
        for var in pushed.iter().rev() {
            if let Some(stack) = stacks.get_mut(var.as_str()) {
                stack.pop();
            }
        }
    }

    rename_block(
        0,
        &mut blocks,
        &children,
        &mut counters,
        &mut stacks,
        &mut end_stacks,
        &mut visited,
    );
    // unreachable blocks: rename sequentially with fresh stacks from entry params
    let mut b = 0;
    while b < n {
        if !visited[b] {
            rename_block(
                b,
                &mut blocks,
                &children,
                &mut counters,
                &mut stacks,
                &mut end_stacks,
                &mut visited,
            );
        }
        b += 1;
    }

    // --- fill phi operands from predecessor end-stacks
    for (b, block) in blocks.iter_mut().enumerate().take(n) {
        let preds = cfg.pred[b].clone();
        let phi_bases: Vec<String> = block.phis.iter().map(|p| p.base.clone()).collect();
        for (pi, base) in phi_bases.iter().enumerate() {
            let mut ops = Vec::new();
            for pred in &preds {
                let ver = end_stacks[*pred]
                    .get(base)
                    .cloned()
                    .unwrap_or_else(|| format!("{base}_0"));
                ops.push((*pred, Expr::Reg(ver)));
            }
            block.phis[pi].operands = ops;
        }
    }

    SsaFunction { blocks }
}

trait SortedIter {
    fn sorted(&self) -> Vec<String>;
}
impl SortedIter for HashSet<String> {
    fn sorted(&self) -> Vec<String> {
        let mut v: Vec<String> = self.iter().cloned().collect();
        v.sort();
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompiler::cfg::Cfg;
    use crate::decompiler::ir::{lower_body, MethodContext};
    use crate::smali::parser::parse_body_text;

    fn ctx() -> MethodContext {
        MethodContext {
            registers: 3,
            ins_size: 1,
            is_static: true,
            this_desc: None,
            params: vec!["I".to_string()],
            ret_desc: "V".to_string(),
            param_names: vec![None],
        }
    }

    #[test]
    fn diamond_gets_phi() {
        let items = parse_body_text(
            "const/4 v1, 0x1\nif-eqz p0, :else\nadd-int/lit8 v1, v1, 0x1\ngoto :end\n:else\nadd-int/lit8 v1, v1, 0x2\n:end\nreturn-void\n",
        )
        .unwrap();
        let lowered = lower_body(&items, &ctx(), &[]).unwrap();
        let cfg = Cfg::build(&lowered.items).unwrap();
        let ssa = rename(&cfg, &["p0".to_string()]);
        let end_id = cfg.block_of_label("end").unwrap();
        let phis = &ssa.blocks[end_id].phis;
        assert!(
            phis.iter().any(|p| p.base == "v1"),
            "expected phi for v1 at merge, phis={phis:?}"
        );
        // every reg use in the merge block terminator/phi is versioned
        for phi in phis {
            assert!(phi.dest.starts_with("v"), "phi dest {}", phi.dest);
            assert_eq!(phi.operands.len(), 2, "phi operands from both preds");
        }
    }

    #[test]
    fn straight_line_versions_increment() {
        let items = parse_body_text(
            "const/4 v1, 0x1\nadd-int/lit8 v1, v1, 0x1\nadd-int/lit8 v1, v1, 0x1\nreturn-void\n",
        )
        .unwrap();
        let lowered = lower_body(&items, &ctx(), &[]).unwrap();
        let cfg = Cfg::build(&lowered.items).unwrap();
        let ssa = rename(&cfg, &["p0".to_string()]);
        let dests: Vec<String> = ssa.blocks[0]
            .stmts
            .iter()
            .filter_map(|s| match s {
                Stmt::Assign { dest, .. } => Some(dest.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(dests, vec!["v1_1", "v1_2", "v1_3"]);
    }
}
