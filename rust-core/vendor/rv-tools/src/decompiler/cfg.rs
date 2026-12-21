use crate::decompiler::ir::{Cond, Expr, FlatItem, Stmt};
use crate::error::{Result, RvError};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq)]
pub enum Terminator {
    Next,
    Goto(String),
    Branch {
        cond: Cond,
        target: String,
    },
    Switch {
        expr: Expr,
        cases: Vec<(Vec<i64>, String)>,
    },
    Return(Option<Expr>),
    Throw(Expr),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Block {
    pub id: usize,
    pub label: Option<String>,
    pub stmts: Vec<Stmt>,
    pub terminator: Terminator,
}

#[derive(Debug, Clone)]
pub struct Cfg {
    pub blocks: Vec<Block>,
    pub succ: Vec<Vec<usize>>,
    pub pred: Vec<Vec<usize>>,
    pub label_to_block: HashMap<String, usize>,
}

impl Cfg {
    pub fn build(items: &[FlatItem]) -> Result<Self> {
        let mut blocks: Vec<Block> = Vec::new();
        let mut cur_label: Option<String> = None;
        let mut cur_stmts: Vec<Stmt> = Vec::new();
        let mut label_to_block: HashMap<String, usize> = HashMap::new();

        fn flush(
            blocks: &mut Vec<Block>,
            label: &mut Option<String>,
            stmts: &mut Vec<Stmt>,
            term: Terminator,
            label_to_block: &mut HashMap<String, usize>,
        ) {
            let id = blocks.len();
            if let Some(l) = label.clone() {
                label_to_block.insert(l, id);
            }
            blocks.push(Block {
                id,
                label: label.take(),
                stmts: std::mem::take(stmts),
                terminator: term,
            });
        }

        for item in items {
            match item {
                FlatItem::Label(l) => {
                    if cur_label.is_some() || !cur_stmts.is_empty() {
                        // multiple labels on same (already started) block:
                        // empty block boundary is only needed when there
                        // are pending statements; a second label simply
                        // also names this block.
                        if !cur_stmts.is_empty() {
                            let term = Terminator::Next;
                            flush(
                                &mut blocks,
                                &mut cur_label,
                                &mut cur_stmts,
                                term,
                                &mut label_to_block,
                            );
                        }
                    }
                    if cur_label.is_none() {
                        cur_label = Some(l.clone());
                        // register now so the block index is stable when
                        // an empty labelled block is flushed later; we
                        // record the upcoming block id.
                        label_to_block.insert(l.clone(), blocks.len());
                    } else {
                        label_to_block.insert(l.clone(), blocks.len());
                    }
                }
                FlatItem::Stmt(stmt) => match stmt {
                    Stmt::Goto(t) => {
                        flush(
                            &mut blocks,
                            &mut cur_label,
                            &mut cur_stmts,
                            Terminator::Goto(t.clone()),
                            &mut label_to_block,
                        );
                    }
                    Stmt::CondBranch { cond, target } => {
                        flush(
                            &mut blocks,
                            &mut cur_label,
                            &mut cur_stmts,
                            Terminator::Branch {
                                cond: cond.clone(),
                                target: target.clone(),
                            },
                            &mut label_to_block,
                        );
                    }
                    Stmt::Switch { expr, cases } => {
                        flush(
                            &mut blocks,
                            &mut cur_label,
                            &mut cur_stmts,
                            Terminator::Switch {
                                expr: expr.clone(),
                                cases: cases.clone(),
                            },
                            &mut label_to_block,
                        );
                    }
                    Stmt::Return(e) => {
                        flush(
                            &mut blocks,
                            &mut cur_label,
                            &mut cur_stmts,
                            Terminator::Return(e.clone()),
                            &mut label_to_block,
                        );
                    }
                    Stmt::Throw(e) => {
                        flush(
                            &mut blocks,
                            &mut cur_label,
                            &mut cur_stmts,
                            Terminator::Throw(e.clone()),
                            &mut label_to_block,
                        );
                    }
                    other => cur_stmts.push(other.clone()),
                },
            }
        }
        if cur_label.is_some() || !cur_stmts.is_empty() || blocks.is_empty() {
            flush(
                &mut blocks,
                &mut cur_label,
                &mut cur_stmts,
                Terminator::Next,
                &mut label_to_block,
            );
        }
        // Rebuild label map from block labels (authoritative).
        label_to_block.clear();
        for b in &blocks {
            if let Some(l) = &b.label {
                label_to_block.insert(l.clone(), b.id);
            }
        }

        let n = blocks.len();
        let mut succ: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut pred: Vec<Vec<usize>> = vec![Vec::new(); n];
        let resolve = |label: &str| -> Result<usize> {
            label_to_block
                .get(label)
                .copied()
                .ok_or_else(|| RvError::invalid_data(format!("undefined label ':{label}' in CFG")))
        };
        for b in &blocks {
            let mut targets: Vec<usize> = Vec::new();
            match &b.terminator {
                Terminator::Next => {
                    if b.id + 1 < n {
                        targets.push(b.id + 1);
                    }
                }
                Terminator::Goto(t) => targets.push(resolve(t)?),
                Terminator::Branch { target, .. } => {
                    targets.push(resolve(target)?);
                    if b.id + 1 < n {
                        targets.push(b.id + 1);
                    }
                }
                Terminator::Switch { cases, .. } => {
                    for (_, t) in cases {
                        let target = resolve(t)?;
                        if !targets.contains(&target) {
                            targets.push(target);
                        }
                    }
                    if b.id + 1 < n && !targets.contains(&(b.id + 1)) {
                        targets.push(b.id + 1);
                    }
                }
                Terminator::Return(_) | Terminator::Throw(_) => {}
            }
            succ[b.id] = targets.clone();
            for t in targets {
                if !pred[t].contains(&b.id) {
                    pred[t].push(b.id);
                }
            }
        }
        Ok(Cfg {
            blocks,
            succ,
            pred,
            label_to_block,
        })
    }

    pub fn block_of_label(&self, label: &str) -> Option<usize> {
        self.label_to_block.get(label).copied()
    }
}

/// Iterative dominator computation over a graph given predecessor
/// lists and a start node. Returns dom sets per node (index space of
/// the graph as given). Nodes unreachable from start get {self}.
pub fn compute_dominators(n: usize, pred: &[Vec<usize>], start: usize) -> Vec<HashSet<usize>> {
    if n == 0 {
        return Vec::new();
    }
    // Reachable set from `start` (following pred edges backwards
    // builds succ on the fly). Unreachable nodes (e.g. exception
    // handler blocks with no normal-flow predecessors) get the
    // singleton set {self} so immediate-dominator computation can
    // never form cycles among them.
    let mut succ: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (node, ps) in pred.iter().enumerate() {
        for p in ps {
            if *p < n {
                succ[*p].push(node);
            }
        }
    }
    let mut reachable = vec![false; n];
    let mut stack = vec![start];
    reachable[start] = true;
    while let Some(u) = stack.pop() {
        for v in &succ[u] {
            if !reachable[*v] {
                reachable[*v] = true;
                stack.push(*v);
            }
        }
    }
    let mut dom: Vec<HashSet<usize>> = (0..n)
        .map(|i| {
            if reachable[i] {
                (0..n).collect::<HashSet<usize>>()
            } else {
                [i].into_iter().collect()
            }
        })
        .collect();
    dom[start] = [start].into_iter().collect();
    loop {
        let mut changed = false;
        for node in 0..n {
            if node == start || pred[node].is_empty() || !reachable[node] {
                continue;
            }
            let mut new_set: Option<HashSet<usize>> = None;
            for p in &pred[node] {
                match &new_set {
                    None => new_set = Some(dom[*p].clone()),
                    Some(cur) => {
                        new_set = Some(cur.intersection(&dom[*p]).copied().collect());
                    }
                }
            }
            let mut set = new_set.unwrap_or_default();
            set.insert(node);
            if set != dom[node] {
                dom[node] = set;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    dom
}

/// Immediate dominators from dominator sets (None for the start).
pub fn immediate_dominators(dom: &[HashSet<usize>], start: usize) -> Vec<Option<usize>> {
    let mut out = vec![None; dom.len()];
    for node in 0..dom.len() {
        if node == start {
            continue;
        }
        let mut best: Option<usize> = None;
        for d in &dom[node] {
            if *d == node {
                continue;
            }
            match best {
                None => best = Some(*d),
                Some(b) => {
                    if dom[*d].len() > dom[b].len() {
                        best = Some(*d);
                    }
                }
            }
        }
        out[node] = best;
    }
    out
}

impl Cfg {
    pub fn dominators(&self) -> Vec<HashSet<usize>> {
        compute_dominators(self.blocks.len(), &self.pred, 0)
    }
    pub fn immediate_dominators(&self) -> Vec<Option<usize>> {
        immediate_dominators(&self.dominators(), 0)
    }
    /// Post-dominators with a virtual exit node appended.
    pub fn postdominators(&self) -> (Vec<HashSet<usize>>, Vec<Option<usize>>) {
        let n = self.blocks.len();
        let exit = n;
        // reversed graph: predecessors in reverse graph = successors here
        let mut rpred: Vec<Vec<usize>> = vec![Vec::new(); n + 1];
        for b in &self.blocks {
            let targets = self.post_successors(b.id);
            for t in targets {
                if t <= n {
                    rpred[t].push(b.id);
                }
            }
        }
        let dom = compute_dominators(n + 1, &rpred, exit);
        let idom = immediate_dominators(&dom, exit);
        (dom, idom)
    }
    fn post_successors(&self, id: usize) -> Vec<usize> {
        let n = self.blocks.len();
        match &self.blocks[id].terminator {
            Terminator::Return(_) | Terminator::Throw(_) => vec![n],
            Terminator::Next => {
                if id + 1 < n {
                    vec![id + 1]
                } else {
                    vec![n]
                }
            }
            _ => {
                let mut s = self.succ[id].clone();
                if s.is_empty() {
                    s.push(n);
                }
                s
            }
        }
    }
    pub fn immediate_postdominators(&self) -> Vec<Option<usize>> {
        self.postdominators().1
    }
    /// Back edges (from, to) where `to` dominates `from`.
    pub fn back_edges(&self) -> Vec<(usize, usize)> {
        let dom = self.dominators();
        let mut out = Vec::new();
        for b in &self.blocks {
            for t in &self.succ[b.id] {
                if dom[b.id].contains(t) {
                    out.push((b.id, *t));
                }
            }
        }
        out
    }
    pub fn dominance_frontier(&self) -> Vec<HashSet<usize>> {
        let idom = self.immediate_dominators();
        let n = self.blocks.len();
        let mut df: Vec<HashSet<usize>> = vec![HashSet::new(); n];
        for b in 0..n {
            if self.pred[b].len() < 2 {
                continue;
            }
            for p in &self.pred[b] {
                let mut runner = Some(*p);
                let mut steps = 0usize;
                while let Some(r) = runner {
                    if idom[b] == Some(r) || steps > n + 1 {
                        break;
                    }
                    df[r].insert(b);
                    runner = idom[r];
                    steps += 1;
                }
            }
        }
        df
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompiler::ir::lower_body;
    use crate::decompiler::ir::MethodContext;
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
    fn diamond_cfg() {
        let items = parse_body_text(
            "const/4 v1, 0x1\nif-eqz p0, :else\nadd-int/lit8 v1, v1, 0x1\ngoto :end\n:else\nadd-int/lit8 v1, v1, 0x2\n:end\nreturn-void\n",
        )
        .unwrap();
        let lowered = lower_body(&items, &ctx(), &[]).unwrap();
        let cfg = Cfg::build(&lowered.items).unwrap();
        assert!(cfg.blocks.len() >= 4, "blocks: {}", cfg.blocks.len());
        let idom = cfg.immediate_dominators();
        let end_block = cfg.block_of_label("end").unwrap();
        assert!(idom[end_block].is_some());
        // end block's idom should be the branch block (0)
        assert_eq!(idom[end_block], Some(0));
    }

    #[test]
    fn loop_back_edge() {
        let items =
            parse_body_text(":loop\nadd-int/lit8 v1, v1, -0x1\nif-nez v1, :loop\nreturn-void\n")
                .unwrap();
        let lowered = lower_body(&items, &ctx(), &[]).unwrap();
        let cfg = Cfg::build(&lowered.items).unwrap();
        let backs = cfg.back_edges();
        assert_eq!(backs.len(), 1, "back edges: {backs:?}");
        assert_eq!(backs[0].1, 0);
    }

    #[test]
    fn undefined_label_errors() {
        let items = parse_body_text("goto :missing\n").unwrap();
        let lowered = lower_body(&items, &ctx(), &[]).unwrap();
        assert!(Cfg::build(&lowered.items).is_err());
    }
}
