use std::collections::HashMap;
use std::fmt::Write as _;

#[derive(Clone, Copy, PartialEq, Eq)]
enum InsKind {
    Goto,
    GotoLabel,
    CondJump,
    CondLabel,
    Return,
    Other,
}

#[derive(Clone)]
struct SmaliIns {
    text: String,
    line_num: usize,
    kind: InsKind,
    children_above: Vec<usize>,
    parents_above: Vec<usize>,
}

fn classify_line(t: &str) -> InsKind {
    if t.starts_with("goto") {
        InsKind::Goto
    } else if t.starts_with(":goto") {
        InsKind::GotoLabel
    } else if t.starts_with("if-") {
        InsKind::CondJump
    } else if t.starts_with(":cond") {
        InsKind::CondLabel
    } else if t.starts_with("return") {
        InsKind::Return
    } else {
        InsKind::Other
    }
}

fn extract_label_key(t: &str) -> Option<String> {
    let colon = t.find(':')?;
    let rest = t[colon..].trim();
    let end = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
    if end <= 1 {
        return None;
    }
    Some(rest[..end].to_string())
}

fn escape_dot_label(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '\\' | '"' | '<' | '>' | '{' | '}' | '|' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
}

fn method_matches(header_method_token: &str, target: &str) -> bool {
    if target.is_empty() {
        return true;
    }
    if header_method_token == target {
        return true;
    }
    let h_short = header_method_token
        .find('(')
        .map(|i| &header_method_token[..i])
        .unwrap_or(header_method_token);
    let t_short = target.find('(').map(|i| &target[..i]).unwrap_or(target);
    header_method_token == t_short || h_short == t_short
}

/// Zero-copy fast Smali Control-Flow Graph DOT builder.
/// Scans raw Smali UTF-8 bytes directly without regex splits and caps large methods at 650 nodes
/// so GraphFragment renders in milliseconds instead of hanging on big classes.
pub fn build_smali_flow_dot(data: &[u8], method_name: &str) -> Result<String, String> {
    let text = String::from_utf8_lossy(data);
    let target = method_name.trim();

    let mut in_method = false;
    let mut matched_method = String::new();
    let mut instructions: Vec<SmaliIns> = Vec::with_capacity(128);
    let mut label_to_idx: HashMap<String, usize> = HashMap::new();
    let mut pending_jumps: HashMap<String, Vec<usize>> = HashMap::new();
    let mut truncated = false;

    for (idx_line, raw_line) in text.lines().enumerate() {
        let trim = raw_line.trim();
        if trim.is_empty() {
            continue;
        }
        if !in_method {
            if trim.starts_with(".method ") || trim == ".method" {
                let last_tok = trim.split_whitespace().last().unwrap_or("");
                if method_matches(last_tok, target) {
                    in_method = true;
                    matched_method = last_tok.to_string();
                }
            }
            continue;
        }

        if trim.starts_with(".end method") {
            break;
        }
        if trim.starts_with('.') || trim.starts_with('#') {
            continue;
        }

        if instructions.len() >= 650 {
            truncated = true;
            break;
        }

        let kind = classify_line(trim);
        let line_num = idx_line + 1;
        let lbl = match kind {
            InsKind::GotoLabel | InsKind::CondLabel | InsKind::Goto | InsKind::CondJump => {
                extract_label_key(trim)
            }
            _ => None,
        };

        let cur_idx = instructions.len();
        instructions.push(SmaliIns {
            text: trim.to_string(),
            line_num,
            kind,
            children_above: Vec::new(),
            parents_above: Vec::new(),
        });

        match kind {
            InsKind::GotoLabel | InsKind::CondLabel => {
                if let Some(key) = lbl {
                    if !label_to_idx.contains_key(&key) {
                        if let Some(waiters) = pending_jumps.remove(&key) {
                            for j_idx in waiters {
                                if instructions[j_idx].line_num < line_num {
                                    instructions[cur_idx].parents_above.push(j_idx);
                                }
                            }
                        }
                        label_to_idx.insert(key, cur_idx);
                    }
                }
            }
            InsKind::Goto | InsKind::CondJump => {
                if let Some(key) = lbl {
                    if let Some(&lbl_idx) = label_to_idx.get(&key) {
                        if instructions[lbl_idx].line_num < line_num {
                            instructions[cur_idx].children_above.push(lbl_idx);
                        }
                    } else {
                        pending_jumps.entry(key).or_default().push(cur_idx);
                    }
                }
            }
            _ => {}
        }
    }

    if instructions.is_empty() {
        return Err(format!("No instructions found for method '{}'", target));
    }

    let mut out = String::with_capacity(instructions.len() * 96);
    out.push_str("digraph G{\n\tstart[label=\"start\"]\n\tnode[shape=record];\n");

    for (i, ins) in instructions.iter().enumerate() {
        let _ = write!(out, "\tnode_{} [label=\"<f0>{}|<f1>", ins.line_num, ins.line_num);
        escape_dot_label(&ins.text, &mut out);
        if ins.kind == InsKind::Return {
            out.push_str("\"style=filled,fillcolor=yellow];\n");
        } else {
            out.push_str("\"];\n");
        }

        if i == 0 {
            let _ = writeln!(out, "\tstart->node_{}", ins.line_num);
        } else {
            let prev = &instructions[i - 1];
            let color = match prev.kind {
                InsKind::CondJump => "red",
                InsKind::Goto | InsKind::Return => "white",
                _ => "black",
            };
            let _ = writeln!(
                out,
                "\tedge[color={color}]\n\tnode_{}->node_{}\n\tedge[color=black]",
                prev.line_num, ins.line_num
            );
        }

        let jump_color = match ins.kind {
            InsKind::CondJump => Some("green"),
            InsKind::Goto => Some("orange"),
            _ => None,
        };
        if let Some(jc) = jump_color {
            for &child_idx in &ins.children_above {
                let target_line = instructions[child_idx].line_num;
                let _ = writeln!(
                    out,
                    "\tedge[color={jc}]\n\tnode_{}->node_{target_line}\n\tedge[color=black]",
                    ins.line_num
                );
            }
        }

        for &parent_idx in &ins.parents_above {
            let p = &instructions[parent_idx];
            let pc = match p.kind {
                InsKind::CondJump => Some("green"),
                InsKind::Goto => Some("orange"),
                _ => None,
            };
            if let Some(jc) = pc {
                let _ = writeln!(
                    out,
                    "\tedge[color={jc}]\n\tnode_{}->node_{}\n\tedge[color=black]",
                    p.line_num, ins.line_num
                );
            }
        }
    }

    if truncated {
        let last_ln = instructions.last().map(|x| x.line_num).unwrap_or(0);
        let _ = writeln!(
            out,
            "\tnode_999999 [label=\"<f0>END|<f1>[Capped at 650 ops for {}]\"];\n\tnode_{last_ln}->node_999999",
            matched_method
        );
    }

    out.push('}');
    Ok(out)
}
