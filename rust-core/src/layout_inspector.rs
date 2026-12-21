// Pure-Rust Advanced Layout Inspector Engine.
// Parses Android UI hierarchy XML dumps (UIAutomator / AccessibilityService / decoded layout XML),
// builds an annotated tree with bounds & a11y diagnostics, performs (x, y) coordinate hit-testing,
// and computes class/resource statistics. Original clean-room implementation.

use std::collections::HashMap;
use std::fmt::Write as _;

#[derive(Clone, Debug, Default)]
pub struct LayoutNode {
    pub depth: usize,
    pub path: String,
    pub class_name: String,
    pub package: String,
    pub resource_id: String,
    pub text: String,
    pub content_desc: String,
    pub clickable: bool,
    pub scrollable: bool,
    pub enabled: bool,
    pub focused: bool,
    pub checked: bool,
    pub password: bool,
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
    pub has_bounds: bool,
}

impl LayoutNode {
    fn width(&self) -> i32 {
        (self.right - self.left).max(0)
    }
    fn height(&self) -> i32 {
        (self.bottom - self.top).max(0)
    }
    fn area(&self) -> i64 {
        (self.width() as i64) * (self.height() as i64)
    }
    fn short_class(&self) -> &str {
        self.class_name.rsplit('.').next().unwrap_or(&self.class_name)
    }
    fn contains(&self, x: i32, y: i32) -> bool {
        self.has_bounds && x >= self.left && x <= self.right && y >= self.top && y <= self.bottom
    }
}

fn unescape_xml(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn parse_bounds(raw: &str) -> Option<(i32, i32, i32, i32)> {
    // Expected format: [left,top][right,bottom]
    let stripped = raw.trim().strip_prefix('[')?;
    let (p1, p2) = stripped.split_once("][")?;
    let p2 = p2.strip_suffix(']')?;
    let (l, t) = p1.split_once(',')?;
    let (r, b) = p2.split_once(',')?;
    Some((
        l.trim().parse().ok()?,
        t.trim().parse().ok()?,
        r.trim().parse().ok()?,
        b.trim().parse().ok()?,
    ))
}

fn parse_attrs(tag_body: &str) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    let bytes = tag_body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let k_start = i;
        while i < bytes.len() && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() && bytes[i] != b'/' {
            i += 1;
        }
        if i == k_start {
            break;
        }
        let key = &tag_body[k_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let quote = bytes[i];
        if quote != b'"' && quote != b'\'' {
            continue;
        }
        i += 1;
        let v_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        let val = unescape_xml(&tag_body[v_start..i]);
        if i < bytes.len() {
            i += 1;
        }
        attrs.push((key.to_string(), val));
    }
    attrs
}

pub fn extract_nodes(xml: &str) -> Vec<LayoutNode> {
    let mut nodes = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut child_counters: Vec<usize> = vec![0];
    let mut i = 0;
    let len = xml.len();

    while i < len {
        let Some(rel_lt) = xml[i..].find('<') else { break; };
        let lt = i + rel_lt;
        if xml[lt..].starts_with("<!--") {
            if let Some(end_c) = xml[lt + 4..].find("-->") {
                i = lt + 4 + end_c + 3;
                continue;
            } else {
                break;
            }
        }
        if xml[lt..].starts_with("<?") {
            if let Some(end_pi) = xml[lt + 2..].find("?>") {
                i = lt + 2 + end_pi + 2;
                continue;
            } else {
                break;
            }
        }
        let Some(rel_gt) = xml[lt + 1..].find('>') else { break; };
        let gt = lt + 1 + rel_gt;
        let inner = xml[lt + 1..gt].trim();
        i = gt + 1;

        if inner.is_empty() {
            continue;
        }
        if inner.starts_with('/') {
            let close_name = inner[1..].trim();
            if close_name == "node" || close_name != "hierarchy" {
                if !stack.is_empty() {
                    stack.pop();
                    child_counters.pop();
                }
            }
            continue;
        }

        let self_closing = inner.ends_with('/');
        let body = if self_closing {
            inner[..inner.len() - 1].trim()
        } else {
            inner
        };

        let (tag_name, attr_str) = match body.find(|c: char| c.is_ascii_whitespace()) {
            Some(pos) => (&body[..pos], &body[pos..]),
            None => (body, ""),
        };

        if tag_name == "hierarchy" {
            continue;
        }

        let depth = stack.len();
        let idx = child_counters.last().copied().unwrap_or(0);
        if let Some(last) = child_counters.last_mut() {
            *last += 1;
        }

        let mut node = LayoutNode {
            depth,
            enabled: true,
            ..Default::default()
        };

        if tag_name != "node" {
            node.class_name = tag_name.to_string();
        }

        for (k, v) in parse_attrs(attr_str) {
            match k.as_str() {
                "class" => node.class_name = v,
                "package" => node.package = v,
                "resource-id" | "android:id" | "id" => node.resource_id = v,
                "text" | "android:text" => node.text = v,
                "content-desc" | "android:contentDescription" => node.content_desc = v,
                "clickable" => node.clickable = v == "true",
                "scrollable" => node.scrollable = v == "true",
                "enabled" => node.enabled = v != "false",
                "focused" => node.focused = v == "true",
                "checked" => node.checked = v == "true",
                "password" => node.password = v == "true",
                "bounds" => {
                    if let Some((l, t, r, b)) = parse_bounds(&v) {
                        node.left = l;
                        node.top = t;
                        node.right = r;
                        node.bottom = b;
                        node.has_bounds = true;
                    }
                }
                _ => {}
            }
        }

        if node.class_name.is_empty() {
            node.class_name = tag_name.to_string();
        }
        let seg = format!("{}[{}]", node.short_class(), idx);
        node.path = if stack.is_empty() {
            seg.clone()
        } else {
            format!("{}/{seg}", stack.join("/"))
        };

        nodes.push(node);

        if !self_closing {
            stack.push(seg);
            child_counters.push(0);
        }
    }

    nodes
}

pub fn parse_layout_hierarchy(xml: &str) -> String {
    let nodes = extract_nodes(xml);
    if nodes.is_empty() {
        return "No layout nodes found. Provide a valid UI hierarchy XML dump or decoded layout XML.".to_string();
    }

    let max_depth = nodes.iter().map(|n| n.depth).max().unwrap_or(0);
    let clickable_cnt = nodes.iter().filter(|n| n.clickable).count();
    let text_cnt = nodes.iter().filter(|n| !n.text.is_empty()).count();
    let pwd_cnt = nodes.iter().filter(|n| n.password).count();
    let missing_a11y = nodes
        .iter()
        .filter(|n| n.clickable && n.text.is_empty() && n.content_desc.is_empty())
        .count();

    let mut out = String::with_capacity(nodes.len() * 80 + 256);
    let _ = writeln!(out, "=== Rust Layout Inspector ===");
    let _ = writeln!(
        out,
        "Nodes: {} | MaxDepth: {} | Clickable: {} | Text: {} | Password: {} | A11yWarn: {}",
        nodes.len(),
        max_depth,
        clickable_cnt,
        text_cnt,
        pwd_cnt,
        missing_a11y
    );
    let _ = writeln!(out);

    for (idx, n) in nodes.iter().enumerate() {
        let indent = "  ".repeat(n.depth.min(24));
        let _ = write!(out, "{indent}[{idx}] {}", n.short_class());
        if !n.resource_id.is_empty() {
            let short_id = n.resource_id.rsplit('/').next().unwrap_or(&n.resource_id);
            let _ = write!(out, " #{short_id}");
        }
        if !n.text.is_empty() {
            let shown: String = n.text.chars().take(48).collect();
            let _ = write!(out, " \"{}\"", shown.replace('\n', "\\n"));
        }
        if !n.content_desc.is_empty() {
            let shown: String = n.content_desc.chars().take(36).collect();
            let _ = write!(out, " desc=\"{}\"", shown.replace('\n', "\\n"));
        }
        let mut flags = Vec::new();
        if n.clickable { flags.push("click"); }
        if n.scrollable { flags.push("scroll"); }
        if n.focused { flags.push("focus"); }
        if n.checked { flags.push("check"); }
        if n.password { flags.push("pwd"); }
        if !n.enabled { flags.push("disabled"); }
        if !flags.is_empty() {
            let _ = write!(out, " [{}]", flags.join(","));
        }
        if n.has_bounds {
            let _ = write!(
                out,
                " @[{},{}][{},{}] ({}x{})",
                n.left,
                n.top,
                n.right,
                n.bottom,
                n.width(),
                n.height()
            );
        }
        let _ = writeln!(out);
    }

    out
}

pub fn find_layout_node_at(xml: &str, x: i32, y: i32) -> String {
    let nodes = extract_nodes(xml);
    let best = nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| n.contains(x, y))
        .min_by_key(|(_, n)| (n.area(), std::cmp::Reverse(n.depth)));

    let Some((idx, n)) = best else {
        return format!("No view node found enclosing ({x}, {y}).");
    };

    let cx = (n.left + n.right) / 2;
    let cy = (n.top + n.bottom) / 2;
    format!(
        "=== Hit-Test Node [{idx}] at ({x}, {y}) ===\n\
         Class      : {}\n\
         Package    : {}\n\
         ResourceID : {}\n\
         Text       : {}\n\
         Desc       : {}\n\
         Bounds     : [{},{}][{},{}]\n\
         Size       : {} x {} px (center {}, {})\n\
         Flags      : clickable={} scrollable={} enabled={} focused={} checked={} password={}\n\
         Path       : {}",
        n.class_name,
        if n.package.is_empty() { "-" } else { &n.package },
        if n.resource_id.is_empty() { "-" } else { &n.resource_id },
        if n.text.is_empty() { "-" } else { &n.text },
        if n.content_desc.is_empty() { "-" } else { &n.content_desc },
        n.left,
        n.top,
        n.right,
        n.bottom,
        n.width(),
        n.height(),
        cx,
        cy,
        n.clickable,
        n.scrollable,
        n.enabled,
        n.focused,
        n.checked,
        n.password,
        n.path
    )
}

pub fn export_layout_stats(xml: &str) -> String {
    let nodes = extract_nodes(xml);
    if nodes.is_empty() {
        return "No layout nodes found.".to_string();
    }
    let mut class_counts: HashMap<String, usize> = HashMap::new();
    let mut pkgs: HashMap<String, usize> = HashMap::new();
    for n in &nodes {
        *class_counts.entry(n.class_name.clone()).or_insert(0) += 1;
        if !n.package.is_empty() {
            *pkgs.entry(n.package.clone()).or_insert(0) += 1;
        }
    }
    let mut top_classes: Vec<_> = class_counts.into_iter().collect();
    top_classes.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut out = String::new();
    let _ = writeln!(out, "=== Layout Statistics ===");
    let _ = writeln!(out, "Total Nodes: {}", nodes.len());
    if !pkgs.is_empty() {
        let mut pvec: Vec<_> = pkgs.into_iter().collect();
        pvec.sort_by(|a, b| b.1.cmp(&a.1));
        let _ = writeln!(out, "Packages: {}", pvec.iter().map(|(p, c)| format!("{p} ({c})")).collect::<Vec<_>>().join(", "));
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "[Top View / Compose Classes]");
    for (cls, cnt) in top_classes.into_iter().take(25) {
        let _ = writeln!(out, "  {cnt:4}  {cls}");
    }
    out
}
