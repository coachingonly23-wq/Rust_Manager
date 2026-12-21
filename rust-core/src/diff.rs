use std::fmt::Write as _;

#[inline]
fn hash_bytes_fnv1a(b: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &byte in b {
        h ^= byte as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Fast Rust line-hash + Myers DP diff on raw byte slices.
/// Emits compact lines:
/// - `E\t<old1>\t<new1>` (equal)
/// - `D\t<old1>` (delete from left)
/// - `I\t<new1>` (insert from right)
pub fn diff_byte_slices(left: &[u8], right: &[u8], max_lines: usize) -> Result<String, String> {
    let a: Vec<&[u8]> = left.split(|&b| b == b'\n').take(max_lines).collect();
    let b: Vec<&[u8]> = right.split(|&b| b == b'\n').take(max_lines).collect();

    let mut prefix = 0usize;
    let max_pre = a.len().min(b.len());
    while prefix < max_pre && a[prefix] == b[prefix] {
        prefix += 1;
    }

    let mut suffix = 0usize;
    let max_suf = max_pre - prefix;
    while suffix < max_suf && a[a.len() - 1 - suffix] == b[b.len() - 1 - suffix] {
        suffix += 1;
    }

    let ha: Vec<u64> = a[prefix..a.len() - suffix].iter().map(|s| hash_bytes_fnv1a(s)).collect();
    let hb: Vec<u64> = b[prefix..b.len() - suffix].iter().map(|s| hash_bytes_fnv1a(s)).collect();

    let mut out = String::with_capacity((a.len() + b.len()) * 10);
    for i in 0..prefix {
        let _ = writeln!(out, "E\t{}\t{}", i + 1, i + 1);
    }

    let n = ha.len();
    let m = hb.len();

    if n == 0 || m == 0 {
        for i in 0..n {
            let _ = writeln!(out, "D\t{}", prefix + i + 1);
        }
        for j in 0..m {
            let _ = writeln!(out, "I\t{}", prefix + j + 1);
        }
    } else if n + m <= 2500 {
        if let Some(ops) = myers_diff(&ha, &hb, 1200) {
            for op in ops {
                match op {
                    Op::Eq(i, j) => {
                        let _ = writeln!(out, "E\t{}\t{}", prefix + i + 1, prefix + j + 1);
                    }
                    Op::Del(i) => {
                        let _ = writeln!(out, "D\t{}", prefix + i + 1);
                    }
                    Op::Ins(j) => {
                        let _ = writeln!(out, "I\t{}", prefix + j + 1);
                    }
                }
            }
        } else {
            let common = n.min(m);
            for k in 0..common {
                if ha[k] == hb[k] && a[prefix + k] == b[prefix + k] {
                    let _ = writeln!(out, "E\t{}\t{}", prefix + k + 1, prefix + k + 1);
                } else {
                    let _ = writeln!(out, "D\t{}", prefix + k + 1);
                    let _ = writeln!(out, "I\t{}", prefix + k + 1);
                }
            }
            for k in common..n { let _ = writeln!(out, "D\t{}", prefix + k + 1); }
            for k in common..m { let _ = writeln!(out, "I\t{}", prefix + k + 1); }
        }
    } else {
        // Fallback linear pairing for massive binary-like files to guarantee O(N+M) non-blocking UI
        let common = n.min(m);
        for k in 0..common {
            if ha[k] == hb[k] && a[prefix + k] == b[prefix + k] {
                let _ = writeln!(out, "E\t{}\t{}", prefix + k + 1, prefix + k + 1);
            } else {
                let _ = writeln!(out, "D\t{}", prefix + k + 1);
                let _ = writeln!(out, "I\t{}", prefix + k + 1);
            }
        }
        for k in common..n {
            let _ = writeln!(out, "D\t{}", prefix + k + 1);
        }
        for k in common..m {
            let _ = writeln!(out, "I\t{}", prefix + k + 1);
        }
    }

    let a_suf_start = a.len() - suffix;
    let b_suf_start = b.len() - suffix;
    for k in 0..suffix {
        let _ = writeln!(out, "E\t{}\t{}", a_suf_start + k + 1, b_suf_start + k + 1);
    }

    Ok(out)
}

#[derive(Clone, Copy)]
enum Op {
    Eq(usize, usize),
    Del(usize),
    Ins(usize),
}

fn myers_diff(a: &[u64], b: &[u64], max_d: isize) -> Option<Vec<Op>> {
    let n = a.len() as isize;
    let m = b.len() as isize;
    let max = (n + m).min(max_d) as usize;
    let offset = (n + m) as isize;
    let mut v = vec![0isize; 2 * (n + m) as usize + 1];
    let mut trace: Vec<Vec<isize>> = Vec::with_capacity(max.min(256));
    let mut solved = false;

    'outer: for d in 0..=max as isize {
        trace.push(v.clone());
        for k in (-d..=d).step_by(2) {
            let mut x = if k == -d || (k != d && v[(k - 1 + offset) as usize] < v[(k + 1 + offset) as usize]) {
                v[(k + 1 + offset) as usize]
            } else {
                v[(k - 1 + offset) as usize] + 1
            };
            let mut y = x - k;
            while x < n && y < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            v[(k + offset) as usize] = x;
            if x >= n && y >= m {
                solved = true;
                break 'outer;
            }
        }
    }
    if !solved {
        return None;
    }

    let mut ops = Vec::with_capacity((n + m) as usize);
    let mut x = n;
    let mut y = m;
    for d in (0..trace.len() as isize).rev() {
        let snap = &trace[d as usize];
        let k = x - y;
        let prev_k = if k == -d || (k != d && snap[(k - 1 + offset) as usize] < snap[(k + 1 + offset) as usize]) {
            k + 1
        } else {
            k - 1
        };
        let prev_x = snap[(prev_k + offset) as usize];
        let prev_y = prev_x - prev_k;

        while x > prev_x && y > prev_y {
            x -= 1;
            y -= 1;
            ops.push(Op::Eq(x as usize, y as usize));
        }
        if d > 0 {
            if x > prev_x {
                x -= 1;
                ops.push(Op::Del(x as usize));
            } else if y > prev_y {
                y -= 1;
                ops.push(Op::Ins(y as usize));
            }
        }
    }
    ops.reverse();
    Some(ops)
}
