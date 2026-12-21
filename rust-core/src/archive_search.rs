use flate2::read::DeflateDecoder;
use memchr::memmem;
use std::fmt::Write as _;
use std::io::Read;

const MAX_ENTRY_BYTES: usize = 2 * 1024 * 1024; // 2 MiB per archive entry
const MAX_LINES_PER_ENTRY: usize = 20_000;
const SNIPPET_MAX_CHARS: usize = 140;

#[inline]
fn u16_le(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn u32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn truncate_snippet(line: &[u8]) -> String {
    let s = String::from_utf8_lossy(line);
    let trimmed = s.trim();
    if trimmed.chars().count() > SNIPPET_MAX_CHARS {
        let mut out: String = trimmed.chars().take(SNIPPET_MAX_CHARS).collect();
        out.push('\u{2026}');
        out
    } else {
        trimmed.to_string()
    }
}

/// Scans an already-loaded byte slice for `query` using SIMD fast-reject and writes
/// `entry_name\tline_no\tsnippet\n` into `out`.
fn scan_entry_bytes(
    entry_name: &str,
    data: &[u8],
    query: &str,
    q_lower: &[u8],
    match_case: bool,
    finder: &memmem::Finder<'_>,
    lower_buf: &mut Vec<u8>,
    max_hits: usize,
    hits: &mut usize,
    out: &mut String,
) {
    if data.is_empty() || *hits >= max_hits {
        return;
    }
    // Binary guard: skip entries containing NUL in the first 4 KiB
    let head = &data[..data.len().min(4096)];
    if memchr::memchr(0, head).is_some() {
        return;
    }

    if match_case {
        // Whole-entry SIMD fast reject
        if finder.find(data).is_none() {
            return;
        }
        let mut line_no = 1usize;
        for line in data.split(|&b| b == b'\n') {
            if line_no > MAX_LINES_PER_ENTRY || *hits >= max_hits {
                break;
            }
            if line.len() >= query.len() && finder.find(line).is_some() {
                let snippet = truncate_snippet(line);
                let _ = writeln!(out, "{entry_name}\t{line_no}\t{snippet}");
                *hits += 1;
            }
            line_no += 1;
        }
    } else {
        let first_lo = q_lower[0];
        let first_hi = first_lo.to_ascii_uppercase();
        // Whole-entry SIMD fast reject before splitting lines
        if first_lo == first_hi {
            if memchr::memchr(first_lo, data).is_none() {
                return;
            }
        } else if memchr::memchr2(first_lo, first_hi, data).is_none() {
            return;
        }

        let q_len = q_lower.len();
        let mut line_no = 1usize;
        for line in data.split(|&b| b == b'\n') {
            if line_no > MAX_LINES_PER_ENTRY || *hits >= max_hits {
                break;
            }
            if line.len() < q_len {
                line_no += 1;
                continue;
            }
            if first_lo == first_hi {
                if memchr::memchr(first_lo, line).is_none() {
                    line_no += 1;
                    continue;
                }
            } else if memchr::memchr2(first_lo, first_hi, line).is_none() {
                line_no += 1;
                continue;
            }
            lower_buf.clear();
            lower_buf.extend(line.iter().map(|b| b.to_ascii_lowercase()));
            if finder.find(lower_buf).is_some() {
                let snippet = truncate_snippet(line);
                let _ = writeln!(out, "{entry_name}\t{line_no}\t{snippet}");
                *hits += 1;
            }
            line_no += 1;
        }
    }
}

/// Zero-copy mmap ZIP/APK/JAR content search with a single reusable decompression buffer.
/// Output format: `entry_name\tline_no\tsnippet\n`
pub fn search_archive_mmap(
    src: &[u8],
    query: &str,
    subfolders: bool,
    match_case: bool,
    max_hits: usize,
) -> Result<String, String> {
    if query.is_empty() || max_hits == 0 {
        return Ok(String::new());
    }
    if !match_case && !query.is_ascii() {
        return Err("Non-ASCII case-insensitive archive search delegates to Java".to_string());
    }

    let (cd_off, cd_end) = crate::dex::find_zip_cd_range_pub(src)?;
    let q_lower_string = query.to_ascii_lowercase();
    let q_bytes = if match_case {
        query.as_bytes()
    } else {
        q_lower_string.as_bytes()
    };
    let finder = memmem::Finder::new(q_bytes);

    let mut inflate_buf: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut lower_buf: Vec<u8> = Vec::with_capacity(512);
    let mut out = String::new();
    let mut hits = 0usize;
    let mut p = cd_off;

    while p + 46 <= cd_end && src[p..p + 4] == [0x50, 0x4B, 0x01, 0x02] && hits < max_hits {
        let gp_flags = u16_le(src, p + 8).unwrap_or(0);
        let method = u16_le(src, p + 10).unwrap_or(0);
        let comp_size = u32_le(src, p + 20).unwrap_or(0) as usize;
        let uncomp_size = u32_le(src, p + 24).unwrap_or(0) as usize;
        let name_len = u16_le(src, p + 28).unwrap_or(0) as usize;
        let extra_len = u16_le(src, p + 30).unwrap_or(0) as usize;
        let comment_len = u16_le(src, p + 32).unwrap_or(0) as usize;
        let lfh_off = u32_le(src, p + 42).unwrap_or(0) as usize;

        let cd_entry_end = p + 46 + name_len + extra_len + comment_len;
        if cd_entry_end > cd_end {
            break;
        }
        p = cd_entry_end;

        // Skip encrypted entries, unsupported compression, or oversized entries
        if (gp_flags & 0x01) != 0 || (method != 0 && method != 8) || uncomp_size > MAX_ENTRY_BYTES {
            continue;
        }

        let name_raw = &src[cd_entry_end - comment_len - extra_len - name_len..cd_entry_end - comment_len - extra_len];
        let name_cow = String::from_utf8_lossy(name_raw);
        let name = name_cow.replace('\\', "/");
        if name.ends_with('/') {
            continue;
        }
        if !subfolders && name.contains('/') {
            continue;
        }
        if crate::is_known_binary_ext_rs(&name) {
            continue;
        }

        if lfh_off + 30 > src.len() || src[lfh_off..lfh_off + 4] != [0x50, 0x4B, 0x03, 0x04] {
            continue;
        }
        let lfh_name_len = u16_le(src, lfh_off + 26).unwrap_or(0) as usize;
        let lfh_extra_len = u16_le(src, lfh_off + 28).unwrap_or(0) as usize;
        let payload_start = lfh_off + 30 + lfh_name_len + lfh_extra_len;
        let Some(payload_end) = payload_start.checked_add(comp_size) else { continue; };
        if payload_end > src.len() {
            continue;
        }
        let payload = &src[payload_start..payload_end];

        if method == 0 {
            // STORED: zero-copy direct mmap scan!
            scan_entry_bytes(
                &name,
                payload,
                query,
                q_lower_string.as_bytes(),
                match_case,
                &finder,
                &mut lower_buf,
                max_hits,
                &mut hits,
                &mut out,
            );
        } else {
            // DEFLATE: stream into single reusable buffer bounded to MAX_ENTRY_BYTES
            inflate_buf.clear();
            let decoder = DeflateDecoder::new(payload);
            let mut limited = decoder.take((MAX_ENTRY_BYTES as u64) + 1);
            if limited.read_to_end(&mut inflate_buf).is_ok() && inflate_buf.len() <= MAX_ENTRY_BYTES {
                scan_entry_bytes(
                    &name,
                    &inflate_buf,
                    query,
                    q_lower_string.as_bytes(),
                    match_case,
                    &finder,
                    &mut lower_buf,
                    max_hits,
                    &mut hits,
                    &mut out,
                );
            }
        }
    }

    Ok(out)
}
