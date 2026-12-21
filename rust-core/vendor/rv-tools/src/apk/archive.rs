use crate::core::reader::Reader;
use crate::core::writer::Writer;
use crate::error::{Result, RvError};

// ---------------------------------------------------------------- CRC32

const fn make_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            if c & 1 != 0 {
                c = 0xEDB8_8320 ^ (c >> 1);
            } else {
                c >>= 1;
            }
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

const CRC_TABLE: [u32; 256] = make_crc_table();

pub fn crc32(data: &[u8]) -> u32 {
    let mut c: u32 = 0xFFFF_FFFF;
    for &b in data {
        c = CRC_TABLE[((c ^ (b as u32)) & 0xFF) as usize] ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

pub fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += x as u32;
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}

// ---------------------------------------------------------------- inflate

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u32,
    bit_cnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitReader {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }
    fn bits(&mut self, n: u32) -> Result<u32> {
        while self.bit_cnt < n {
            if self.byte_pos >= self.data.len() {
                return Err(RvError::truncated(
                    self.byte_pos,
                    1,
                    self.data.len(),
                    "deflate stream",
                ));
            }
            self.bit_buf |= (self.data[self.byte_pos] as u32) << self.bit_cnt;
            self.byte_pos += 1;
            self.bit_cnt += 8;
        }
        let v = self.bit_buf & ((1u32 << n) - 1);
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Ok(v)
    }
    fn align_byte(&mut self) {
        let drop = self.bit_cnt % 8;
        self.bit_buf >>= drop;
        self.bit_cnt -= drop;
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.bits(8)? as u8)
    }
}

#[derive(Debug, Clone)]
struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn build(lengths: &[u8]) -> Result<Self> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l > 15 {
                return Err(RvError::invalid_data(format!(
                    "deflate code length {l} > 15"
                )));
            }
            counts[l as usize] += 1;
        }
        counts[0] = 0;
        // Check over-subscription.
        let mut left: i32 = 1;
        for &count in counts.iter().skip(1) {
            left <<= 1;
            left -= count as i32;
            if left < 0 {
                return Err(RvError::invalid_data(
                    "deflate code lengths over-subscribed",
                ));
            }
        }
        let mut offsets = [0u16; 16];
        for len in 1..15 {
            offsets[len + 1] = offsets[len] + counts[len];
        }
        let total: usize = counts.iter().map(|c| *c as usize).sum();
        let mut symbols = vec![0u16; total];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                let idx = offsets[l as usize] as usize;
                symbols[idx] = sym as u16;
                offsets[l as usize] += 1;
            }
        }
        Ok(Huffman { counts, symbols })
    }

    fn decode(&self, br: &mut BitReader) -> Result<u16> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code |= br.bits(1)? as i32;
            let count = self.counts[len] as i32;
            if count > 0 && code - first < count {
                let pos = (index + (code - first)) as usize;
                return self
                    .symbols
                    .get(pos)
                    .copied()
                    .ok_or_else(|| RvError::invalid_data("deflate huffman symbol out of range"));
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(RvError::invalid_data("invalid deflate huffman code"))
    }
}

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn inflate_block(
    br: &mut BitReader,
    lit: &Huffman,
    dist: &Huffman,
    out: &mut Vec<u8>,
    limit: usize,
) -> Result<()> {
    loop {
        let sym = lit.decode(br)?;
        if sym < 256 {
            out.push(sym as u8);
            if out.len() > limit {
                return Err(RvError::invalid_data(
                    "deflate output exceeds expected size limit",
                ));
            }
        } else if sym == 256 {
            return Ok(());
        } else {
            let idx = (sym - 257) as usize;
            if idx >= 29 {
                return Err(RvError::invalid_data(format!(
                    "deflate length symbol {sym} out of range"
                )));
            }
            let mut length = LENGTH_BASE[idx] as usize;
            if LENGTH_EXTRA[idx] > 0 {
                length += br.bits(LENGTH_EXTRA[idx])? as usize;
            }
            let dsym = dist.decode(br)? as usize;
            if dsym >= 30 {
                return Err(RvError::invalid_data(format!(
                    "deflate distance symbol {dsym} out of range"
                )));
            }
            let mut distance = DIST_BASE[dsym] as usize;
            if DIST_EXTRA[dsym] > 0 {
                distance += br.bits(DIST_EXTRA[dsym])? as usize;
            }
            if distance > out.len() {
                return Err(RvError::invalid_data(format!(
                    "deflate distance {distance} beyond output {}",
                    out.len()
                )));
            }
            if out.len() + length > limit {
                return Err(RvError::invalid_data(
                    "deflate output exceeds expected size limit",
                ));
            }
            let start = out.len() - distance;
            for i in 0..length {
                let b = out[start + i];
                out.push(b);
            }
        }
    }
}

pub fn inflate_with_limit(data: &[u8], limit: usize) -> Result<Vec<u8>> {
    let mut br = BitReader::new(data);
    let mut out: Vec<u8> = Vec::new();
    loop {
        let bfinal = br.bits(1)?;
        let btype = br.bits(2)?;
        match btype {
            0 => {
                br.align_byte();
                let len = (br.byte()? as usize) | ((br.byte()? as usize) << 8);
                let nlen = (br.byte()? as usize) | ((br.byte()? as usize) << 8);
                if len ^ 0xFFFF != nlen {
                    return Err(RvError::invalid_data(
                        "stored deflate block LEN/NLEN mismatch",
                    ));
                }
                if out.len() + len > limit {
                    return Err(RvError::invalid_data(
                        "deflate output exceeds expected size limit",
                    ));
                }
                for _ in 0..len {
                    let b = br.byte()?;
                    out.push(b);
                }
            }
            1 => {
                let mut lit_lengths = vec![0u8; 288];
                for item in lit_lengths.iter_mut().take(144) {
                    *item = 8;
                }
                for item in lit_lengths.iter_mut().take(256).skip(144) {
                    *item = 9;
                }
                for item in lit_lengths.iter_mut().take(280).skip(256) {
                    *item = 7;
                }
                for item in lit_lengths.iter_mut().skip(280) {
                    *item = 8;
                }
                let lit = Huffman::build(&lit_lengths)?;
                let dist = Huffman::build(&[5u8; 30])?;
                inflate_block(&mut br, &lit, &dist, &mut out, limit)?;
            }
            2 => {
                let hlit = br.bits(5)? as usize + 257;
                let hdist = br.bits(5)? as usize + 1;
                let hclen = br.bits(4)? as usize + 4;
                if hlit > 288 || hdist > 32 {
                    return Err(RvError::invalid_data(
                        "dynamic deflate block header counts out of range",
                    ));
                }
                const ORDER: [usize; 19] = [
                    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                ];
                let mut cl_lengths = vec![0u8; 19];
                for i in 0..hclen {
                    cl_lengths[ORDER[i]] = br.bits(3)? as u8;
                }
                let cl = Huffman::build(&cl_lengths)?;
                let total = hlit + hdist;
                let mut lengths = vec![0u8; total];
                let mut idx = 0usize;
                while idx < total {
                    let sym = cl.decode(&mut br)?;
                    match sym {
                        0..=15 => {
                            lengths[idx] = sym as u8;
                            idx += 1;
                        }
                        16 => {
                            if idx == 0 {
                                return Err(RvError::invalid_data(
                                    "deflate repeat with no previous length",
                                ));
                            }
                            let prev = lengths[idx - 1];
                            let rep = 3 + br.bits(2)? as usize;
                            if idx + rep > total {
                                return Err(RvError::invalid_data(
                                    "deflate length repeat overruns block header",
                                ));
                            }
                            for _ in 0..rep {
                                lengths[idx] = prev;
                                idx += 1;
                            }
                        }
                        17 => {
                            let rep = 3 + br.bits(3)? as usize;
                            if idx + rep > total {
                                return Err(RvError::invalid_data(
                                    "deflate zero repeat overruns block header",
                                ));
                            }
                            idx += rep;
                        }
                        18 => {
                            let rep = 11 + br.bits(7)? as usize;
                            if idx + rep > total {
                                return Err(RvError::invalid_data(
                                    "deflate zero repeat overruns block header",
                                ));
                            }
                            idx += rep;
                        }
                        other => {
                            return Err(RvError::invalid_data(format!(
                                "deflate code-length symbol {other}"
                            )))
                        }
                    }
                }
                if lengths[256] == 0 {
                    return Err(RvError::invalid_data(
                        "dynamic deflate block missing end-of-block code",
                    ));
                }
                let lit = Huffman::build(&lengths[..hlit])?;
                let dist = Huffman::build(&lengths[hlit..])?;
                inflate_block(&mut br, &lit, &dist, &mut out, limit)?;
            }
            other => {
                return Err(RvError::invalid_data(format!(
                    "deflate block type {other} reserved"
                )))
            }
        }
        if bfinal == 1 {
            break;
        }
    }
    Ok(out)
}

pub fn inflate(data: &[u8]) -> Result<Vec<u8>> {
    inflate_with_limit(data, 256 * 1024 * 1024)
}

/// Deflate-compress using stored blocks only (valid RFC1951 stream).
pub fn deflate_stored(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if data.is_empty() {
        out.extend_from_slice(&[1u8, 0, 0, 0xFF, 0xFF]);
        return out;
    }
    let mut chunks = data.chunks(65535).peekable();
    while let Some(chunk) = chunks.next() {
        let last = chunks.peek().is_none();
        out.push(if last { 1 } else { 0 });
        let len = chunk.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

// ---------------------------------------------------------------- ZIP read

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntryInfo {
    pub name: String,
    pub method: u16,
    pub flags: u16,
    pub crc32: u32,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_header_offset: u64,
    pub external_attrs: u32,
}

impl ZipEntryInfo {
    pub fn is_dir(&self) -> bool {
        self.name.ends_with('/')
    }
}

#[derive(Debug)]
pub struct ZipArchive<'a> {
    data: &'a [u8],
    entries: Vec<ZipEntryInfo>,
}

pub fn find_eocd(data: &[u8]) -> Result<usize> {
    if data.len() < 22 {
        return Err(RvError::invalid_data("input too small for a ZIP archive"));
    }
    let start = data.len().saturating_sub(22 + 65535);
    let mut pos = data.len() - 22;
    loop {
        if &data[pos..pos + 4] == b"PK\x05\x06" {
            let comment_len = u16::from_le_bytes([data[pos + 20], data[pos + 21]]) as usize;
            if pos + 22 + comment_len == data.len() {
                return Ok(pos);
            }
        }
        if pos == start {
            break;
        }
        pos -= 1;
    }
    Err(RvError::invalid_data(
        "ZIP end-of-central-directory record not found",
    ))
}

impl<'a> ZipArchive<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let eocd = find_eocd(data)?;
        let r = Reader::new(data);
        let mut total = r.u16_le_at(eocd + 10)? as u64;
        let mut cd_size = r.u32_le_at(eocd + 12)? as u64;
        let mut cd_off = r.u32_le_at(eocd + 16)? as u64;
        let disk = r.u16_le_at(eocd + 4)?;
        let cd_disk = r.u16_le_at(eocd + 6)?;
        if disk != 0 || cd_disk != 0 {
            return Err(RvError::unsupported("multi-disk ZIP archives"));
        }
        if total == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_off == 0xFFFF_FFFF {
            // ZIP64: locator is the 20 bytes immediately before EOCD.
            if eocd < 20 || &data[eocd - 20..eocd - 16] != b"PK\x06\x07" {
                return Err(RvError::invalid_data(
                    "ZIP64 locator missing before end-of-central-directory",
                ));
            }
            let eocd64_off = r.u64_le_at(eocd - 20 + 8)? as usize;
            if data.get(eocd64_off..eocd64_off + 4) != Some(b"PK\x06\x06") {
                return Err(RvError::invalid_data("ZIP64 end record signature missing"));
            }
            total = r.u64_le_at(eocd64_off + 32)?;
            cd_size = r.u64_le_at(eocd64_off + 40)?;
            cd_off = r.u64_le_at(eocd64_off + 48)?;
        }
        let _ = cd_size;
        let mut entries = Vec::new();
        let mut pos = cd_off as usize;
        for _ in 0..total {
            if data.get(pos..pos + 4) != Some(b"PK\x01\x02") {
                return Err(RvError::invalid_data(format!(
                    "central directory signature missing at offset {pos}"
                )));
            }
            let flags = r.u16_le_at(pos + 8)?;
            let method = r.u16_le_at(pos + 10)?;
            let crc = r.u32_le_at(pos + 16)?;
            let mut comp_size = r.u32_le_at(pos + 20)? as u64;
            let mut uncomp_size = r.u32_le_at(pos + 24)? as u64;
            let name_len = r.u16_le_at(pos + 28)? as usize;
            let extra_len = r.u16_le_at(pos + 30)? as usize;
            let comment_len = r.u16_le_at(pos + 32)? as usize;
            let mut local_off = r.u32_le_at(pos + 42)? as u64;
            let external_attrs = r.u32_le_at(pos + 38)?;
            let name_start = pos + 46;
            let name_end = name_start + name_len;
            if name_end > data.len() {
                return Err(RvError::truncated(
                    name_start,
                    name_len,
                    data.len(),
                    "central directory entry name",
                ));
            }
            let name = String::from_utf8_lossy(&data[name_start..name_end]).into_owned();
            // ZIP64 extra field (id 0x0001) for sentinel values.
            let extra_start = name_end;
            let extra_end = extra_start + extra_len;
            if comp_size == 0xFFFF_FFFF || uncomp_size == 0xFFFF_FFFF || local_off == 0xFFFF_FFFF {
                let mut ep = extra_start;
                let mut found = false;
                while ep + 4 <= extra_end && ep + 4 <= data.len() {
                    let id = r.u16_le_at(ep).unwrap_or(0);
                    let sz = r.u16_le_at(ep + 2).unwrap_or(0) as usize;
                    if id == 0x0001 {
                        let mut vp = ep + 4;
                        let mut next = |r: &Reader| -> u64 {
                            let v = r.u64_le_at(vp).unwrap_or(0);
                            vp += 8;
                            v
                        };
                        if uncomp_size == 0xFFFF_FFFF {
                            uncomp_size = next(&r);
                        }
                        if comp_size == 0xFFFF_FFFF {
                            comp_size = next(&r);
                        }
                        if local_off == 0xFFFF_FFFF {
                            local_off = next(&r);
                        }
                        found = true;
                        break;
                    }
                    ep += 4 + sz;
                }
                if !found {
                    return Err(RvError::invalid_data(format!(
                        "entry '{name}' needs ZIP64 sizes but has no ZIP64 extra field"
                    )));
                }
            }
            entries.push(ZipEntryInfo {
                name,
                method,
                flags,
                crc32: crc,
                compressed_size: comp_size,
                uncompressed_size: uncomp_size,
                local_header_offset: local_off,
                external_attrs,
            });
            pos = extra_end + comment_len;
        }
        Ok(ZipArchive { data, entries })
    }

    pub fn entries(&self) -> &[ZipEntryInfo] {
        &self.entries
    }

    pub fn names(&self) -> Vec<&str> {
        self.entries.iter().map(|e| e.name.as_str()).collect()
    }

    pub fn contains(&self, name: &str) -> bool {
        self.entries.iter().any(|e| e.name == name)
    }

    pub fn entry(&self, name: &str) -> Result<&ZipEntryInfo> {
        self.entries
            .iter()
            .find(|e| e.name == name)
            .ok_or_else(|| RvError::not_found(format!("ZIP entry '{name}'")))
    }

    /// Byte offset of an entry's (compressed) data in the archive.
    pub fn entry_data_offset(&self, entry: &ZipEntryInfo) -> Result<usize> {
        let off = entry.local_header_offset as usize;
        let r = Reader::new(self.data);
        if self.data.get(off..off + 4) != Some(b"PK\x03\x04") {
            return Err(RvError::invalid_data(format!(
                "local file header signature missing for '{}' at {off}",
                entry.name
            )));
        }
        let name_len = r.u16_le_at(off + 26)? as usize;
        let extra_len = r.u16_le_at(off + 28)? as usize;
        let start = off + 30 + name_len + extra_len;
        if start > self.data.len() {
            return Err(RvError::truncated(start, 1, self.data.len(), "entry data"));
        }
        Ok(start)
    }

    /// Raw compressed bytes of an entry.
    pub fn entry_compressed_data(&self, entry: &ZipEntryInfo) -> Result<&'a [u8]> {
        let start = self.entry_data_offset(entry)?;
        let end = start
            .checked_add(entry.compressed_size as usize)
            .ok_or_else(|| RvError::invalid_data("entry size overflow"))?;
        self.data.get(start..end).ok_or_else(|| {
            RvError::truncated(
                start,
                entry.compressed_size as usize,
                self.data.len(),
                "entry data",
            )
        })
    }

    /// Decompressed contents of an entry, CRC-verified.
    pub fn entry_data(&self, entry: &ZipEntryInfo) -> Result<Vec<u8>> {
        if entry.flags & 0x1 != 0 {
            return Err(RvError::unsupported(format!(
                "encrypted ZIP entry '{}'",
                entry.name
            )));
        }
        let raw = self.entry_compressed_data(entry)?;
        let out = match entry.method {
            0 => raw.to_vec(),
            8 => inflate_with_limit(raw, entry.uncompressed_size as usize)?,
            other => {
                return Err(RvError::unsupported(format!(
                    "ZIP compression method {other} for '{}'",
                    entry.name
                )))
            }
        };
        if out.len() as u64 != entry.uncompressed_size {
            return Err(RvError::invalid_data(format!(
                "entry '{}' size mismatch: {} != {}",
                entry.name,
                out.len(),
                entry.uncompressed_size
            )));
        }
        let actual = crc32(&out);
        if actual != entry.crc32 {
            return Err(RvError::invalid_data(format!(
                "entry '{}' CRC32 mismatch: {:08x} != {:08x}",
                entry.name, actual, entry.crc32
            )));
        }
        Ok(out)
    }

    pub fn read_entry(&self, name: &str) -> Result<Vec<u8>> {
        let e = self.entry(name)?;
        self.entry_data(e)
    }
}

// ---------------------------------------------------------------- ZIP write

#[derive(Debug, Clone)]
pub struct ZipWriteEntry {
    pub name: String,
    /// Uncompressed contents.
    pub data: Vec<u8>,
    /// 0 = stored, 8 = deflate (stored blocks).
    pub method: u16,
    /// Extra bytes for the local header only (zipalign padding).
    pub local_extra: Vec<u8>,
}

impl ZipWriteEntry {
    pub fn stored(name: impl Into<String>, data: Vec<u8>) -> Self {
        ZipWriteEntry {
            name: name.into(),
            data,
            method: 0,
            local_extra: Vec::new(),
        }
    }
    pub fn deflated(name: impl Into<String>, data: Vec<u8>) -> Self {
        ZipWriteEntry {
            name: name.into(),
            data,
            method: 8,
            local_extra: Vec::new(),
        }
    }
}

fn validate_entry_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(RvError::invalid_argument("ZIP entry name is empty"));
    }
    if name.starts_with('/') || name.contains('\\') {
        return Err(RvError::invalid_argument(format!(
            "ZIP entry name '{name}' must be relative with '/' separators"
        )));
    }
    for part in name.split('/') {
        if part == ".." {
            return Err(RvError::invalid_argument(format!(
                "ZIP entry name '{name}' contains a '..' component"
            )));
        }
    }
    Ok(())
}

const DOS_TIME: u16 = 0;
const DOS_DATE: u16 = 0x21; // 1980-01-01

pub fn write_zip(entries: &[ZipWriteEntry]) -> Result<Vec<u8>> {
    write_zip_inner(entries, false)
}

/// Write a ZIP64 archive unconditionally (ZIP64 extra fields and an
/// end-of-central-directory-64 record), for interoperability tests
/// and very large outputs.
pub fn write_zip64(entries: &[ZipWriteEntry]) -> Result<Vec<u8>> {
    write_zip_inner(entries, true)
}

fn zip64_extra(values: &[u64]) -> Vec<u8> {
    let mut content = Vec::new();
    for v in values {
        content.extend_from_slice(&v.to_le_bytes());
    }
    let mut extra = Vec::new();
    extra.extend_from_slice(&1u16.to_le_bytes()); // tag 0x0001
    extra.extend_from_slice(&(content.len() as u16).to_le_bytes());
    extra.extend_from_slice(&content);
    extra
}

fn write_zip_inner(entries: &[ZipWriteEntry], force64: bool) -> Result<Vec<u8>> {
    const MAX32: u64 = u32::MAX as u64;
    let mut w = Writer::new();
    struct Central {
        entry: ZipWriteEntry,
        crc: u32,
        comp_size: u64,
        uncomp_size: u64,
        local_offset: u64,
        version_needed: u16,
        zip64_extra: Vec<u8>,
    }
    let mut centrals: Vec<Central> = Vec::new();
    let mut any_zip64_entry = false;
    for e in entries {
        validate_entry_name(&e.name)?;
        let compressed = match e.method {
            0 => e.data.clone(),
            8 => deflate_stored(&e.data),
            other => {
                return Err(RvError::unsupported(format!(
                    "ZIP write compression method {other}"
                )))
            }
        };
        let crc = crc32(&e.data);
        let local_offset = w.len() as u64;
        let needs64 = force64
            || (e.data.len() as u64) > MAX32
            || (compressed.len() as u64) > MAX32
            || local_offset > MAX32;
        any_zip64_entry |= needs64;
        let (comp_field, uncomp_field, local_extra_all) = if needs64 {
            let extra = zip64_extra(&[e.data.len() as u64, compressed.len() as u64]);
            let mut all = e.local_extra.clone();
            all.extend_from_slice(&extra);
            (0xFFFF_FFFFu32, 0xFFFF_FFFFu32, all)
        } else {
            (
                compressed.len() as u32,
                e.data.len() as u32,
                e.local_extra.clone(),
            )
        };
        w.bytes(b"PK\x03\x04");
        w.u16_le(if needs64 { 45 } else { 20 }); // version needed
        w.u16_le(0x0800); // UTF-8 filename flag
        w.u16_le(e.method);
        w.u16_le(DOS_TIME);
        w.u16_le(DOS_DATE);
        w.u32_le(crc);
        w.u32_le(comp_field);
        w.u32_le(uncomp_field);
        w.u16_le(e.name.len() as u16);
        w.u16_le(local_extra_all.len() as u16);
        w.bytes(e.name.as_bytes());
        w.bytes(&local_extra_all);
        w.bytes(&compressed);
        // central ZIP64 extra: values (in order) for each sentinel field
        let central_extra = if needs64 {
            zip64_extra(&[e.data.len() as u64, compressed.len() as u64, local_offset])
        } else {
            Vec::new()
        };
        centrals.push(Central {
            entry: e.clone(),
            crc,
            comp_size: compressed.len() as u64,
            uncomp_size: e.data.len() as u64,
            local_offset,
            version_needed: if needs64 { 45 } else { 20 },
            zip64_extra: central_extra,
        });
    }
    let cd_offset = w.len() as u64;
    let need_eocd64 = any_zip64_entry
        || force64
        || centrals.len() > 0xFFFF
        || cd_offset > MAX32
        || (w.len() as u64) > MAX32;
    for c in &centrals {
        w.bytes(b"PK\x01\x02");
        let ext_attrs = if c.entry.name.ends_with('/') {
            (0o40755u32 << 16) | 0x10
        } else {
            0o100644u32 << 16
        };
        w.u16_le((3u16 << 8) | c.version_needed);
        w.u16_le(c.version_needed);
        w.u16_le(0x0800);
        w.u16_le(c.entry.method);
        w.u16_le(DOS_TIME);
        w.u16_le(DOS_DATE);
        w.u32_le(c.crc);
        w.u32_le(if c.version_needed >= 45 {
            0xFFFF_FFFF
        } else {
            c.comp_size as u32
        });
        w.u32_le(if c.version_needed >= 45 {
            0xFFFF_FFFF
        } else {
            c.uncomp_size as u32
        });
        w.u16_le(c.entry.name.len() as u16);
        w.u16_le(c.zip64_extra.len() as u16);
        w.u16_le(0); // comment
        w.u16_le(0); // disk
        w.u16_le(0); // internal attrs
        w.u32_le(ext_attrs);
        w.u32_le(if c.version_needed >= 45 {
            0xFFFF_FFFF
        } else {
            c.local_offset as u32
        });
        w.bytes(c.entry.name.as_bytes());
        w.bytes(&c.zip64_extra);
    }
    let cd_size = w.len() as u64 - cd_offset;
    if need_eocd64 {
        let eocd64_offset = w.len() as u64;
        // End of central directory record 64 (56 bytes total).
        w.bytes(b"PK\x06\x06");
        w.u64_le(44); // size of record minus this field
        w.u16_le((3u16 << 8) | 45); // version made by
        w.u16_le(45); // version needed
        w.u32_le(0); // disk number
        w.u32_le(0); // disk with CD start
        w.u64_le(centrals.len() as u64);
        w.u64_le(centrals.len() as u64);
        w.u64_le(cd_size);
        w.u64_le(cd_offset);
        // Locator (20 bytes) immediately before the classic EOCD.
        w.bytes(b"PK\x06\x07");
        w.u32_le(0); // disk with EOCD64
        w.u64_le(eocd64_offset);
        w.u32_le(1); // total disks
        w.bytes(b"PK\x05\x06");
        w.u16_le(0);
        w.u16_le(0);
        w.u16_le(0xFFFF);
        w.u16_le(0xFFFF);
        w.u32_le(0xFFFF_FFFF);
        w.u32_le(0xFFFF_FFFF);
        w.u16_le(0);
    } else {
        w.bytes(b"PK\x05\x06");
        w.u16_le(0);
        w.u16_le(0);
        w.u16_le(centrals.len() as u16);
        w.u16_le(centrals.len() as u16);
        w.u32_le(cd_size as u32);
        w.u32_le(cd_offset as u32);
        w.u16_le(0);
    }
    Ok(w.into_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_and_adler_vectors() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
        assert_eq!(adler32(b""), 1);
    }

    #[test]
    fn inflate_stored_blocks() {
        let raw = deflate_stored(b"hello hello hello");
        assert_eq!(inflate(&raw).unwrap(), b"hello hello hello");
        let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(inflate(&deflate_stored(&big)).unwrap(), big);
        assert_eq!(inflate(&deflate_stored(b"")).unwrap(), b"");
    }

    #[test]
    fn inflate_fixed_huffman_known_stream() {
        // "hello" compressed with fixed Huffman by a reference encoder:
        // bytes CB 48 CD C9 C9 07 00 (zlib raw deflate of "hello" with
        // fixed block, final). Verified against RFC1951 semantics.
        let out = inflate(&[0xCB, 0x48, 0xCD, 0xC9, 0xC9, 0x07, 0x00]).unwrap();
        assert_eq!(out, b"hello");
    }

    #[test]
    fn inflate_dynamic_block_via_python_generated() {
        // Raw DEFLATE stream with a dynamic Huffman block, generated by
        // zlib (wbits=-15, Z_HUFFMAN_ONLY) for the patterned data
        // reconstructed below. Hex-encoded to keep the fixture compact.
        const HEX: &str = "05c10102c0100800c0b7b6108b8546cbeb7707592cb01e928d3c9d9e85f7f0d4d655c617db0ba55bac0a592cb01e928d3c9d9e85f7f0d4d655c617db0ba55bac0a592cb01e928d3c9d9e85f7f0d4d655c617db0ba55bac0a592cb01e928d3c9d9e85f7f0d4d655c617db0ba55bac0a592cb01e928d3c9d9e85f7f0d4d655c617db0ba55bac0a592cb01e928d3c9d9e85f7f0d4d655c617db0ba55bac0a592cb01e928d3c9d9e85f7f0d4d655c617db0ba55bac0a592cb01e928d3c9d9e85f7f0d4d655c617db0ba55bac0a592cb01e928d3c9d9e85f7f0d4d655c617db0ba55bac0a592cb01e928d3c9d9e85f7f0d4d655c617db0ba55bac0a592cb01e928d3c9d9e85f7f0d4d655c617db0ba55bac0a592cb01e928d3c9d9e85f7f0d4d655c617db0ba55bac0a592cb01e928d3c9d9e85f7f0d4d655c617db0ba55bac0a592cb01e928d3c9d9e85f7f0d4d655c617db0ba55bac0a592cb01e928d3c9d9e85f7f0d4d655c617db0ba55bac0a592cb01e928d3cfd07";
        let mut data = Vec::new();
        let hb = HEX.as_bytes();
        for i in (0..hb.len()).step_by(2) {
            let hi = (hb[i] as char).to_digit(16).unwrap();
            let lo = (hb[i + 1] as char).to_digit(16).unwrap();
            data.push(((hi << 4) | lo) as u8);
        }
        let expected: Vec<u8> = (0..600usize)
            .map(|i| 97 + ((i * 7 + i / 3) % 26) as u8)
            .collect();
        assert_eq!(inflate(&data).unwrap(), expected);
    }

    #[test]
    fn zip_roundtrip() {
        let entries = vec![
            ZipWriteEntry::stored("a.txt", b"stored data".to_vec()),
            ZipWriteEntry::deflated("dir/b.bin", vec![7u8; 5000]),
            ZipWriteEntry::stored("empty", Vec::new()),
        ];
        let bytes = write_zip(&entries).unwrap();
        let zip = ZipArchive::parse(&bytes).unwrap();
        assert_eq!(zip.names(), vec!["a.txt", "dir/b.bin", "empty"]);
        assert_eq!(zip.read_entry("a.txt").unwrap(), b"stored data");
        assert_eq!(zip.read_entry("dir/b.bin").unwrap(), vec![7u8; 5000]);
        assert_eq!(zip.read_entry("empty").unwrap(), Vec::<u8>::new());
        assert!(zip.read_entry("missing").is_err());
    }

    #[test]
    fn zip64_roundtrip() {
        let entries = vec![
            ZipWriteEntry::stored("a.txt", b"stored in zip64".to_vec()),
            ZipWriteEntry::deflated("b.bin", vec![7u8; 5000]),
        ];
        let bytes = write_zip64(&entries).unwrap();
        // ZIP64 EOCD64 + locator present
        assert!(bytes.windows(4).any(|w| w == b"PK\x06\x06"));
        assert!(bytes.windows(4).any(|w| w == b"PK\x06\x07"));
        let zip = ZipArchive::parse(&bytes).unwrap();
        assert_eq!(zip.read_entry("a.txt").unwrap(), b"stored in zip64");
        assert_eq!(zip.read_entry("b.bin").unwrap(), vec![7u8; 5000]);
        assert_eq!(zip.entries()[1].uncompressed_size, 5000);
        assert!(zip.entries()[1].compressed_size as usize > 0);
    }

    #[test]
    fn zip_writer_rejects_bad_names() {
        assert!(write_zip(&[ZipWriteEntry::stored("../evil.txt", b"x".to_vec())]).is_err());
        assert!(write_zip(&[ZipWriteEntry::stored("/abs.txt", b"x".to_vec())]).is_err());
        assert!(write_zip(&[ZipWriteEntry::stored("", b"x".to_vec())]).is_err());
    }

    #[test]
    fn malformed_zips_error_not_panic() {
        assert!(ZipArchive::parse(b"").is_err());
        assert!(ZipArchive::parse(b"PK\x05\x06").is_err());
        assert!(ZipArchive::parse(&[0xFFu8; 100]).is_err());
        let good = write_zip(&[ZipWriteEntry::stored("a", b"xyz".to_vec())]).unwrap();
        for cut in 0..good.len() {
            let _ = ZipArchive::parse(&good[..cut]);
        }
        // corrupt a data byte -> CRC mismatch on read
        let mut bad = good.clone();
        let pos = bad.iter().position(|&b| b == b'x').unwrap();
        bad[pos] = b'Q';
        let zip = ZipArchive::parse(&bad).unwrap();
        assert!(zip.read_entry("a").is_err());
    }

    #[test]
    fn inflate_malformed_streams_error() {
        assert!(inflate(&[]).is_err());
        assert!(inflate(&[0xFF, 0xFF]).is_err());
        assert!(inflate(&[0x01, 5, 0, 0x00, 0x00]).is_err()); // LEN/NLEN mismatch
        assert!(inflate(&[0x07]).is_err()); // reserved btype 3
    }
}
