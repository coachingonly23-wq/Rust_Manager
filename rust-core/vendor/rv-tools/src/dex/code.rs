use crate::core::reader::Reader;
use crate::dex::{read_sleb128, read_uleb128};
use crate::error::{Result, RvError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatchPair {
    pub type_idx: u32,
    pub address: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatchHandler {
    /// Typed catches for this handler.
    pub pairs: Vec<CatchPair>,
    /// Catch-all handler address (present iff size was non-positive).
    pub catch_all_address: Option<u32>,
}

impl CatchHandler {
    pub fn all_addresses(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self.pairs.iter().map(|p| p.address).collect();
        if let Some(a) = self.catch_all_address {
            v.push(a);
        }
        v
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TryItem {
    pub start_addr: u32,
    pub insn_count: u16,
    pub handler_off: u16,
    /// The handler entry this try points at (resolved during parse).
    pub handler: CatchHandler,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeItem {
    pub registers_size: u16,
    pub ins_size: u16,
    pub outs_size: u16,
    pub debug_info_off: u32,
    /// Raw 16-bit instruction code units.
    pub insns: Vec<u16>,
    pub tries: Vec<TryItem>,
}

impl CodeItem {
    pub fn insns_size(&self) -> usize {
        self.insns.len()
    }
}

/// Parse a single `encoded_catch_handler` at byte `offset` in `data`
/// (offset is within the handler-list blob).
pub fn parse_catch_handler(data: &[u8], offset: usize) -> Result<CatchHandler> {
    let mut pos = offset;
    let size = read_sleb128(data, &mut pos)?;
    let count = size.unsigned_abs() as usize;
    if count > 65535 {
        return Err(RvError::invalid_data(format!(
            "catch handler pair count {count} implausible"
        )));
    }
    let mut pairs = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let type_idx = read_uleb128(data, &mut pos)? as u32;
        let address = read_uleb128(data, &mut pos)? as u32;
        pairs.push(CatchPair { type_idx, address });
    }
    let catch_all_address = if size <= 0 {
        Some(read_uleb128(data, &mut pos)? as u32)
    } else {
        None
    };
    Ok(CatchHandler {
        pairs,
        catch_all_address,
    })
}

/// Parse a `code_item` at `off` in `data` (`off == 0` -> error;
/// callers handle abstract/native methods with no code themselves).
pub fn parse_code_item(data: &[u8], off: u32) -> Result<CodeItem> {
    if off == 0 {
        return Err(RvError::invalid_argument(
            "code_item offset is 0 (abstract/native method has no code)",
        ));
    }
    let base = off as usize;
    let r = Reader::new(data);
    let registers_size = r.u16_le_at(base)?;
    let ins_size = r.u16_le_at(base + 2)?;
    let outs_size = r.u16_le_at(base + 4)?;
    let tries_size = r.u16_le_at(base + 6)? as usize;
    let debug_info_off = r.u32_le_at(base + 8)?;
    let insns_size = r.u32_le_at(base + 12)? as usize;
    if insns_size > data.len() {
        return Err(RvError::invalid_data(format!(
            "code_item insns_size {insns_size} exceeds input"
        )));
    }
    let insns_start = base + 16;
    let insns_end = insns_start
        .checked_add(insns_size * 2)
        .ok_or_else(|| RvError::invalid_data("code_item insns overflow"))?;
    if insns_end > data.len() {
        return Err(RvError::truncated(
            insns_start,
            insns_size * 2,
            data.len(),
            "code_item insns",
        ));
    }
    let mut insns = Vec::with_capacity(insns_size);
    for i in 0..insns_size {
        insns.push(r.u16_le_at(insns_start + i * 2)?);
    }

    let mut tries = Vec::new();
    if tries_size > 0 {
        let mut tries_start = insns_end;
        if insns_size % 2 == 1 {
            tries_start += 2; // padding ushort to 4-byte align tries
        }
        let tries_end = tries_start
            .checked_add(tries_size * 8)
            .ok_or_else(|| RvError::invalid_data("code_item tries overflow"))?;
        if tries_end > data.len() {
            return Err(RvError::truncated(
                tries_start,
                tries_size * 8,
                data.len(),
                "code_item tries",
            ));
        }
        // Handler list blob starts right after the tries array.
        let handler_list_start = tries_end;
        for i in 0..tries_size {
            let tbase = tries_start + i * 8;
            let start_addr = r.u32_le_at(tbase)?;
            let insn_count = r.u16_le_at(tbase + 4)?;
            let handler_off = r.u16_le_at(tbase + 6)?;
            let handler_abs = handler_list_start + handler_off as usize;
            if handler_abs >= data.len() {
                return Err(RvError::truncated(
                    handler_abs,
                    1,
                    data.len(),
                    "encoded_catch_handler",
                ));
            }
            let handler = parse_catch_handler(data, handler_abs)?;
            tries.push(TryItem {
                start_addr,
                insn_count,
                handler_off,
                handler,
            });
        }
    }

    Ok(CodeItem {
        registers_size,
        ins_size,
        outs_size,
        debug_info_off,
        insns,
        tries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::writer::Writer;

    fn code_with_tries() -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(&[0u8; 16]); // prefix so the item sits at a non-zero offset
        w.u16_le(2); // registers
        w.u16_le(1); // ins
        w.u16_le(1); // outs
        w.u16_le(1); // tries
        w.u32_le(0); // debug off
        w.u32_le(3); // insns_size (odd -> padding present)
        w.u16_le(0x000E); // return-void
        w.u16_le(0x0062); // check-cast-ish filler (raw units here)
        w.u16_le(0x000E);
        w.u16_le(0); // padding
                     // try: start 0, count 2, handler_off 1
        w.u32_le(0);
        w.u16_le(2);
        w.u16_le(1);
        // handler list: size=1, handler: sleb size=-1 (0x7f),
        // pair: type_idx uleb 5, addr uleb 2, catch_all addr uleb 3
        w.u8(1);
        w.u8(0x7F);
        w.u8(5);
        w.u8(2);
        w.u8(3);
        w.into_vec()
    }

    #[test]
    fn parses_code_and_try() {
        let data = code_with_tries();
        let code = parse_code_item(&data, 16).unwrap();
        assert_eq!(code.registers_size, 2);
        assert_eq!(code.insns.len(), 3);
        assert_eq!(code.tries.len(), 1);
        assert_eq!(code.tries[0].handler.pairs.len(), 1);
        assert_eq!(code.tries[0].handler.pairs[0].type_idx, 5);
        assert_eq!(code.tries[0].handler.pairs[0].address, 2);
        assert_eq!(code.tries[0].handler.catch_all_address, Some(3));
    }

    #[test]
    fn catch_all_only_handler() {
        // size sleb 0, then catch_all addr 9
        let h = parse_catch_handler(&[0x00, 0x09], 0).unwrap();
        assert!(h.pairs.is_empty());
        assert_eq!(h.catch_all_address, Some(9));
    }

    #[test]
    fn typed_only_handler() {
        // size 2, pairs (10,3),(11,3)
        let h = parse_catch_handler(&[0x02, 10, 3, 11, 3], 0).unwrap();
        assert_eq!(h.pairs.len(), 2);
        assert_eq!(h.catch_all_address, None);
    }

    #[test]
    fn truncated_code_errors() {
        let data = code_with_tries();
        for cut in 0..data.len() {
            let _ = parse_code_item(&data[..cut], 16);
        }
        assert!(parse_code_item(&data, 16).is_ok());
        assert!(parse_code_item(&data, 9999).is_err());
        assert!(parse_code_item(&data, 0).is_err()); // 0 means "no code"
        let empty: &[u8] = &[];
        assert!(parse_code_item(empty, 4).is_err());
    }
}
