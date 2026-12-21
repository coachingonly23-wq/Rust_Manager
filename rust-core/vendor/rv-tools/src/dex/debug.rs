use crate::dex::{read_sleb128, read_uleb128, read_uleb128p1};
use crate::error::{Result, RvError};

/// One decoded debug_info state-machine event.
#[derive(Debug, Clone, PartialEq)]
pub enum DebugEvent {
    /// A position entry was emitted (line for the current address).
    Position {
        address: u32,
        line: u32,
    },
    StartLocal {
        address: u32,
        register: u32,
        name_idx: Option<u32>,
        type_idx: Option<u32>,
        sig_idx: Option<u32>,
    },
    EndLocal {
        address: u32,
        register: u32,
    },
    RestartLocal {
        address: u32,
        register: u32,
    },
    SetPrologueEnd {
        address: u32,
    },
    SetEpilogueBegin {
        address: u32,
    },
    SetFile {
        address: u32,
        name_idx: Option<u32>,
    },
}

/// Parsed `debug_info_item`.
#[derive(Debug, Clone, PartialEq)]
pub struct DebugInfo {
    pub line_start: u32,
    pub parameter_names: Vec<Option<u32>>, // string indices, NO_INDEX -> None
    pub events: Vec<DebugEvent>,
}

fn p1(v: i64) -> Option<u32> {
    // uleb128p1 decoding yields -1 for NO_INDEX.
    if v < 0 {
        None
    } else {
        Some(v as u32)
    }
}

/// Parse a debug_info_item at `off` (`0` -> empty info).
pub fn parse_debug_info(data: &[u8], off: u32) -> Result<DebugInfo> {
    if off == 0 {
        return Ok(DebugInfo {
            line_start: 0,
            parameter_names: Vec::new(),
            events: Vec::new(),
        });
    }
    let mut pos = off as usize;
    if pos >= data.len() {
        return Err(RvError::truncated(pos, 1, data.len(), "debug_info_item"));
    }
    let line_start = read_uleb128(data, &mut pos)? as u32;
    let params_size = read_uleb128(data, &mut pos)? as usize;
    if params_size > data.len() {
        return Err(RvError::invalid_data(
            "debug_info parameter count exceeds remaining input",
        ));
    }
    let mut parameter_names = Vec::with_capacity(params_size.min(1024));
    for _ in 0..params_size {
        parameter_names.push(p1(read_uleb128p1(data, &mut pos)?));
    }

    let mut address: u32 = 0;
    let mut line: i64 = line_start as i64;
    let mut events = Vec::new();
    // Bound the loop by the input length: each opcode consumes >=1 byte
    // except special opcodes which also consume 1, so this terminates.
    loop {
        if pos >= data.len() {
            return Err(RvError::truncated(
                pos,
                1,
                data.len(),
                "debug_info opcode (missing DBG_END_SEQUENCE)",
            ));
        }
        let opcode = data[pos];
        pos += 1;
        match opcode {
            0x00 => break, // DBG_END_SEQUENCE
            0x01 => {
                // DBG_ADVANCE_PC
                let diff = read_uleb128(data, &mut pos)? as u32;
                address = address
                    .checked_add(diff)
                    .ok_or_else(|| RvError::invalid_data("debug_info address overflow"))?;
            }
            0x02 => {
                // DBG_ADVANCE_LINE
                line += read_sleb128(data, &mut pos)?;
                if line < 1 {
                    return Err(RvError::invalid_data(format!(
                        "debug_info line register became {line} (<1)"
                    )));
                }
            }
            0x03 => {
                let register = read_uleb128(data, &mut pos)? as u32;
                let name_idx = p1(read_uleb128p1(data, &mut pos)?);
                let type_idx = p1(read_uleb128p1(data, &mut pos)?);
                events.push(DebugEvent::StartLocal {
                    address,
                    register,
                    name_idx,
                    type_idx,
                    sig_idx: None,
                });
            }
            0x04 => {
                let register = read_uleb128(data, &mut pos)? as u32;
                let name_idx = p1(read_uleb128p1(data, &mut pos)?);
                let type_idx = p1(read_uleb128p1(data, &mut pos)?);
                let sig_idx = p1(read_uleb128p1(data, &mut pos)?);
                events.push(DebugEvent::StartLocal {
                    address,
                    register,
                    name_idx,
                    type_idx,
                    sig_idx,
                });
            }
            0x05 => {
                let register = read_uleb128(data, &mut pos)? as u32;
                events.push(DebugEvent::EndLocal { address, register });
            }
            0x06 => {
                let register = read_uleb128(data, &mut pos)? as u32;
                events.push(DebugEvent::RestartLocal { address, register });
            }
            0x07 => events.push(DebugEvent::SetPrologueEnd { address }),
            0x08 => events.push(DebugEvent::SetEpilogueBegin { address }),
            0x09 => {
                let name_idx = p1(read_uleb128p1(data, &mut pos)?);
                events.push(DebugEvent::SetFile { address, name_idx });
            }
            special => {
                let adj = (special - 0x0A) as u32;
                address += adj / 15;
                line += (adj % 15) as i64 - 4;
                if line < 1 {
                    return Err(RvError::invalid_data(format!(
                        "debug_info line register became {line} (<1)"
                    )));
                }
                events.push(DebugEvent::Position {
                    address,
                    line: line as u32,
                });
            }
        }
    }
    Ok(DebugInfo {
        line_start,
        parameter_names,
        events,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_offset_is_empty_info() {
        let d = parse_debug_info(&[1, 2, 3], 0).unwrap();
        assert!(d.events.is_empty());
    }

    #[test]
    fn parses_positions_and_locals() {
        // line_start=10, params=1 ("p" string idx 5 -> uleb128p1 = 6),
        // ADVANCE_PC 3, START_LOCAL reg1 name5 type7, special opcode
        // 0x0A + (0*15+4)=14 => advance line 0, addr+0 emit position, END_SEQUENCE
        // (prefixed with 1 byte so the item is at a non-zero offset: 0 = none)
        let data: Vec<u8> = vec![
            0xFF, 10, // line_start
            1,  // params size
            6,  // uleb128p1 -> 5
            0x01, 3, // advance pc 3
            0x03, 1, 6, 8,    // start local reg1 name5 type7
            14,   // special: line+0
            0x00, // end
        ];
        let d = parse_debug_info(&data, 1).unwrap();
        assert_eq!(d.line_start, 10);
        assert_eq!(d.parameter_names, vec![Some(5)]);
        assert!(d.events.iter().any(|e| matches!(
            e,
            DebugEvent::Position {
                address: 3,
                line: 10
            }
        )));
        assert!(d.events.iter().any(|e| matches!(
            e,
            DebugEvent::StartLocal {
                register: 1,
                name_idx: Some(5),
                type_idx: Some(7),
                ..
            }
        )));
    }

    #[test]
    fn truncated_debug_info_errors() {
        // fixtures are prefixed so the item is at offset 1 (0 = "no debug info")
        assert!(parse_debug_info(&[0xFF, 10], 1).is_err());
        assert!(parse_debug_info(&[0xFF, 10, 1], 1).is_err());
        assert!(parse_debug_info(&[0xFF, 10, 0, 0x01], 1).is_err());
        assert!(parse_debug_info(&[], 5).is_err());
        // line going below 1 via advance_line -100 (sleb 9C 7F)
        assert!(parse_debug_info(&[0xFF, 5, 0, 0x02, 0x9C, 0x7F, 0x00], 1).is_err());
    }
}
