use crate::dex::{read_sleb128, read_uleb128};
use crate::error::{Result, RvError};

// encoded_value type codes (low 5 bits of the value header byte)
pub const VALUE_BYTE: u8 = 0x00;
pub const VALUE_SHORT: u8 = 0x02;
pub const VALUE_CHAR: u8 = 0x03;
pub const VALUE_INT: u8 = 0x04;
pub const VALUE_LONG: u8 = 0x06;
pub const VALUE_FLOAT: u8 = 0x10;
pub const VALUE_DOUBLE: u8 = 0x11;
pub const VALUE_STRING: u8 = 0x17;
pub const VALUE_TYPE: u8 = 0x18;
pub const VALUE_FIELD: u8 = 0x19;
pub const VALUE_METHOD: u8 = 0x1a;
pub const VALUE_ENUM: u8 = 0x1b;
pub const VALUE_ARRAY: u8 = 0x1c;
pub const VALUE_ANNOTATION: u8 = 0x1d;
pub const VALUE_NULL: u8 = 0x1e;
pub const VALUE_BOOLEAN: u8 = 0x1f;
pub const METHOD_TYPE: u8 = 0x15;
pub const METHOD_HANDLE: u8 = 0x16;

/// A decoded `encoded_value`.
#[derive(Debug, Clone, PartialEq)]
pub enum EncodedValue {
    Byte(i8),
    Short(i16),
    Char(u16),
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
    MethodHandle(u32),
    MethodType(u32),
    Str(u32),
    Type(u32),
    Field(u32),
    Method(u32),
    Enum(u32),
    Array(Vec<EncodedValue>),
    Annotation(Box<EncodedAnnotation>),
    Null,
    Boolean(bool),
}

#[derive(Debug, Clone, PartialEq)]
pub struct EncodedAnnotation {
    pub type_idx: u32,
    pub elements: Vec<(u32, EncodedValue)>, // (name_idx, value)
}

/// Read `n` little-endian bytes starting at `pos`, right-aligned into a
/// sign-extended i64. `bytes` are the low-order bytes of the value.
fn read_signed_right_aligned(data: &[u8], pos: &mut usize, arg: u8) -> Result<i64> {
    let n = arg as usize + 1;
    if n > 8 {
        return Err(RvError::invalid_data(format!(
            "encoded_value numeric arg {arg} implies {n} bytes (>8)"
        )));
    }
    if *pos + n > data.len() {
        return Err(RvError::truncated(
            *pos,
            n,
            data.len(),
            "encoded_value bytes",
        ));
    }
    let mut v: i64 = 0;
    for i in 0..n {
        v |= (data[*pos + i] as i64) << (8 * i);
    }
    // Sign-extend from bit (8n-1).
    let shift = 64 - (8 * n) as u32;
    if n < 8 {
        v = (v << shift) >> shift;
    }
    *pos += n;
    Ok(v)
}

fn read_unsigned_right_aligned(data: &[u8], pos: &mut usize, arg: u8) -> Result<u32> {
    let n = arg as usize + 1;
    if n > 4 {
        return Err(RvError::invalid_data(format!(
            "encoded_value reference arg {arg} implies {n} bytes (>4)"
        )));
    }
    if *pos + n > data.len() {
        return Err(RvError::truncated(
            *pos,
            n,
            data.len(),
            "encoded_value reference",
        ));
    }
    let mut v: u32 = 0;
    for i in 0..n {
        v |= (data[*pos + i] as u32) << (8 * i);
    }
    *pos += n;
    Ok(v)
}

/// Parse one `encoded_value` starting at `*pos`, advancing `pos`.
pub fn parse_encoded_value(data: &[u8], pos: &mut usize) -> Result<EncodedValue> {
    if *pos >= data.len() {
        return Err(RvError::truncated(
            *pos,
            1,
            data.len(),
            "encoded_value header",
        ));
    }
    let header = data[*pos];
    *pos += 1;
    let ty = header & 0x1F;
    let arg = header >> 5;
    match ty {
        VALUE_BYTE => {
            // arg is always 0 for byte (value stored in 1 byte)
            let v = read_signed_right_aligned(data, pos, 0)?;
            Ok(EncodedValue::Byte(v as i8))
        }
        VALUE_SHORT => Ok(EncodedValue::Short(
            read_signed_right_aligned(data, pos, arg)? as i16,
        )),
        VALUE_CHAR => Ok(EncodedValue::Char(
            read_unsigned_right_aligned(data, pos, arg)? as u16,
        )),
        VALUE_INT => Ok(EncodedValue::Int(
            read_signed_right_aligned(data, pos, arg)? as i32,
        )),
        VALUE_LONG => Ok(EncodedValue::Long(read_signed_right_aligned(
            data, pos, arg,
        )?)),
        VALUE_FLOAT => {
            // Per dex spec the bit pattern is "zero-extended to the right":
            // the stored little-endian bytes hold the *high* bytes of the
            // 32-bit pattern, so shift them up to the top.
            let low = read_unsigned_right_aligned(data, pos, arg)?;
            let n = arg as usize + 1;
            let bits = low << (8 * (4 - n));
            Ok(EncodedValue::Float(f32::from_bits(bits)))
        }
        VALUE_DOUBLE => {
            let n = arg as usize + 1;
            if n > 8 {
                return Err(RvError::invalid_data("encoded_value double arg >7"));
            }
            if *pos + n > data.len() {
                return Err(RvError::truncated(
                    *pos,
                    n,
                    data.len(),
                    "encoded_value double",
                ));
            }
            let mut bits: u64 = 0;
            for i in 0..n {
                bits |= (data[*pos + i] as u64) << (8 * i);
            }
            *pos += n;
            bits <<= 8 * (8 - n);
            Ok(EncodedValue::Double(f64::from_bits(bits)))
        }
        VALUE_STRING => Ok(EncodedValue::Str(read_unsigned_right_aligned(
            data, pos, arg,
        )?)),
        VALUE_TYPE => Ok(EncodedValue::Type(read_unsigned_right_aligned(
            data, pos, arg,
        )?)),
        VALUE_FIELD => Ok(EncodedValue::Field(read_unsigned_right_aligned(
            data, pos, arg,
        )?)),
        VALUE_METHOD => Ok(EncodedValue::Method(read_unsigned_right_aligned(
            data, pos, arg,
        )?)),
        VALUE_ENUM => Ok(EncodedValue::Enum(read_unsigned_right_aligned(
            data, pos, arg,
        )?)),
        METHOD_TYPE => Ok(EncodedValue::MethodType(read_unsigned_right_aligned(
            data, pos, arg,
        )?)),
        METHOD_HANDLE => Ok(EncodedValue::MethodHandle(read_unsigned_right_aligned(
            data, pos, arg,
        )?)),
        VALUE_ARRAY => {
            let size = read_uleb128(data, pos)? as usize;
            if size > data.len() {
                return Err(RvError::invalid_data(
                    "encoded_array size exceeds remaining input",
                ));
            }
            let mut items = Vec::with_capacity(size.min(1024));
            for _ in 0..size {
                items.push(parse_encoded_value(data, pos)?);
            }
            Ok(EncodedValue::Array(items))
        }
        VALUE_ANNOTATION => Ok(EncodedValue::Annotation(Box::new(
            parse_encoded_annotation(data, pos)?,
        ))),
        VALUE_NULL => Ok(EncodedValue::Null),
        VALUE_BOOLEAN => Ok(EncodedValue::Boolean(arg != 0)),
        other => Err(RvError::invalid_data(format!(
            "unknown encoded_value type 0x{other:02x}"
        ))),
    }
}

/// Parse an `encoded_annotation`: type_idx uleb, size uleb, elements.
pub fn parse_encoded_annotation(data: &[u8], pos: &mut usize) -> Result<EncodedAnnotation> {
    let type_idx = read_uleb128(data, pos)? as u32;
    let size = read_uleb128(data, pos)? as usize;
    if size > data.len() {
        return Err(RvError::invalid_data(
            "encoded_annotation element count exceeds remaining input",
        ));
    }
    let mut elements = Vec::with_capacity(size.min(1024));
    for _ in 0..size {
        let name_idx = read_uleb128(data, pos)? as u32;
        let value = parse_encoded_value(data, pos)?;
        elements.push((name_idx, value));
    }
    Ok(EncodedAnnotation { type_idx, elements })
}

/// Parse a sleb128 from a slice at `pos` (re-exported helper usage).
pub fn read_sleb_at(data: &[u8], pos: &mut usize) -> Result<i64> {
    read_sleb128(data, pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_one(bytes: &[u8]) -> EncodedValue {
        let mut p = 0;
        let v = parse_encoded_value(bytes, &mut p).unwrap();
        assert_eq!(p, bytes.len(), "trailing bytes unparsed");
        v
    }

    #[test]
    fn scalars() {
        // BYTE: header 0x00, value -5 (0xFB)
        assert_eq!(parse_one(&[0x00, 0xFB]), EncodedValue::Byte(-5));
        // SHORT arg1 (2 bytes): header (1<<5)|0x02 = 0x22, bytes 34 12 = 0x1234
        assert_eq!(parse_one(&[0x22, 0x34, 0x12]), EncodedValue::Short(0x1234));
        // INT arg0 sign-extended: header 0x04, byte 0xFF = -1
        assert_eq!(parse_one(&[0x04, 0xFF]), EncodedValue::Int(-1));
        // INT arg1: header 0x24, bytes FF FF = -1
        assert_eq!(parse_one(&[0x24, 0xFF, 0xFF]), EncodedValue::Int(-1));
        // BOOLEAN true: header (1<<5)|0x1f = 0x3f ; false 0x1f
        assert_eq!(parse_one(&[0x3F]), EncodedValue::Boolean(true));
        assert_eq!(parse_one(&[0x1F]), EncodedValue::Boolean(false));
        assert_eq!(parse_one(&[0x1E]), EncodedValue::Null);
        // STRING arg0 idx 5: header 0x17, byte 05
        assert_eq!(parse_one(&[0x17, 5]), EncodedValue::Str(5));
        // CHAR 0x41: header 0x03, byte 41
        assert_eq!(parse_one(&[0x03, 0x41]), EncodedValue::Char(0x41));
    }

    #[test]
    fn array_and_annotation() {
        // ARRAY header 0x1c, size uleb 2, then int 1, int 2
        assert_eq!(
            parse_one(&[0x1C, 2, 0x04, 1, 0x04, 2]),
            EncodedValue::Array(vec![EncodedValue::Int(1), EncodedValue::Int(2)])
        );
        // ANNOTATION header 0x1d, type_idx uleb 7, size 1, name 3, bool true
        assert_eq!(
            parse_one(&[0x1D, 7, 1, 3, 0x3F]),
            EncodedValue::Annotation(Box::new(EncodedAnnotation {
                type_idx: 7,
                elements: vec![(3, EncodedValue::Boolean(true))],
            }))
        );
    }

    #[test]
    fn malformed_values_error() {
        let mut p = 0;
        assert!(parse_encoded_value(&[0x09], &mut p).is_err()); // unknown type 9
        let mut p = 0;
        assert!(parse_encoded_value(&[0x04], &mut p).is_err()); // truncated int
        let mut p = 0;
        assert!(parse_encoded_value(&[], &mut p).is_err());
        let mut p = 0;
        assert!(parse_encoded_value(&[0x1C, 200], &mut p).is_err()); // array truncated
        let mut p = 0;
        // DOUBLE (0x11) arg 7 -> 8 bytes but only 1 present
        assert!(parse_encoded_value(&[(7 << 5) | 0x11, 0x00], &mut p).is_err());
    }

    #[test]
    fn truncations_never_panic() {
        let samples: Vec<Vec<u8>> = vec![
            vec![0x05, 1, 2, 3],
            vec![0x1C, 3, 0x04, 1],
            vec![0x1D, 9, 2, 1, 0x04, 5],
            vec![0x06, 0, 0, 0x80, 0x3F],
        ];
        for s in &samples {
            for cut in 0..s.len() {
                let mut p = 0;
                let _ = parse_encoded_value(&s[..cut], &mut p);
            }
        }
    }
}
