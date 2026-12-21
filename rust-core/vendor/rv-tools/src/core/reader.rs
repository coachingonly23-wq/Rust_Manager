use crate::error::{Result, RvError};

/// A bounds-checked forward reader over a byte slice.
///
/// Every read returns [`RvError::Truncated`] instead of panicking when
/// the input is too short, and offsets are computed with checked
/// arithmetic, so arbitrary malformed input cannot cause a panic or
/// an overflow.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data, pos: 0 }
    }

    /// Reader starting at `offset` (clamped/error-checked).
    pub fn at(data: &'a [u8], offset: usize) -> Result<Self> {
        if offset > data.len() {
            return Err(RvError::truncated(
                offset,
                1,
                data.len(),
                "reader start offset",
            ));
        }
        Ok(Reader { data, pos: offset })
    }

    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    pub fn seek(&mut self, offset: usize) -> Result<()> {
        if offset > self.data.len() {
            return Err(RvError::truncated(
                offset,
                1,
                self.data.len(),
                "seek target",
            ));
        }
        self.pos = offset;
        Ok(())
    }

    pub fn skip(&mut self, n: usize) -> Result<()> {
        let target = self
            .pos
            .checked_add(n)
            .ok_or_else(|| RvError::invalid_data("skip overflow"))?;
        if target > self.data.len() {
            return Err(RvError::truncated(self.pos, n, self.data.len(), "skip"));
        }
        self.pos = target;
        Ok(())
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| RvError::invalid_data("read length overflow"))?;
        if end > self.data.len() {
            return Err(RvError::truncated(
                self.pos,
                n,
                self.data.len(),
                "byte slice",
            ));
        }
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    /// Read `n` bytes into an owned vector.
    pub fn read_vec(&mut self, n: usize) -> Result<Vec<u8>> {
        Ok(self.bytes(n)?.to_vec())
    }

    pub fn peek(&self, n: usize) -> Result<&'a [u8]> {
        let mut clone = self.clone();
        clone.bytes(n)
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.bytes(1)?[0])
    }

    pub fn peek_u8(&self) -> Result<u8> {
        Ok(self.peek(1)?[0])
    }

    pub fn u16_le(&mut self) -> Result<u16> {
        let b = self.bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub fn u16_be(&mut self) -> Result<u16> {
        let b = self.bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn u32_le(&mut self) -> Result<u32> {
        let b = self.bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn u32_be(&mut self) -> Result<u32> {
        let b = self.bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn u64_le(&mut self) -> Result<u64> {
        let b = self.bytes(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }

    pub fn u64_be(&mut self) -> Result<u64> {
        let b = self.bytes(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_be_bytes(a))
    }

    pub fn i8(&mut self) -> Result<i8> {
        Ok(self.u8()? as i8)
    }

    pub fn i16_le(&mut self) -> Result<i16> {
        Ok(self.u16_le()? as i16)
    }

    pub fn i32_le(&mut self) -> Result<i32> {
        Ok(self.u32_le()? as i32)
    }

    pub fn i64_le(&mut self) -> Result<i64> {
        Ok(self.u64_le()? as i64)
    }

    pub fn f32_le(&mut self) -> Result<f32> {
        Ok(f32::from_bits(self.u32_le()?))
    }

    pub fn f64_le(&mut self) -> Result<f64> {
        Ok(f64::from_bits(self.u64_le()?))
    }

    /// Read until (and consuming) a NUL byte; returns bytes without it.
    pub fn c_string_bytes(&mut self) -> Result<&'a [u8]> {
        let start = self.pos;
        let mut i = start;
        while i < self.data.len() {
            if self.data[i] == 0 {
                let out = &self.data[start..i];
                self.pos = i + 1;
                return Ok(out);
            }
            i += 1;
        }
        Err(RvError::truncated(
            start,
            1,
            self.data.len(),
            "NUL-terminated string",
        ))
    }

    /// Absolute read at `offset` without moving the cursor.
    pub fn u32_le_at(&self, offset: usize) -> Result<u32> {
        let mut r = Reader::at(self.data, offset)?;
        r.u32_le()
    }

    pub fn u16_le_at(&self, offset: usize) -> Result<u16> {
        let mut r = Reader::at(self.data, offset)?;
        r.u16_le()
    }

    pub fn u16_be_at(&self, offset: usize) -> Result<u16> {
        let mut r = Reader::at(self.data, offset)?;
        r.u16_be()
    }

    pub fn u32_be_at(&self, offset: usize) -> Result<u32> {
        let mut r = Reader::at(self.data, offset)?;
        r.u32_be()
    }

    pub fn u64_le_at(&self, offset: usize) -> Result<u64> {
        let mut r = Reader::at(self.data, offset)?;
        r.u64_le()
    }

    pub fn u64_be_at(&self, offset: usize) -> Result<u64> {
        let mut r = Reader::at(self.data, offset)?;
        r.u64_be()
    }

    pub fn bytes_at_range(&self, offset: usize, n: usize) -> Result<&'a [u8]> {
        self.bytes_at(offset, n)
    }

    pub fn bytes_at(&self, offset: usize, n: usize) -> Result<&'a [u8]> {
        let mut r = Reader::at(self.data, offset)?;
        r.bytes(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_scalars() {
        let data = [
            0x34u8, 0x12, 0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
        ];
        let mut r = Reader::new(&data);
        assert_eq!(r.u16_le().unwrap(), 0x1234);
        assert_eq!(r.u32_le().unwrap(), 0xFFFFFFFF);
        assert_eq!(r.u64_le().unwrap(), 0x8000000000000001);
        assert_eq!(r.remaining(), 0);
    }

    #[test]
    fn truncated_reads_error_not_panic() {
        let data = [1u8, 2, 3];
        let mut r = Reader::new(&data);
        assert!(r.u32_le().is_err());
        assert!(r.bytes(100).is_err());
        assert!(r.u64_le().is_err());
        let mut p = r.position();
        assert_eq!(p, 0);
        p = 0;
        let _ = p;
    }

    #[test]
    fn empty_input_errors() {
        let mut r = Reader::new(&[]);
        assert!(r.u8().is_err());
        assert!(r.bytes(0).unwrap().is_empty());
    }

    #[test]
    fn seek_beyond_end_errors() {
        let mut r = Reader::new(&[1, 2]);
        assert!(r.seek(3).is_err());
        assert!(r.seek(2).is_ok());
        assert!(r.skip(1).is_err());
    }

    #[test]
    fn c_string() {
        let mut r = Reader::new(b"hello\0world");
        assert_eq!(r.c_string_bytes().unwrap(), b"hello");
        assert_eq!(r.u8().unwrap(), b'w');
        let mut bad = Reader::new(b"no terminator");
        assert!(bad.c_string_bytes().is_err());
    }

    #[test]
    fn huge_length_no_overflow_panic() {
        let mut r = Reader::new(&[0u8; 4]);
        assert!(r.bytes(usize::MAX).is_err());
        assert!(r.bytes(usize::MAX - 1).is_err());
        assert!(r.skip(usize::MAX).is_err());
    }

    #[test]
    fn every_truncation_is_error_or_ok() {
        let full = b"dex\n039\0abc";
        for cut in 0..full.len() {
            let mut r = Reader::new(&full[..cut]);
            let _ = r.bytes(3);
            let _ = r.u32_le();
            let _ = r.c_string_bytes();
        }
    }
}
