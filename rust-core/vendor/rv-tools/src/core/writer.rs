use crate::error::{Result, RvError};

/// A growable byte writer with patching support.
///
/// Used by encoders (AXML, ZIP/APK build, signer blocks, smali
/// assembly). Writes cannot fail for length reasons except `patch`,
/// which bounds-checks its target range.
#[derive(Debug, Clone, Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Writer { buf: Vec::new() }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Writer {
            buf: Vec::with_capacity(cap),
        }
    }

    pub fn from_vec(buf: Vec<u8>) -> Self {
        Writer { buf }
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn position(&self) -> usize {
        self.buf.len()
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    pub fn bytes(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn u16_le(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u16_be(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn u32_le(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u32_be(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn u64_le(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u64_be(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn i8(&mut self, v: i8) {
        self.buf.push(v as u8);
    }

    pub fn i16_le(&mut self, v: i16) {
        self.u16_le(v as u16);
    }

    pub fn i32_le(&mut self, v: i32) {
        self.u32_le(v as u32);
    }

    pub fn i64_le(&mut self, v: i64) {
        self.u64_le(v as u64);
    }

    pub fn repeat(&mut self, byte: u8, count: usize) {
        self.buf.resize(self.buf.len() + count, byte);
    }

    /// Pad with `fill` until `position % alignment == 0`.
    pub fn align(&mut self, alignment: usize, fill: u8) {
        if alignment == 0 {
            return;
        }
        let rem = self.buf.len() % alignment;
        if rem != 0 {
            let pad = alignment - rem;
            self.buf.resize(self.buf.len() + pad, fill);
        }
    }

    /// Overwrite bytes at `offset` (used for header size/count patching).
    pub fn patch(&mut self, offset: usize, data: &[u8]) -> Result<()> {
        let end = offset
            .checked_add(data.len())
            .ok_or_else(|| RvError::invalid_data("patch overflow"))?;
        if end > self.buf.len() {
            return Err(RvError::truncated(
                offset,
                data.len(),
                self.buf.len(),
                "patch target",
            ));
        }
        self.buf[offset..end].copy_from_slice(data);
        Ok(())
    }

    pub fn patch_u16_le(&mut self, offset: usize, v: u16) -> Result<()> {
        self.patch(offset, &v.to_le_bytes())
    }

    pub fn patch_u32_le(&mut self, offset: usize, v: u32) -> Result<()> {
        self.patch(offset, &v.to_le_bytes())
    }

    pub fn patch_u64_le(&mut self, offset: usize, v: u64) -> Result<()> {
        self.patch(offset, &v.to_le_bytes())
    }

    /// Truncate to `len` (errors if `len` is beyond current length).
    pub fn truncate(&mut self, len: usize) -> Result<()> {
        if len > self.buf.len() {
            return Err(RvError::invalid_argument(format!(
                "truncate to {len} beyond length {}",
                self.buf.len()
            )));
        }
        self.buf.truncate(len);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::reader::Reader;

    #[test]
    fn roundtrip_scalars() {
        let mut w = Writer::new();
        w.u8(0x7f);
        w.u16_le(0x1234);
        w.u32_be(0xDEADBEEF);
        w.u64_le(0x0102_0304_0506_0708);
        w.bytes(b"hi");
        let data = w.into_vec();
        let mut r = Reader::new(&data);
        assert_eq!(r.u8().unwrap(), 0x7f);
        assert_eq!(r.u16_le().unwrap(), 0x1234);
        assert_eq!(r.u32_be().unwrap(), 0xDEADBEEF);
        assert_eq!(r.u64_le().unwrap(), 0x0102030405060708);
        assert_eq!(r.bytes(2).unwrap(), b"hi");
    }

    #[test]
    fn align_pads_to_boundary() {
        let mut w = Writer::new();
        w.bytes(&[1, 2, 3]);
        w.align(4, 0);
        assert_eq!(w.len(), 4);
        w.align(4, 0);
        assert_eq!(w.len(), 4);
        w.align(0, 0);
        assert_eq!(w.len(), 4);
    }

    #[test]
    fn patch_bounds_checked() {
        let mut w = Writer::new();
        w.bytes(&[0, 0, 0, 0]);
        w.patch_u32_le(0, 42).unwrap();
        assert_eq!(w.as_slice(), &[42, 0, 0, 0]);
        assert!(w.patch(3, &[1, 2]).is_err());
        assert!(w.patch(usize::MAX, &[1]).is_err());
    }
}
