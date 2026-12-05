/// Reads values of the TLS presentation language (RFC 9846 §3) from the front of a byte string.
///
/// A read that runs past the end of the input returns `None`.
pub(crate) struct Reader<'input>(&'input [u8]);

impl<'input> Reader<'input> {
    pub(crate) fn new(input: &'input [u8]) -> Self {
        Self(input)
    }

    /// Returns whether the whole input has been read.
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn take(&mut self, len: usize) -> Option<&'input [u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }

    fn u8(&mut self) -> Option<u8> {
        let (&value, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(value)
    }

    /// Reads a `uint16`.
    pub(crate) fn u16(&mut self) -> Option<u16> {
        let (&bytes, rest) = self.0.split_first_chunk::<2>()?;
        self.0 = rest;
        Some(u16::from_be_bytes(bytes))
    }

    /// Reads a `uint48`.
    pub(crate) fn u48(&mut self) -> Option<u64> {
        self.uint::<6>()
    }

    /// Reads an unsigned integer of `N` bytes, at most eight, most significant byte first.
    fn uint<const N: usize>(&mut self) -> Option<u64> {
        let (&bytes, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(
            bytes
                .iter()
                .fold(0, |value, &byte| (value << 8) | u64::from(byte)),
        )
    }

    /// Reads a vector with a one-byte length prefix.
    pub(crate) fn vector_u8(&mut self) -> Option<&'input [u8]> {
        let len = self.u8()?;
        self.take(usize::from(len))
    }

    /// Reads a vector with a two-byte length prefix.
    pub(crate) fn vector_u16(&mut self) -> Option<&'input [u8]> {
        let len = self.u16()?;
        self.take(usize::from(len))
    }

    /// Reads a vector with a three-byte length prefix.
    pub(crate) fn vector_u24(&mut self) -> Option<&'input [u8]> {
        let len = self.uint::<3>()?;
        self.take(usize::try_from(len).ok()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_and_vectors_are_read_in_order() {
        let mut reader = Reader::new(&[
            0x01, 0x02, // uint16
            0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // uint48
            0x01, 0xaa, // one-byte length
            0x00, 0x01, 0xbb, // two-byte length
            0x00, 0x00, 0x01, 0xcc, // three-byte length
        ]);
        assert_eq!(reader.u16(), Some(0x0102));
        assert_eq!(reader.u48(), Some(1 << 16));
        assert_eq!(reader.vector_u8(), Some(&[0xaa][..]));
        assert_eq!(reader.vector_u16(), Some(&[0xbb][..]));
        assert_eq!(reader.vector_u24(), Some(&[0xcc][..]));
        assert!(reader.is_empty());
    }

    #[test]
    fn reads_past_the_end_are_rejected() {
        assert_eq!(Reader::new(&[0x01]).u16(), None);
        assert_eq!(Reader::new(&[0; 5]).u48(), None);
        assert_eq!(Reader::new(&[0x02, 0xaa]).vector_u8(), None);
        assert_eq!(Reader::new(&[0x00, 0x00, 0x02, 0xaa]).vector_u24(), None);
    }
}
