//! Input layout shared by all measured verifiers.
//!
//! `public key || signature || context length (1 byte) || context || message`

#![no_std]

/// Borrowed view of one verification request.
pub struct Request<'a, const PK: usize, const SIG: usize> {
    pub public_key: &'a [u8; PK],
    pub signature: &'a [u8; SIG],
    pub context: &'a [u8],
    pub message: &'a [u8],
}

impl<'a, const PK: usize, const SIG: usize> Request<'a, PK, SIG> {
    /// Parses `input`. Returns `None` if it is shorter than the layout requires.
    pub fn parse(input: &'a [u8]) -> Option<Self> {
        let (public_key, rest) = input.split_first_chunk::<PK>()?;
        let (signature, rest) = rest.split_first_chunk::<SIG>()?;
        let (context_len, rest) = rest.split_first()?;
        let (context, message) = rest.split_at_checked(usize::from(*context_len))?;
        Some(Self {
            public_key,
            signature,
            context,
            message,
        })
    }
}

/// Encodes a result as an ABI word.
pub fn word(valid: bool) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[31] = u8::from(valid);
    out
}
