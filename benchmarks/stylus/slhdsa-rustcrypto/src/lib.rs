//! SLH-DSA verification with the `slh-dsa` crate.

extern crate alloc;

use slh_dsa::{Signature, VerifyingKey};
use wire::Request;

#[cfg(feature = "sha2-128s")]
mod set {
    pub type Params = slh_dsa::Sha2_128s;
    pub const PK_LEN: usize = 32;
    pub const SIG_LEN: usize = 7856;
}
#[cfg(feature = "shake128s")]
mod set {
    pub type Params = slh_dsa::Shake128s;
    pub const PK_LEN: usize = 32;
    pub const SIG_LEN: usize = 7856;
}
#[cfg(feature = "sha2-192s")]
mod set {
    pub type Params = slh_dsa::Sha2_192s;
    pub const PK_LEN: usize = 48;
    pub const SIG_LEN: usize = 16224;
}
#[cfg(feature = "shake192s")]
mod set {
    pub type Params = slh_dsa::Shake192s;
    pub const PK_LEN: usize = 48;
    pub const SIG_LEN: usize = 16224;
}
#[cfg(feature = "sha2-192f")]
mod set {
    pub type Params = slh_dsa::Sha2_192f;
    pub const PK_LEN: usize = 48;
    pub const SIG_LEN: usize = 35664;
}
#[cfg(feature = "shake192f")]
mod set {
    pub type Params = slh_dsa::Shake192f;
    pub const PK_LEN: usize = 48;
    pub const SIG_LEN: usize = 35664;
}

pub use set::{PK_LEN, SIG_LEN};

pub fn verify(input: &[u8]) -> bool {
    let Some(request) = Request::<PK_LEN, SIG_LEN>::parse(input) else {
        return false;
    };
    let Ok(key) = VerifyingKey::<set::Params>::try_from(&request.public_key[..]) else {
        return false;
    };
    let Ok(signature) = Signature::<set::Params>::try_from(&request.signature[..]) else {
        return false;
    };
    key.try_verify_with_context(request.message, request.context, &signature)
        .is_ok()
}

#[cfg(target_arch = "wasm32")]
mod contract {
    use alloc::vec::Vec;
    use stylus_sdk::{host::VM, prelude::*, ArbResult};

    #[entrypoint]
    fn main(input: Vec<u8>, _host: VM) -> ArbResult {
        Ok(wire::word(crate::verify(&input)).to_vec())
    }
}
