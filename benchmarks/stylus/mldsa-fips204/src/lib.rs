//! ML-DSA verification with the `fips204` crate.

extern crate alloc;

use fips204::traits::{SerDes, Verifier};
use wire::Request;

#[cfg(feature = "p44")]
use fips204::ml_dsa_44 as set;
#[cfg(feature = "p65")]
use fips204::ml_dsa_65 as set;
#[cfg(feature = "p87")]
use fips204::ml_dsa_87 as set;

pub const PK_LEN: usize = set::PK_LEN;
pub const SIG_LEN: usize = set::SIG_LEN;

pub fn verify(input: &[u8]) -> bool {
    let Some(request) = Request::<PK_LEN, SIG_LEN>::parse(input) else {
        return false;
    };
    let Ok(key) = set::PublicKey::try_from_bytes(*request.public_key) else {
        return false;
    };
    key.verify(request.message, request.signature, request.context)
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
