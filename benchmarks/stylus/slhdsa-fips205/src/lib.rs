//! SLH-DSA verification with the `fips205` crate.

extern crate alloc;

use fips205::traits::{SerDes, Verifier};
use wire::Request;

#[cfg(feature = "sha2-128s")]
use fips205::slh_dsa_sha2_128s as set;
#[cfg(feature = "sha2-192f")]
use fips205::slh_dsa_sha2_192f as set;
#[cfg(feature = "sha2-192s")]
use fips205::slh_dsa_sha2_192s as set;
#[cfg(feature = "shake128s")]
use fips205::slh_dsa_shake_128s as set;
#[cfg(feature = "shake192f")]
use fips205::slh_dsa_shake_192f as set;
#[cfg(feature = "shake192s")]
use fips205::slh_dsa_shake_192s as set;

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
