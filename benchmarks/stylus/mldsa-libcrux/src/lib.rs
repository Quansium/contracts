//! ML-DSA verification with the portable code path of the `libcrux-ml-dsa` crate.

extern crate alloc;

use wire::Request;

#[cfg(feature = "p44")]
mod set {
    pub use libcrux_ml_dsa::ml_dsa_44::{
        portable::verify, MLDSA44Signature as Signature, MLDSA44VerificationKey as Key,
    };
    pub const PK_LEN: usize = 1312;
    pub const SIG_LEN: usize = 2420;
}
#[cfg(feature = "p65")]
mod set {
    pub use libcrux_ml_dsa::ml_dsa_65::{
        portable::verify, MLDSA65Signature as Signature, MLDSA65VerificationKey as Key,
    };
    pub const PK_LEN: usize = 1952;
    pub const SIG_LEN: usize = 3309;
}
#[cfg(feature = "p87")]
mod set {
    pub use libcrux_ml_dsa::ml_dsa_87::{
        portable::verify, MLDSA87Signature as Signature, MLDSA87VerificationKey as Key,
    };
    pub const PK_LEN: usize = 2592;
    pub const SIG_LEN: usize = 4627;
}

pub use set::{PK_LEN, SIG_LEN};

pub fn verify(input: &[u8]) -> bool {
    let Some(request) = Request::<PK_LEN, SIG_LEN>::parse(input) else {
        return false;
    };
    set::verify(
        &set::Key::new(*request.public_key),
        request.message,
        request.context,
        &set::Signature::new(*request.signature),
    )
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
