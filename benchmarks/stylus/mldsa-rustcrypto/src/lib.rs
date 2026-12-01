//! ML-DSA verification with the `ml-dsa` crate.

extern crate alloc;

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, Signature, VerifyingKey};
use wire::Request;

#[cfg(feature = "p44")]
mod set {
    pub type Params = ml_dsa::MlDsa44;
    pub const PK_LEN: usize = 1312;
    pub const SIG_LEN: usize = 2420;
}
#[cfg(feature = "p65")]
mod set {
    pub type Params = ml_dsa::MlDsa65;
    pub const PK_LEN: usize = 1952;
    pub const SIG_LEN: usize = 3309;
}
#[cfg(feature = "p87")]
mod set {
    pub type Params = ml_dsa::MlDsa87;
    pub const PK_LEN: usize = 2592;
    pub const SIG_LEN: usize = 4627;
}

pub use set::{PK_LEN, SIG_LEN};

pub fn verify(input: &[u8]) -> bool {
    let Some(request) = Request::<PK_LEN, SIG_LEN>::parse(input) else {
        return false;
    };
    let Ok(encoded_key) = EncodedVerifyingKey::<set::Params>::try_from(&request.public_key[..])
    else {
        return false;
    };
    let Ok(encoded_signature) = EncodedSignature::<set::Params>::try_from(&request.signature[..])
    else {
        return false;
    };
    let Some(signature) = Signature::<set::Params>::decode(&encoded_signature) else {
        return false;
    };
    VerifyingKey::<set::Params>::decode(&encoded_key).verify_with_context(
        request.message,
        request.context,
        &signature,
    )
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
