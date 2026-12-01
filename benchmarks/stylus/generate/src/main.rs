//! Generates deterministic signatures over 32 byte messages for gas measurements.
//!
//! The keys come from a fixed seed and must not be used for any other purpose.

use std::{env, fs, path::PathBuf};

use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use rand_core::RngCore;

const SAMPLES: usize = 20;

fn line(key: &[u8], signature: &[u8], message: &[u8]) -> String {
    let mut out = String::new();
    for byte in key.iter().chain(signature).chain(&[0u8]).chain(message) {
        out.push_str(&format!("{byte:02x}"));
    }
    out.push('\n');
    out
}

macro_rules! samples {
    ($family:ident, $module:ident, $name:literal, $dir:expr) => {{
        use $family::traits::{SerDes, Signer, Verifier};
        use $family::$module as set;
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let mut text = String::new();
        for _ in 0..SAMPLES {
            let (public, secret) = set::try_keygen_with_rng(&mut rng).expect("key generation");
            let mut message = [0u8; 32];
            rng.fill_bytes(&mut message);
            let signature = samples!(@sign $family, secret, &message, &mut rng);
            assert!(public.verify(&message, &signature, &[]));
            text.push_str(&line(&public.into_bytes(), &signature, &message));
        }
        fs::write($dir.join(concat!($name, ".txt")), text).expect("write samples");
        println!($name);
    }};
    (@sign fips204, $secret:ident, $message:expr, $rng:expr) => {
        $secret.try_sign_with_rng($rng, $message, &[]).expect("signature")
    };
    (@sign fips205, $secret:ident, $message:expr, $rng:expr) => {
        $secret.try_sign_with_rng($rng, $message, &[], true).expect("signature")
    };
}

fn main() {
    let dir = PathBuf::from(env::args().nth(1).expect("output directory"));
    fs::create_dir_all(&dir).expect("output directory");
    samples!(fips204, ml_dsa_44, "ml-dsa-44", dir);
    samples!(fips204, ml_dsa_65, "ml-dsa-65", dir);
    samples!(fips204, ml_dsa_87, "ml-dsa-87", dir);
    samples!(fips205, slh_dsa_sha2_128s, "slh-dsa-sha2-128s", dir);
    samples!(fips205, slh_dsa_shake_128s, "slh-dsa-shake-128s", dir);
    samples!(fips205, slh_dsa_sha2_192s, "slh-dsa-sha2-192s", dir);
    samples!(fips205, slh_dsa_shake_192s, "slh-dsa-shake-192s", dir);
    samples!(fips205, slh_dsa_sha2_192f, "slh-dsa-sha2-192f", dir);
    samples!(fips205, slh_dsa_shake_192f, "slh-dsa-shake-192f", dir);
}
