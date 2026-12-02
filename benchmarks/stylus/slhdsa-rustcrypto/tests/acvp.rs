use std::{fs, path::Path};

const SET: &str = if cfg!(feature = "sha2-128s") {
    "slh-dsa-sha2-128s"
} else if cfg!(feature = "shake128s") {
    "slh-dsa-shake-128s"
} else if cfg!(feature = "sha2-192s") {
    "slh-dsa-sha2-192s"
} else if cfg!(feature = "shake192s") {
    "slh-dsa-shake-192s"
} else if cfg!(feature = "sha2-192f") {
    "slh-dsa-sha2-192f"
} else {
    "slh-dsa-shake-192f"
};

#[test]
fn nist_acvp_vectors() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../vectors/generated/{SET}.txt"));
    let text = fs::read_to_string(path).expect("run vectors/prepare.py first");
    let mut valid = 0;
    for line in text.lines() {
        let mut parts = line.split(' ');
        let id = parts.next().unwrap();
        let expected = parts.next().unwrap() == "1";
        let hex = parts.next().unwrap();
        let input: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(
            slhdsa_rustcrypto::verify(&input),
            expected,
            "test case {id}"
        );
        valid += usize::from(expected);
    }
    assert!(valid > 0);
}
