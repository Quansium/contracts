use std::{fs, path::Path};

#[test]
fn nist_acvp_vectors() {
    let set = match mldsa_rustcrypto::PK_LEN {
        1312 => "ml-dsa-44",
        1952 => "ml-dsa-65",
        2592 => "ml-dsa-87",
        other => panic!("unexpected key length {other}"),
    };
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../vectors/generated/{set}.txt"));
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
        assert_eq!(mldsa_rustcrypto::verify(&input), expected, "test case {id}");
        valid += usize::from(expected);
    }
    assert!(valid > 0);
}
