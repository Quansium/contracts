"""Splits the test vectors of Core into one file for each case.

    python3 split_vectors.py CORE TARGET

CORE is a copy of the Core repository. Its data for the tests of the signature
algorithms is added too: the ACVP tests of NIST for ML-DSA-65 and
SLH-DSA-SHA2-192s and the ML-DSA-65 component of the example of RFC 10073. The
reference implementation of Core expands the public keys of ML-DSA-65. Outputs
of SHAKE256 come from hashlib.

Foundry copies a whole JSON file into memory for every value it reads, which
does not work for files of 2 MB. The values stay the same, except that byte
strings get the prefix 0x, which Foundry needs to read them as bytes.
"""

import hashlib
import json
import pathlib
import re
import runpy
import sys

FILES = {"keys": "account-keys-v1.json", "signatures": "account-signatures-v1.json", "recovery": "recovery-request-v1.json"}
DECIMAL = {"chainId", "counter"}
TEXT = {"comment", "purpose", "reason"}


def prefix(value, name=""):
    if isinstance(value, dict):
        return {key: prefix(item, key) for key, item in value.items()}
    if value is None:
        return "0x"
    if name in DECIMAL or name in TEXT:
        return value
    if not re.fullmatch(r"(?:[0-9a-f]{2})*", value):
        raise ValueError(f"{name} is not a byte string")
    return "0x" + value


def test_data(core, name):
    """The lines of a data file of the crate quansium-verify."""
    path = core / "crates" / "quansium-verify" / "tests" / "data" / name
    return [line for line in path.read_text(encoding="utf-8").splitlines() if not line.startswith("#")]


def acvp_cases(core, name, expand=bytes):
    """The tests of NIST ACVP for the verification of one parameter set."""
    for line in test_data(core, name):
        number, result, key, message, context, signature = line.split()
        yield {
            "comment": f"tcId {number}",
            "valid": result == "valid",
            "key": "0x" + expand(bytes.fromhex(key)).hex(),
            "message": "0x" + message.replace("-", ""),
            "context": "0x" + context.replace("-", ""),
            "signature": "0x" + signature,
        }


def rfc10073_cases(core, expand):
    """The ML-DSA-65 component of the composite signatures in Appendix E of RFC 10073."""
    values = dict(line.split() for line in test_data(core, "rfc10073-mldsa65-ecdsa-p256-sha512.txt"))
    message, context, key = (bytes.fromhex(values[name]) for name in ("m", "ctx", "pk"))
    label = b"COMPSIG-MLDSA65-ECDSA-P256-SHA512"
    for name, used in {"s": b"", "sWithContext": context}.items():
        # Section 3.2: M' = Prefix || Label || len(ctx) || ctx || PH(M)
        representative = b"CompositeAlgorithmSignatures2025" + label + bytes([len(used)]) + used
        representative += hashlib.sha512(message).digest()
        yield {
            "comment": name,
            "valid": True,
            "key": "0x" + expand(key[:1952]).hex(),
            "message": "0x" + representative.hex(),
            "context": "0x" + label.hex(),
            "signature": "0x" + values[name][: 2 * 3309],
        }


def shake256_cases():
    """Every length around the first blocks, the lengths used by ML-DSA-65 and some longer ones."""
    lengths = [*range(0, 300), 407, 408, 409, 799, 800, 801, 832, 4096]
    seed = hashlib.shake_256(b"Quansium").digest(max(lengths))
    yield {
        "messages": ["0x" + seed[:length].hex() for length in lengths],
        "outputs": ["0x" + hashlib.shake_256(seed[:length]).digest(3 * 136).hex() for length in lengths],
    }


def main():
    core, target = map(pathlib.Path, sys.argv[1:])
    source = core / "vectors"
    target.mkdir(parents=True, exist_ok=True)
    for old in target.glob("*.json"):
        old.unlink()
    counts = {}
    for kind, name in FILES.items():
        groups = json.loads((source / name).read_text(encoding="utf-8"))
        for group, cases in groups.items():
            if not isinstance(cases, list):
                continue
            counts[f"{kind}-{group}"] = len(cases)
            for index, case in enumerate(cases):
                path = target / f"{kind}-{group}-{index}.json"
                path.write_text(json.dumps(prefix(case)), encoding="utf-8")
    expand = runpy.run_path(str(core / "reference" / "expanded_key.py"))["expanded_key"]
    generated = {
        "acvp": acvp_cases(core, "acvp-mldsa65-sigver.txt", expand),
        "slhdsa": acvp_cases(core, "acvp-slhdsa-sha2-192s-sigver.txt"),
        "rfc10073": rfc10073_cases(core, expand),
        "shake256": shake256_cases(),
    }
    for kind, cases in generated.items():
        for index, case in enumerate(cases):
            (target / f"{kind}-{index}.json").write_text(json.dumps(case), encoding="utf-8")
            counts[kind] = index + 1
    (target / "counts.json").write_text(json.dumps(counts), encoding="utf-8")
    print(f"{sum(counts.values())} cases in {len(counts)} groups")


if __name__ == "__main__":
    main()
