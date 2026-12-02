"""Measure verification of composite ML-DSA-65 and ECDSA P-256 signatures (RFC 10073).

The ETHDILITHIUM verifier, its Keccak helper, the composite contract and a
SHA-512 meter are injected with state overrides, so no transaction is sent.
"""

import argparse
import hashlib
import json
import pathlib
import sys

from measure import Node, measure, word
from measure_solidity import ETH, HELPER, VERIFIER, abi_bytes, artifact, calldata_gas, create

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "vectors"))
from mldsa_expand import expand_public_key_65  # noqa: E402

HERE = pathlib.Path(__file__).resolve().parent
SOLIDITY = HERE.parent / "solidity"
VECTORS = HERE.parent / "vectors" / "generated" / "composite-mldsa65-p256.json"
COMPOSITE = "0x00000000000000000000000000000000000b0005"
SHA512 = "0x00000000000000000000000000000000000b0006"
PREFIX = b"CompositeAlgorithmSignatures2025"
LABEL = b"COMPSIG-MLDSA65-ECDSA-P256-SHA512"
MLDSA_SIGNATURE_BYTES = 3309
DIGEST_LENGTHS = [0, 32, 44, 111, 112, 128, 256, 512, 1024, 2048, 4096]


def flip(data, position):
    return data[:position] + bytes([data[position] ^ 1]) + data[position + 1 :]


class Composite:
    def __init__(self, node):
        self.node = node
        helper = bytes.fromhex((ETH / "test" / "f1600_170.hex").read_text().strip().removeprefix("0x"))
        self.state = {HELPER: {"code": "0x" + helper.hex()}}
        built = artifact(ETH, "ZKNOX_dilithium65.sol", "ZKNOX_dilithium65")
        code = bytes.fromhex(built["bytecode"]["object"][2:]) + word(int(HELPER, 16))
        self.state[VERIFIER] = {"code": create(node, code, self.state)}
        self.mldsa = built["methodIdentifiers"]["verify(bytes,bytes,bytes,bytes)"]
        built = artifact(SOLIDITY, "CompositeMlDsa65P256.sol", "CompositeMlDsa65P256")
        code = bytes.fromhex(built["bytecode"]["object"][2:]) + word(int(VERIFIER, 16))
        self.state[COMPOSITE] = {"code": create(node, code)}
        self.runtime_bytes = len(self.state[COMPOSITE]["code"]) // 2 - 1
        self.methods = built["methodIdentifiers"]
        built = artifact(SOLIDITY, "Sha512Meter.sol", "Sha512Meter")
        self.state[SHA512] = {"code": "0x" + built["deployedBytecode"]["object"][2:]}
        self.methods.update(built["methodIdentifiers"])

    def call(self, target, method, *values):
        data = bytes.fromhex(method) + abi_bytes(*values)
        gas, success, result = measure(self.node, target, data, self.state)
        return gas, success, result, data

    def verify(self, key, point, message, context, signature):
        method = self.methods["verify(bytes,bytes,bytes,bytes,bytes)"]
        return self.call(COMPOSITE, method, key, point, message, context, signature)

    def digest(self, message):
        gas, success, result, data = self.call(SHA512, self.methods["digest(bytes)"], message)
        if not success:
            sys.exit("digest call failed")
        length = int.from_bytes(result[32:64], "big")
        return gas, result[64 : 64 + length], data


def representative(message, context):
    return PREFIX + LABEL + bytes([len(context)]) + context + hashlib.sha512(message).digest()


def check_expansion():
    vectors = json.loads((ETH / "test" / "KAT" / "mldsa65_vectors.json").read_text())["vectors"]
    keys = {v["pk"]: v["blob"] for v in vectors}
    for public_key, expanded in keys.items():
        if expand_public_key_65(bytes.fromhex(public_key[2:])) != bytes.fromhex(expanded[2:]):
            sys.exit("key expansion differs from ETHDILITHIUM")
    return len(keys)


def check_digest(composite, lengths):
    for length in lengths:
        message = hashlib.shake_256(length.to_bytes(4, "big")).digest(length)
        if composite.digest(message)[1] != hashlib.sha512(message).digest():
            sys.exit(f"SHA-512 differs for {length} bytes")
    return len(lengths)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rpc", default="http://127.0.0.1:8547")
    parser.add_argument("--out", type=pathlib.Path)
    parser.add_argument("--full-check", action="store_true", help="compare SHA-512 for every length up to 1024 bytes")
    arguments = parser.parse_args()
    composite = Composite(Node(arguments.rpc))
    vector = {k: bytes.fromhex(v) for k, v in json.loads(VECTORS.read_text()).items() if k != "algorithm"}
    key, point, message, context = vector["mldsa_key"], vector["p256_key"], vector["message"], vector["context"]

    expanded_keys = check_expansion()
    lengths = range(1025) if arguments.full_check else sorted(set(DIGEST_LENGTHS) | set(range(100, 140)))
    digests = check_digest(composite, lengths)

    rows = []

    def record(case, gas, data):
        rows.append({"case": case, "gas": gas, "calldata_bytes": len(data), "calldata_gas": calldata_gas(data)})
        print(rows[-1], flush=True)

    for case, signature, ctx in (
        ("composite, empty context", vector["signature"], b""),
        ("composite, 72 byte context", vector["signature_with_context"], context),
    ):
        gas, success, result, data = composite.verify(key, point, message, ctx, signature)
        if not success or result != word(1):
            sys.exit(f"{case}: valid signature rejected")
        record(case, gas, data)
        gas, success, result, data = composite.call(
            VERIFIER, composite.mldsa, key, representative(message, ctx), signature[:MLDSA_SIGNATURE_BYTES], LABEL
        )
        if not success or result != word(1):
            sys.exit(f"{case}: ML-DSA component rejected")
        record(f"{case}, ML-DSA-65 component alone", gas, data)

    rejected = 0
    signature = vector["signature"]
    for name, arguments_ in (
        ("altered message", (key, point, flip(message, 0), b"", signature)),
        ("wrong context", (key, point, message, context, signature)),
        ("altered ML-DSA signature", (key, point, message, b"", flip(signature, 100))),
        ("altered ECDSA signature", (key, point, message, b"", flip(signature, len(signature) - 1))),
        ("altered P-256 key", (key, flip(point, 63), message, b"", signature)),
        ("ECDSA part missing", (key, point, message, b"", signature[:MLDSA_SIGNATURE_BYTES])),
        ("trailing byte", (key, point, message, b"", signature + b"\x00")),
    ):
        _, success, result, _ = composite.verify(*arguments_)
        if success and result != word(0):
            sys.exit(f"{name}: invalid signature accepted")
        rejected += 1

    for length in DIGEST_LENGTHS:
        sample = (bytes(range(256)) * (length // 256 + 1))[:length]
        gas, _, data = composite.digest(sample)
        record(f"SHA-512 of {length} bytes", gas, data)

    summary = {
        "composite_runtime_bytes": composite.runtime_bytes,
        "expanded_keys_checked": expanded_keys,
        "digest_lengths_checked": digests,
        "invalid_cases_rejected": rejected,
        "rows": rows,
    }
    if arguments.out:
        arguments.out.parent.mkdir(parents=True, exist_ok=True)
        arguments.out.write_text(json.dumps(summary, indent=2) + "\n", newline="\n")


if __name__ == "__main__":
    main()
