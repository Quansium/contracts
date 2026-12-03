"""Measure how the length of the RFC 10073 context affects ML-DSA-65 verification.

The ML-DSA-65 verifier hashes tr and the composite representative M' with
SHAKE256. Each Keccak-f[1600] permutation absorbs 136 bytes, so the context
length decides how many permutations the verifier needs.

The pinned RFC 10073 vector is used. Its signature is valid only for the empty
context. Other lengths run the same code path and fail at the final comparison,
which is checked for every row.
"""

import argparse
import json
import pathlib
import sys

from measure import Node, word
from measure_composite import LABEL, MLDSA_SIGNATURE_BYTES, VECTORS, Composite, representative
from measure_solidity import VERIFIER

LENGTHS = [0, 1, 20, 40, 41, 42, 43, 44, 60, 72, 100, 178, 179]
TR_BYTES = 64


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rpc", default="http://127.0.0.1:8547")
    parser.add_argument("--out", type=pathlib.Path)
    arguments = parser.parse_args()
    composite = Composite(Node(arguments.rpc))
    vector = {k: bytes.fromhex(v) for k, v in json.loads(VECTORS.read_text()).items() if k != "algorithm"}
    key, message = vector["mldsa_key"], vector["message"]
    signature = vector["signature"][:MLDSA_SIGNATURE_BYTES]

    rows = []
    for length in LENGTHS:
        context = bytes([0x51]) * length
        message_representative = representative(message, context)
        gas, success, result, _ = composite.call(
            VERIFIER, composite.mldsa, key, message_representative, signature, LABEL
        )
        valid = success and result == word(1)
        if valid != (length == 0):
            sys.exit(f"context of {length} bytes: unexpected result")
        rows.append(
            {
                "context_bytes": length,
                "representative_bytes": len(message_representative),
                "shake256_input_bytes": TR_BYTES + 2 + len(LABEL) + len(message_representative),
                "gas": gas,
                "valid": valid,
            }
        )
        print(rows[-1], flush=True)

    if arguments.out:
        arguments.out.parent.mkdir(parents=True, exist_ok=True)
        arguments.out.write_text(json.dumps({"rows": rows}, indent=2) + "\n", newline="\n")


if __name__ == "__main__":
    main()
