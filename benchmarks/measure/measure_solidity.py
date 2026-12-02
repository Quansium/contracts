"""Measure third-party Solidity verifiers without sending transactions.

Runtime code is obtained by simulating contract creation and is then injected
with a state override, so the same bytecode can be measured on any network.
"""

import argparse
import json
import pathlib
import statistics
import sys

from measure import Node, corrupt, encode, measure, samples, word

HERE = pathlib.Path(__file__).resolve().parent
THIRD_PARTY = HERE.parent / "solidity" / "third_party"
ETH = THIRD_PARTY / "ethdilithium"
SLH = THIRD_PARTY / "slhdsa"

HELPER = "0x00000000000000000000000000000000000b0002"
VERIFIER = "0x00000000000000000000000000000000000b0003"
SLH_VERIFIER = "0x00000000000000000000000000000000000b0004"
P256 = "0x0000000000000000000000000000000000000100"
ECRECOVER = "0x0000000000000000000000000000000000000001"

SLH_SETS = {
    "slh-dsa-sha2-128s": (0x0201, 32, 7856),
    "slh-dsa-sha2-192s": (0x0203, 48, 16224),
    "slh-dsa-sha2-192f": (0x0204, 48, 35664),
}
P256_INPUT = bytes.fromhex(
    "bb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023"
    "2ba3a8be6b94d5ec80a6d9d1190a436effe50d85a1eee859b8cc6af9bd5c2e18"
    "4cd60b855d442f5b3c7b11eb6c4e0ae7525fe710fab9aa7c77a67f79e6fadd76"
    "2927b10512bae3eddcfe467828128bad2903269919f7086069c8c4df6c732838"
    "c7787964eaac00e5921fb1498a60f4606766b3d9685001558d1a974e7341513e"
)
ECRECOVER_INPUT = bytes.fromhex(
    "456e9aea5e197a1f1af7a3e85a3212fa4049a3ba34c2289b4c860fc0b0c64ef3"
    "000000000000000000000000000000000000000000000000000000000000001c"
    "9242685bf161793cc25603c231bc2f568eb630ea16aa137d2664ac8038825608"
    "4f8ae3bd7535248d0bd448298cc2e2071e56992d0774dc340c368ae950852ada"
)


def artifact(root, file, name):
    return json.loads((root / "out" / file / f"{name}.json").read_text())


def create(node, code, overrides=None):
    params = [{"data": "0x" + code.hex(), "gas": hex(1 << 40)}, "latest"]
    if overrides:
        params.append(overrides)
    return node.call("eth_call", params)


def abi_bytes(*values):
    head, tail = b"", b""
    for value in values:
        head += word(32 * len(values) + len(tail))
        tail += word(len(value)) + value + bytes(-len(value) % 32)
    return head + tail


def calldata_gas(data):
    zero = data.count(0)
    return 4 * zero + 16 * (len(data) - zero)


def row(name, backend, used, call_bytes, call_gas, runtime):
    return {
        "set": name,
        "backend": backend,
        "runtime_bytes": runtime,
        "gas_min": min(used),
        "gas_median": int(statistics.median(used)),
        "gas_max": max(used),
        "calldata_bytes": call_bytes,
        "calldata_gas": call_gas,
        "samples": len(used),
    }


def ml_dsa(node, level):
    helper = bytes.fromhex((ETH / "test" / "f1600_170.hex").read_text().strip().removeprefix("0x"))
    state = {HELPER: {"code": "0x" + helper.hex()}}
    file = "ZKNOX_dilithium.sol" if level == 44 else f"ZKNOX_dilithium{level}.sol"
    built = artifact(ETH, file, file.removesuffix(".sol"))
    code = bytes.fromhex(built["bytecode"]["object"][2:]) + word(int(HELPER, 16))
    runtime = create(node, code, state)
    state[VERIFIER] = {"code": runtime}
    selector = bytes.fromhex(built["methodIdentifiers"]["verify(bytes,bytes,bytes,bytes)"])
    vectors = json.loads((ETH / "test" / "KAT" / f"mldsa{level}_vectors.json").read_text())
    used, sizes, costs = [], [], []
    for vector in vectors["vectors"]:
        parts = [bytes.fromhex(vector[k][2:]) for k in ("blob", "msg", "sig", "ctx")]
        data = selector + abi_bytes(*parts)
        gas, success, result = measure(node, VERIFIER, data, state)
        if not success or result != word(int(vector["valid"])):
            sys.exit(f"ML-DSA-{level}: unexpected result for {vector['name']}")
        if vector["valid"] and len(parts[1]) <= 64:
            used.append(gas)
            sizes.append(len(data))
            costs.append(calldata_gas(data))
    return row(
        f"ml-dsa-{level}", "ethdilithium-expanded-key", used, max(sizes),
        int(statistics.median(costs)), len(runtime) // 2 - 1,
    )


def slh_dsa(node, name):
    algorithm, key, signature = SLH_SETS[name]
    built = artifact(SLH, "SLHDSAVerifier.sol", "SLHDSAVerifier")
    runtime = create(node, bytes.fromhex(built["bytecode"]["object"][2:]))
    state = {SLH_VERIFIER: {"code": runtime}}
    method = next(m for m in built["methodIdentifiers"] if m.startswith("verify("))
    selector = bytes.fromhex(built["methodIdentifiers"][method])

    def call(data):
        parts = [data[:key], data[key + signature + 1 :], data[key : key + signature]]
        body, head = b"", word(algorithm)
        for part in parts:
            head += word(128 + len(body))
            body += word(len(part)) + part + bytes(-len(part) % 32)
        return selector + head + body

    used, costs, size = [], [], 0
    for data in samples(name):
        encoded = call(data)
        gas, success, result = measure(node, SLH_VERIFIER, encoded, state)
        if not success or result != word(1):
            sys.exit(f"{name}: valid signature rejected")
        used.append(gas)
        costs.append(calldata_gas(encoded))
        size = len(encoded)
    _, success, result = measure(node, SLH_VERIFIER, call(corrupt(samples(name)[0])), state)
    if not success or result != word(0):
        sys.exit(f"{name}: invalid signature accepted")
    return row(name, "slhdsa-solidity", used, size, int(statistics.median(costs)), len(runtime) // 2 - 1)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rpc", default="http://127.0.0.1:8547")
    parser.add_argument("--out", type=pathlib.Path)
    arguments = parser.parse_args()
    node = Node(arguments.rpc)
    rows = []
    for name, address, data in (
        ("ecrecover", ECRECOVER, ECRECOVER_INPUT),
        ("p256verify", P256, P256_INPUT),
    ):
        gas, success, result = measure(node, address, data)
        if not success or not any(result):
            sys.exit(f"{name}: failed")
        rows.append(row(name, "precompile", [gas], len(data), calldata_gas(data), 0))
        print(rows[-1], flush=True)
    for level in (65, 87):
        rows.append(ml_dsa(node, level))
        print(rows[-1], flush=True)
    for name in SLH_SETS:
        try:
            rows.append(slh_dsa(node, name))
            print(rows[-1], flush=True)
        except RuntimeError as error:
            print(name, "not measured:", error, flush=True)
    if arguments.out:
        arguments.out.parent.mkdir(parents=True, exist_ok=True)
        arguments.out.write_text(json.dumps(rows, indent=2) + "\n", newline="\n")


if __name__ == "__main__":
    main()
