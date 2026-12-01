"""Measure verification gas through JSON-RPC.

The meter contract is injected with a state override, so no transaction is sent.
"""

import argparse
import json
import pathlib
import statistics
import sys
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
VECTORS = HERE.parent / "vectors" / "generated"
SAMPLES = VECTORS / "samples"
METER = HERE.parent / "solidity" / "out" / "Meter.sol" / "Meter.json"
METER_ADDRESS = "0x00000000000000000000000000000000000b0001"
GAS = 1 << 40

SETS = {
    "p44": "ml-dsa-44",
    "p65": "ml-dsa-65",
    "p87": "ml-dsa-87",
    "sha2-128s": "slh-dsa-sha2-128s",
    "shake128s": "slh-dsa-shake-128s",
    "sha2-192s": "slh-dsa-sha2-192s",
    "shake192s": "slh-dsa-shake-192s",
    "sha2-192f": "slh-dsa-sha2-192f",
    "shake192f": "slh-dsa-shake-192f",
}


class Node:
    def __init__(self, url):
        self.url = url

    def call(self, method, params):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        request = urllib.request.Request(
            self.url, data=body, headers={"content-type": "application/json", "user-agent": "bench"}
        )
        with urllib.request.urlopen(request, timeout=120) as reply:
            answer = json.load(reply)
        if "error" in answer:
            raise RuntimeError(answer["error"].get("message", "error"))
        return answer["result"]


def word(value):
    return value.to_bytes(32, "big")


def encode(selector, target, data):
    padded = data + bytes(-len(data) % 32)
    return selector + word(int(target, 16)) + word(64) + word(len(data)) + padded


def meter_code():
    artifact = json.loads(METER.read_text())
    selector = artifact["methodIdentifiers"]["measure(address,bytes)"]
    return artifact["deployedBytecode"]["object"], bytes.fromhex(selector)


def measure(node, target, data, overrides=None, gas=GAS):
    code, selector = meter_code()
    state = {METER_ADDRESS: {"code": code}}
    state.update(overrides or {})
    call = {
        "to": METER_ADDRESS,
        "gas": hex(gas),
        "data": "0x" + encode(selector, target, data).hex(),
    }
    out = bytes.fromhex(node.call("eth_call", [call, "latest", state])[2:])
    used = int.from_bytes(out[:32], "big")
    success = out[63] == 1
    offset = int.from_bytes(out[64:96], "big")
    length = int.from_bytes(out[offset : offset + 32], "big")
    return used, success, out[offset + 32 : offset + 32 + length]


def samples(name):
    return [bytes.fromhex(line) for line in (SAMPLES / f"{name}.txt").read_text().split()]


def acvp(name):
    for line in (VECTORS / f"{name}.txt").read_text().splitlines():
        identifier, expected, data = line.split()
        yield identifier, expected == "1", bytes.fromhex(data)


def corrupt(data):
    position = len(data) // 2
    return data[:position] + bytes([data[position] ^ 1]) + data[position + 1 :]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("deployments", type=pathlib.Path)
    parser.add_argument("--rpc", default="http://127.0.0.1:8547")
    parser.add_argument("--out", type=pathlib.Path)
    arguments = parser.parse_args()
    node = Node(arguments.rpc)
    rows = []
    for line in arguments.deployments.read_text().split("\n"):
        if not line.strip():
            continue
        name, address, size = line.split()
        feature = next(f for f in sorted(SETS, key=len, reverse=True) if name.endswith("-" + f))
        backend = name[: -len(feature) - 1]
        used = []
        for data in samples(SETS[feature]):
            gas, success, result = measure(node, address, data)
            if not success:
                sys.exit(f"{name}: call failed after {gas} gas")
            if result != word(1):
                sys.exit(f"{name}: valid signature rejected")
            used.append(gas)
        _, success, result = measure(node, address, corrupt(samples(SETS[feature])[0]))
        if not success or result != word(0):
            sys.exit(f"{name}: invalid signature accepted")
        cases = 0
        for identifier, expected, data in acvp(SETS[feature]):
            _, success, result = measure(node, address, data)
            if not success or result != word(int(expected)):
                sys.exit(f"{name}: unexpected result for ACVP case {identifier}")
            cases += 1
        rows.append(
            {
                "set": SETS[feature],
                "backend": backend,
                "compressed_bytes": int(size),
                "gas_min": min(used),
                "gas_median": int(statistics.median(used)),
                "gas_max": max(used),
                "samples": len(used),
                "acvp_cases": cases,
            }
        )
        print(rows[-1], flush=True)
    if arguments.out:
        arguments.out.parent.mkdir(parents=True, exist_ok=True)
        arguments.out.write_text(json.dumps(rows, indent=2) + "\n", newline="\n")


if __name__ == "__main__":
    main()
