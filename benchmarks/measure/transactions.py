"""Deploy third-party Solidity verifiers and confirm their cost with transactions.

Signing is delegated to `cast` with an encrypted keystore. The state file holds
addresses and transaction hashes. It stays outside the repository, together with
the results.
"""

import argparse
import json
import os
import pathlib
import subprocess
import sys

from measure import Node, corrupt, samples, word
from measure_solidity import ETH, SLH, SLH_SETS, abi_bytes, artifact, calldata_gas

GAS_PRICE = 110_000_000


class Sender:
    def __init__(self, rpc, state):
        self.rpc = rpc
        self.node = Node(rpc)
        self.path = state
        self.state = json.loads(state.read_text()) if state.exists() else {}
        self.keystore = os.environ["KEYSTORE"]
        self.password = os.environ["KEYSTORE_PASSWORD_FILE"]

    def save(self, name, receipt):
        self.state[name] = {
            "hash": receipt["transactionHash"],
            "contract": receipt.get("contractAddress"),
        }
        self.path.write_text(json.dumps(self.state, indent=2) + "\n")

    def send(self, name, target, data, gas):
        command = [
            "cast", "send", "--json", "--rpc-url", self.rpc,
            "--keystore", self.keystore, "--password-file", self.password,
            "--gas-limit", str(gas), "--gas-price", str(GAS_PRICE), "--priority-gas-price", "0",
        ]
        command += [target, "0x" + data.hex()] if target else ["--create", "0x" + data.hex()]
        done = subprocess.run(command, capture_output=True, text=True)
        if done.returncode:
            sys.exit(f"{name}: {done.stderr.strip()[-300:]}")
        receipt = json.loads(done.stdout)
        self.save(name, receipt)
        if int(receipt["status"], 16) != 1:
            sys.exit(f"{name}: transaction reverted")
        return receipt

    def estimate(self, target, data):
        call = {"data": "0x" + data.hex()}
        if target:
            call["to"] = target
        return int(self.node.call("eth_estimateGas", [call]), 16)

    def deploy(self, name, data):
        if name not in self.state:
            gas = self.estimate(None, data) * 105 // 100
            receipt = self.send(name, None, data, gas)
            self.state[name]["gas"] = int(receipt["gasUsed"], 16)
            self.path.write_text(json.dumps(self.state, indent=2) + "\n")
        return self.state[name]["contract"], self.state[name]["gas"]

    def verify(self, name, target, data, expected):
        result = self.node.call("eth_call", [{"to": target, "data": "0x" + data.hex()}, "latest"])
        if bytes.fromhex(result[2:]) != word(int(expected)):
            sys.exit(f"{name}: unexpected result")
        if not expected:
            return None
        gas = min(self.estimate(target, data) * 102 // 100, 32_000_000)
        return int(self.send(name, target, data, gas)["gasUsed"], 16)


def plain_init_code(runtime):
    return bytes.fromhex("61") + len(runtime).to_bytes(2, "big") + bytes.fromhex("80600a3d393df3") + runtime


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rpc", required=True)
    parser.add_argument("--state", type=pathlib.Path, required=True)
    parser.add_argument("--out", type=pathlib.Path, required=True)
    arguments = parser.parse_args()
    sender = Sender(arguments.rpc, arguments.state)
    rows = []

    def record(name, gas, data):
        rows.append(
            {
                "operation": name,
                "transaction_gas": gas,
                "calldata_bytes": len(data),
                "calldata_gas": calldata_gas(data),
            }
        )
        print(rows[-1], flush=True)

    helper_code = plain_init_code(
        bytes.fromhex((ETH / "test" / "f1600_170.hex").read_text().strip().removeprefix("0x"))
    )
    helper, gas = sender.deploy("helper", helper_code)
    record("deploy Keccak helper for ML-DSA", gas, helper_code)

    built = artifact(ETH, "ZKNOX_dilithium65.sol", "ZKNOX_dilithium65")
    code = bytes.fromhex(built["bytecode"]["object"][2:]) + word(int(helper, 16))
    verifier, gas = sender.deploy("mldsa65", code)
    record("deploy ML-DSA-65 verifier", gas, code)

    selector = bytes.fromhex(built["methodIdentifiers"]["verify(bytes,bytes,bytes,bytes)"])
    vectors = json.loads((ETH / "test" / "KAT" / "mldsa65_vectors.json").read_text())["vectors"]
    valid = next(v for v in vectors if v["valid"] and len(v["msg"]) // 2 - 1 <= 64)
    invalid = next(v for v in vectors if not v["valid"])
    for vector in (invalid, valid):
        parts = [bytes.fromhex(vector[k][2:]) for k in ("blob", "msg", "sig", "ctx")]
        data = selector + abi_bytes(*parts)
        gas = sender.verify("verify-mldsa65", verifier, data, vector["valid"])
    record("verify ML-DSA-65", gas, data)

    built = artifact(SLH, "SLHDSAVerifier.sol", "SLHDSAVerifier")
    code = bytes.fromhex(built["bytecode"]["object"][2:])
    verifier, gas = sender.deploy("slhdsa", code)
    record("deploy SLH-DSA verifier", gas, code)

    method = next(m for m in built["methodIdentifiers"] if m.startswith("verify("))
    selector = bytes.fromhex(built["methodIdentifiers"][method])
    name = "slh-dsa-sha2-192s"
    algorithm, key, signature = SLH_SETS[name]

    def encode(sample):
        parts = [sample[:key], sample[key + signature + 1 :], sample[key : key + signature]]
        head, body = word(algorithm), b""
        for part in parts:
            head += word(128 + len(body))
            body += word(len(part)) + part + bytes(-len(part) % 32)
        return selector + head + body

    sample = samples(name)[0]
    sender.verify("verify-slhdsa", verifier, encode(corrupt(sample)), False)
    data = encode(sample)
    record("verify SLH-DSA-SHA2-192s", sender.verify("verify-slhdsa", verifier, data, True), data)

    arguments.out.write_text(json.dumps(rows, indent=2) + "\n", newline="\n")


if __name__ == "__main__":
    main()
