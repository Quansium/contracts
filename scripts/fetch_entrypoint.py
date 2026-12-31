"""Fetches the code of the EntryPoint 0.9 and of its SenderCreator from Elysium testnet.

    python3 fetch_entrypoint.py TARGET

The tests run the accounts with the code that is deployed on the network. The
code belongs to the reference implementation of ERC-4337 and is not part of
this repository. A digest pins both contracts. The code of the EntryPoint
contains the chain ID, so it differs from the one on the mainnet.
"""

import hashlib
import json
import pathlib
import sys
import urllib.request

RPC = "https://testnet-rpc.elysium.kinetiq.xyz"
CONTRACTS = {
    "entryPoint": (
        "0x433709009B8330FDa32311DF1C2AFA402eD8D009",
        "ab7c7b754d518764ddb5016e3e9760892a697de86992cb2d038dbee3a9890e2d",
    ),
    "senderCreator": (
        "0x0A630a99Df908A81115A3022927Be82f9299987e",
        "c595adabcf5209e80dc8885eded4a1f460396a16f7e79c0fe5a81a92c0d5911b",
    ),
}


def fetch(address):
    request = {"jsonrpc": "2.0", "id": 1, "method": "eth_getCode", "params": [address, "latest"]}
    headers = {"Content-Type": "application/json", "User-Agent": "contract-tests"}
    call = urllib.request.Request(RPC, json.dumps(request).encode(), headers)
    with urllib.request.urlopen(call, timeout=30) as response:
        return json.load(response)["result"]


def matches(code, digest):
    return hashlib.sha256(bytes.fromhex(code.removeprefix("0x"))).hexdigest() == digest


def main():
    target = pathlib.Path(sys.argv[1])
    present = json.loads(target.read_text(encoding="utf-8")) if target.exists() else {}
    result = {}
    for name, (address, digest) in CONTRACTS.items():
        code = present.get(name, "0x")
        if not matches(code, digest):
            code = fetch(address)
            if not matches(code, digest):
                sys.exit(f"The code of {name} is not the expected one")
        result[name] = code
        print(name, digest)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(result) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
