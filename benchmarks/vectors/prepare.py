"""Download pinned NIST ACVP vectors and convert them to the benchmark input layout."""

import hashlib
import json
import pathlib
import sys
import urllib.request

COMMIT = "975de31eb83d87039ec88934fdc47d8c312b892d"
BASE = f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{COMMIT}/gen-val/json-files"
SOURCES = {
    "ML-DSA-sigVer-FIPS204": "47cdd6314c7f746d02421ffcba89d4dbc7bb875ac49e07a029fdfc26fba55437",
    "SLH-DSA-sigVer-FIPS205": "a013fc2104f4ed4799d96d51141f65b965969b2cf10646626a021b6d456ce792",
}
HERE = pathlib.Path(__file__).resolve().parent
CACHE = HERE / "cache"
OUT = HERE / "generated"


def fetch(name, digest):
    CACHE.mkdir(exist_ok=True)
    path = CACHE / f"{name}.json"
    if not path.exists():
        with urllib.request.urlopen(f"{BASE}/{name}/internalProjection.json", timeout=300) as reply:
            path.write_bytes(reply.read())
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        sys.exit(f"{name}: unexpected SHA-256")
    return json.loads(data)


def convert(test):
    context = bytes.fromhex(test["context"])
    return (
        bytes.fromhex(test["pk"])
        + bytes.fromhex(test["signature"])
        + bytes([len(context)])
        + context
        + bytes.fromhex(test["message"])
    )


def main():
    OUT.mkdir(exist_ok=True)
    for name, digest in SOURCES.items():
        for group in fetch(name, digest)["testGroups"]:
            if group["signatureInterface"] != "external" or group["preHash"] != "pure":
                continue
            lines = []
            for test in group["tests"]:
                lines.append(f"{test['tcId']} {int(test['testPassed'])} {convert(test).hex()}")
            path = OUT / f"{group['parameterSet'].lower()}.txt"
            path.write_text("\n".join(lines) + "\n", encoding="ascii", newline="\n")
            print(path.name, len(lines))


if __name__ == "__main__":
    main()
