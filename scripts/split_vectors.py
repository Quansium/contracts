"""Splits the test vectors of Core into one file for each case.

    python3 split_vectors.py SOURCE TARGET

Foundry copies a whole JSON file into memory for every value it reads, which
does not work for files of 2 MB. The values stay the same, except that byte
strings get the prefix 0x, which Foundry needs to read them as bytes.
"""

import json
import pathlib
import re
import sys

FILES = {"keys": "account-keys-v1.json", "signatures": "account-signatures-v1.json"}
DECIMAL = {"chainId"}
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


def main():
    source, target = map(pathlib.Path, sys.argv[1:])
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
    (target / "counts.json").write_text(json.dumps(counts), encoding="utf-8")
    print(f"{sum(counts.values())} cases in {len(counts)} groups")


if __name__ == "__main__":
    main()
