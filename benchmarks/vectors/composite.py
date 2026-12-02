"""Download the pinned RFC 10073 test vectors and extract MLDSA65-ECDSA-P256-SHA512.

The output holds the expanded ML-DSA-65 key for the Solidity verifier, the
uncompressed P-256 point without its prefix, the message, the context and both
sample signatures exactly as serialized by RFC 10073.
"""

import base64
import hashlib
import json
import pathlib
import sys
import urllib.request

from mldsa_expand import PUBLIC_KEY_BYTES, expand_public_key_65

COMMIT = "f0627ab34acfe1aee0abce4bee91ed2b577eab76"
URL = f"https://raw.githubusercontent.com/lamps-wg/draft-composite-sigs/{COMMIT}/src/testvectors.json"
DIGEST = "a60f697f9fd94c3cd5e4501a40c4396d9a9ffc7cf0f8a1ddd87dedbb46a7abf0"
ALGORITHM = "id-MLDSA65-ECDSA-P256-SHA512"
HERE = pathlib.Path(__file__).resolve().parent
CACHE = HERE / "cache" / "composite-testvectors.json"
OUT = HERE / "generated" / "composite-mldsa65-p256.json"


def fetch():
    if not CACHE.exists():
        CACHE.parent.mkdir(exist_ok=True)
        with urllib.request.urlopen(URL, timeout=300) as reply:
            CACHE.write_bytes(reply.read())
    data = CACHE.read_bytes()
    if hashlib.sha256(data).hexdigest() != DIGEST:
        sys.exit("composite test vectors: unexpected SHA-256")
    return json.loads(data)


def main():
    vectors = fetch()
    test = next(t for t in vectors["tests"] if t["tcId"] == ALGORITHM)
    public_key = base64.b64decode(test["pk"])
    mldsa_key, point = public_key[:PUBLIC_KEY_BYTES], public_key[PUBLIC_KEY_BYTES:]
    if len(point) != 65 or point[0] != 4:
        sys.exit("composite test vectors: unexpected P-256 key")
    OUT.parent.mkdir(exist_ok=True)
    result = {
        "algorithm": ALGORITHM,
        "mldsa_key": expand_public_key_65(mldsa_key).hex(),
        "p256_key": point[1:].hex(),
        "message": base64.b64decode(vectors["m"]).hex(),
        "context": base64.b64decode(vectors["ctx"]).hex(),
        "signature": base64.b64decode(test["s"]).hex(),
        "signature_with_context": base64.b64decode(test["sWithContext"]).hex(),
    }
    OUT.write_text(json.dumps(result, indent=2) + "\n", newline="\n")
    print(OUT.relative_to(HERE))


if __name__ == "__main__":
    main()
