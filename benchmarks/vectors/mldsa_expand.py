"""Expand an ML-DSA-65 public key into the form read by the ETHDILITHIUM verifier.

The verifier takes the matrix A and t1 * 2^d in the NTT domain instead of the
1952 byte public key, followed by tr. The layout follows `publicKeyToBlob65` in
ETHDILITHIUM at the pinned commit.
"""

import hashlib

Q = 8380417
N = 256
D = 13
K = 6
L = 5
ZETAS = [pow(1753, int(f"{k:08b}"[::-1], 2), Q) for k in range(N)]
PUBLIC_KEY_BYTES = 32 + K * 320
EXPANDED_KEY_BYTES = (K * L + K) * 33 * 32 + 96


def ntt(coefficients):
    """FIPS 204, Algorithm 41."""
    w = [c % Q for c in coefficients]
    m = 0
    length = 128
    while length >= 1:
        for start in range(0, N, 2 * length):
            m += 1
            zeta = ZETAS[m]
            for j in range(start, start + length):
                t = zeta * w[j + length] % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
        length //= 2
    return w


def rej_ntt_poly(seed):
    """FIPS 204, Algorithm 30."""
    size = 840
    while True:
        stream = hashlib.shake_128(seed).digest(size)
        coefficients = []
        for k in range(0, len(stream) - 2, 3):
            t = (stream[k] | stream[k + 1] << 8 | stream[k + 2] << 16) & 0x7FFFFF
            if t < Q:
                coefficients.append(t)
                if len(coefficients) == N:
                    return coefficients
        size *= 2


def unpack_t1(data):
    value = int.from_bytes(data, "little")
    return [(value >> (10 * i)) & 0x3FF for i in range(N)]


def pack(coefficients):
    words = b""
    for w in range(32):
        value = 0
        for s in range(8):
            value |= coefficients[8 * w + s] << (32 * s)
        words += value.to_bytes(32, "big")
    return words


def expand_public_key_65(public_key):
    if len(public_key) != PUBLIC_KEY_BYTES:
        raise ValueError("ML-DSA-65 public key must have 1952 bytes")
    rho = public_key[:32]
    matrix = [rej_ntt_poly(rho + bytes([j, i])) for i in range(K) for j in range(L)]
    t1 = [
        ntt([c << D for c in unpack_t1(public_key[32 + 320 * i : 32 + 320 * (i + 1)])])
        for i in range(K)
    ]
    length = (32).to_bytes(32, "big")
    body = b"".join(length + pack(poly) for poly in matrix + t1)
    tr = hashlib.shake_256(public_key).digest(64)
    expanded = body + (64).to_bytes(32, "big") + tr
    assert len(expanded) == EXPANDED_KEY_BYTES
    return expanded
