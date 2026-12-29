// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

/// Steps of ML-DSA-65 written from FIPS 204 in the simplest form, one coefficient at a time. The tests compare the
/// kernels with them. Polynomials are arrays of 256 coefficients from 0 to q - 1.
library Reference {
    uint256 internal constant Q = 8_380_417;
    uint256 internal constant GAMMA1 = 1 << 19;
    uint256 internal constant GAMMA2 = (Q - 1) / 32;
    uint256 internal constant BETA = 196;
    uint256 internal constant OMEGA = 55;

    function power(uint256 base, uint256 exponent) internal pure returns (uint256 result) {
        result = 1;
        for (; exponent != 0; exponent >>= 1) {
            if (exponent & 1 == 1) result = mulmod(result, base, Q);
            base = mulmod(base, base, Q);
        }
    }

    /// zetas[k] = 1753^BitRev8(k) mod q, Appendix B.
    function zetas() internal pure returns (uint256[256] memory table) {
        for (uint256 k = 0; k < 256; ++k) {
            uint256 reversed = 0;
            for (uint256 i = 0; i < 8; ++i) {
                reversed |= ((k >> i) & 1) << (7 - i);
            }
            table[k] = power(1753, reversed);
        }
    }

    /// Algorithm 41, in place.
    function ntt(uint256[256] memory w, uint256[256] memory table) internal pure {
        uint256 m = 0;
        for (uint256 length = 128; length >= 1; length /= 2) {
            for (uint256 start = 0; start < 256; start += 2 * length) {
                uint256 z = table[++m];
                for (uint256 j = start; j < start + length; ++j) {
                    uint256 t = mulmod(z, w[j + length], Q);
                    w[j + length] = addmod(w[j], Q - t, Q);
                    w[j] = addmod(w[j], t, Q);
                }
            }
        }
    }

    /// Algorithm 42, in place. It starts with the layer of the given length, which is 1 for the whole transform.
    function inverseNtt(uint256[256] memory w, uint256[256] memory table, uint256 first) internal pure {
        uint256 m = 256 / first;
        for (uint256 length = first; length < 256; length *= 2) {
            for (uint256 start = 0; start < 256; start += 2 * length) {
                uint256 z = Q - table[--m];
                for (uint256 j = start; j < start + length; ++j) {
                    uint256 t = w[j];
                    w[j] = addmod(t, w[j + length], Q);
                    w[j + length] = mulmod(z, addmod(t, Q - w[j + length], Q), Q);
                }
            }
        }
        for (uint256 j = 0; j < 256; ++j) {
            w[j] = mulmod(8_347_681, w[j], Q);
        }
    }

    /// Algorithm 40 with Algorithm 36.
    function useHint(bool hint, uint256 r) internal pure returns (uint256) {
        int256 r0 = int256(r % (2 * GAMMA2));
        if (r0 > int256(GAMMA2)) r0 -= int256(2 * GAMMA2);
        uint256 r1;
        if (int256(r) - r0 == int256(Q - 1)) {
            r0 -= 1;
        } else {
            r1 = uint256(int256(r) - r0) / (2 * GAMMA2);
        }
        if (!hint) return r1;
        return r0 > 0 ? (r1 + 1) % 16 : (r1 + 15) % 16;
    }

    /// Algorithm 21. The mask of a polynomial has bit j if its coefficient j has a hint.
    function hintBitUnpack(bytes memory y) internal pure returns (bool valid, uint256[6] memory masks) {
        uint256 index = 0;
        for (uint256 i = 0; i < 6; ++i) {
            uint256 end = uint8(y[OMEGA + i]);
            if (end < index || end > OMEGA) return (false, masks);
            uint256 first = index;
            while (index < end) {
                if (index > first && uint8(y[index - 1]) >= uint8(y[index])) return (false, masks);
                masks[i] |= 1 << uint8(y[index]);
                ++index;
            }
        }
        for (; index < OMEGA; ++index) {
            if (y[index] != 0) return (false, masks);
        }
        return (true, masks);
    }

    /// Algorithm 29 on a given output of SHAKE256. The coefficient -1 is q - 1.
    function sampleInBall(bytes memory stream) internal pure returns (bool complete, uint256[256] memory c) {
        uint256 position = 8;
        for (uint256 i = 256 - 49; i < 256; ++i) {
            uint256 j;
            do {
                if (position == stream.length) return (false, c);
                j = uint8(stream[position++]);
            } while (j > i);
            c[i] = c[j];
            uint256 k = i + 49 - 256;
            c[j] = (uint8(stream[k / 8]) >> (k % 8)) & 1 == 0 ? 1 : Q - 1;
        }
        complete = true;
    }

    /// Coefficient j of the packed polynomial, Algorithm 19 with 20 bits: gamma1 minus the encoded value.
    function encodedZ(bytes memory z, uint256 start, uint256 j) internal pure returns (uint256 value) {
        uint256 position = start * 8 + 20 * j;
        for (uint256 i = 0; i < 20; ++i) {
            value |= ((uint256(uint8(z[(position + i) / 8])) >> ((position + i) % 8)) & 1) << i;
        }
    }
}
