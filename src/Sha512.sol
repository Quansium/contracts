// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

/// SHA-512 as defined in FIPS 180-4.
library Sha512 {
    bytes private constant K = hex"428a2f98d728ae227137449123ef65cdb5c0fbcfec4d3b2fe9b5dba58189dbbc"
        hex"3956c25bf348b53859f111f1b605d019923f82a4af194f9bab1c5ed5da6d8118"
        hex"d807aa98a303024212835b0145706fbe243185be4ee4b28c550c7dc3d5ffb4e2"
        hex"72be5d74f27b896f80deb1fe3b1696b19bdc06a725c71235c19bf174cf692694"
        hex"e49b69c19ef14ad2efbe4786384f25e30fc19dc68b8cd5b5240ca1cc77ac9c65"
        hex"2de92c6f592b02754a7484aa6ea6e4835cb0a9dcbd41fbd476f988da831153b5"
        hex"983e5152ee66dfaba831c66d2db43210b00327c898fb213fbf597fc7beef0ee4"
        hex"c6e00bf33da88fc2d5a79147930aa72506ca6351e003826f142929670a0e6e70"
        hex"27b70a8546d22ffc2e1b21385c26c9264d2c6dfc5ac42aed53380d139d95b3df"
        hex"650a73548baf63de766a0abb3c77b2a881c2c92e47edaee692722c851482353b"
        hex"a2bfe8a14cf10364a81a664bbc423001c24b8b70d0f89791c76c51a30654be30"
        hex"d192e819d6ef5218d69906245565a910f40e35855771202a106aa07032bbd1b8"
        hex"19a4c116b8d2d0c81e376c085141ab532748774cdf8eeb9934b0bcb5e19b48a8"
        hex"391c0cb3c5c95a634ed8aa4ae3418acb5b9cca4f7763e373682e6ff3d6b2b8a3"
        hex"748f82ee5defb2fc78a5636f43172f6084c87814a1f0ab728cc702081a6439ec"
        hex"90befffa23631e28a4506cebde82bde9bef9a3f7b2c67915c67178f2e372532b"
        hex"ca273eceea26619cd186b8c721c0c207eada7dd6cde0eb1ef57d4f7fee6ed178"
        hex"06f067aa72176fba0a637dc5a2c898a6113f9804bef90dae1b710b35131c471b"
        hex"28db77f523047d8432caab7b40c724933c9ebe0a15c9bebc431d67c49c100d4c"
        hex"4cc5d4becb3e42b6597f299cfc657e2a5fcb6fab3ad6faec6c44198c4a475817";

    uint256 private constant MASK = 0xffffffffffffffff;

    function hash(bytes memory message) internal pure returns (bytes memory digest) {
        bytes memory padded = pad(message);
        bytes memory k = K;
        uint256[8] memory state = initialState();
        uint256[80] memory w;
        for (uint256 offset = 0; offset < padded.length; offset += 128) {
            schedule(padded, offset, w);
            compress(state, w, k);
        }
        digest = new bytes(64);
        assembly ("memory-safe") {
            let out := add(digest, 32)
            for { let i := 0 } lt(i, 8) { i := add(i, 1) } {
                mstore(add(out, shl(3, i)), shl(192, mload(add(state, shl(5, i)))))
            }
        }
    }

    /// Round constants, 8 bytes each.
    function roundConstants() internal pure returns (bytes memory) {
        return K;
    }

    function initialState() internal pure returns (uint256[8] memory) {
        return [
            uint256(0x6a09e667f3bcc908),
            0xbb67ae8584caa73b,
            0x3c6ef372fe94f82b,
            0xa54ff53a5f1d36f1,
            0x510e527fade682d1,
            0x9b05688c2b3e6c1f,
            0x1f83d9abfb41bd6b,
            0x5be0cd19137e2179
        ];
    }

    function pad(bytes memory message) private pure returns (bytes memory) {
        uint256 length = message.length;
        uint256 zeros = (239 - (length % 128)) % 128;
        // The bit length of any message in memory fits into 128 bits.
        // forge-lint: disable-next-line(unsafe-typecast,encode-packed-collision)
        return abi.encodePacked(message, bytes1(0x80), new bytes(zeros), uint128(length * 8));
    }

    /// Expands one block into 80 words. A rotation of a 64 bit word x is taken
    /// from x | x << 64, and bits above 64 are cleared once per word.
    function schedule(bytes memory padded, uint256 offset, uint256[80] memory w) internal pure {
        assembly ("memory-safe") {
            let chunk := add(add(padded, 32), offset)
            for { let t := 0 } lt(t, 16) { t := add(t, 1) } {
                mstore(add(w, shl(5, t)), shr(192, mload(add(chunk, shl(3, t)))))
            }
            for { let t := 16 } lt(t, 80) { t := add(t, 1) } {
                let x := mload(add(w, shl(5, sub(t, 15))))
                let xx := or(x, shl(64, x))
                let y := mload(add(w, shl(5, sub(t, 2))))
                let yy := or(y, shl(64, y))
                let s0 := xor(xor(shr(1, xx), shr(8, xx)), shr(7, x))
                let s1 := xor(xor(shr(19, yy), shr(61, yy)), shr(6, y))
                let sum := add(add(mload(add(w, shl(5, sub(t, 16)))), s0), add(mload(add(w, shl(5, sub(t, 7)))), s1))
                mstore(add(w, shl(5, t)), and(sum, MASK))
            }
        }
    }

    /// Processes the block that `schedule` expanded.
    function compress(uint256[8] memory state, uint256[80] memory w, bytes memory k) internal pure {
        assembly ("memory-safe") {
            let a := mload(state)
            let b := mload(add(state, 0x20))
            let c := mload(add(state, 0x40))
            let d := mload(add(state, 0x60))
            let e := mload(add(state, 0x80))
            let f := mload(add(state, 0xa0))
            let g := mload(add(state, 0xc0))
            let h := mload(add(state, 0xe0))
            let constants := add(k, 32)
            for { let t := 0 } lt(t, 80) { t := add(t, 1) } {
                let ee := or(e, shl(64, e))
                let t1 :=
                    add(
                        add(h, xor(xor(shr(14, ee), shr(18, ee)), shr(41, ee))),
                        add(
                            xor(and(e, f), and(not(e), g)),
                            add(shr(192, mload(add(constants, shl(3, t)))), mload(add(w, shl(5, t))))
                        )
                    )
                let aa := or(a, shl(64, a))
                let t2 := add(xor(xor(shr(28, aa), shr(34, aa)), shr(39, aa)), or(and(a, or(b, c)), and(b, c)))
                h := g
                g := f
                f := e
                e := and(add(d, t1), MASK)
                d := c
                c := b
                b := a
                a := and(add(t1, t2), MASK)
            }
            mstore(state, and(add(mload(state), a), MASK))
            mstore(add(state, 0x20), and(add(mload(add(state, 0x20)), b), MASK))
            mstore(add(state, 0x40), and(add(mload(add(state, 0x40)), c), MASK))
            mstore(add(state, 0x60), and(add(mload(add(state, 0x60)), d), MASK))
            mstore(add(state, 0x80), and(add(mload(add(state, 0x80)), e), MASK))
            mstore(add(state, 0xa0), and(add(mload(add(state, 0xa0)), f), MASK))
            mstore(add(state, 0xc0), and(add(mload(add(state, 0xc0)), g), MASK))
            mstore(add(state, 0xe0), and(add(mload(add(state, 0xe0)), h), MASK))
        }
    }
}
