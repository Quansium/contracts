// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {Test} from "forge-std/Test.sol";
import {
    _packBallCodes,
    _parseHintBytes65,
    _unpackZPackedLazyCalldata65,
    checkPubKeyCalldata65,
    dilithiumCore2Calldata65,
    useHintPacked65
} from "../../src/mldsa/MlDsa65Kernels.sol";
import {_tablesMont, nttFwMontPackedFusedTbSplit, nttInvMontPackedTailTb} from "../../src/mldsa/NttKernels.sol";
import {Reference} from "./Reference.sol";

/// Compares the kernels with the simple reference on random and on extreme values.
contract KernelsTest is Test {
    uint256 private constant Q = Reference.Q;

    // Entry points for the kernels that read from the calldata.

    function unpackZ(bytes calldata z) external pure returns (uint256[][] memory, bool) {
        return _unpackZPackedLazyCalldata65(z);
    }

    function core2(bytes calldata key, uint256[][] memory z, uint256[] memory c, uint256[6] memory hints)
        external
        pure
        returns (bytes memory)
    {
        require(checkPubKeyCalldata65(key), "malformed key");
        return dilithiumCore2Calldata65(key, z, c, hints);
    }

    /// A value below the limit. Every second seed returns mostly the values at the ends of the range.
    function sample(uint256 seed, uint256 index, uint256 limit) private pure returns (uint256) {
        uint256 random = uint256(keccak256(abi.encode(seed, index)));
        if (seed % 2 == 0) return random % limit;
        uint256 choice = random % 8;
        random >>= 8;
        if (choice < 3) return limit - 1;
        if (choice < 5) return 0;
        if (choice == 5) return limit / 2;
        if (choice == 6) return 1;
        return random % limit;
    }

    function coefficient(uint256[] memory packed, uint256 j) private pure returns (uint256) {
        return (packed[j / 4] >> (64 * (j % 4))) & type(uint64).max;
    }

    function pack(uint256[256] memory w) private pure returns (uint256[] memory packed) {
        packed = new uint256[](64);
        for (uint256 j = 0; j < 256; ++j) {
            packed[j / 4] |= w[j] << (64 * (j % 4));
        }
    }

    /// The polynomial as it is encoded in the expanded key.
    function encode(uint256[256] memory w) private pure returns (bytes memory) {
        uint256[32] memory words;
        for (uint256 j = 0; j < 256; ++j) {
            words[j / 8] |= w[j] << (32 * (j % 8));
        }
        return abi.encodePacked(uint256(32), words);
    }

    // The response z.

    /// forge-config: default.fuzz.runs = 32
    function testFuzz_z_is_decoded(uint256 seed) public view {
        bytes memory z = new bytes(3200);
        for (uint256 i = 0; i < 640; ++i) {
            // Two coefficients of 20 bits in five bytes, inside the accepted range.
            uint256 low = 197 + sample(seed, 2 * i, 1_048_183);
            uint256 pair = low | ((197 + sample(seed, 2 * i + 1, 1_048_183)) << 20);
            for (uint256 k = 0; k < 5; ++k) {
                // forge-lint: disable-next-line(unsafe-typecast)
                z[5 * i + k] = bytes1(uint8(pair >> (8 * k)));
            }
        }
        (uint256[][] memory packed, bool inRange) = this.unpackZ(z);
        assertTrue(inRange);
        assertEq(packed.length, 5);
        for (uint256 i = 0; i < 5; ++i) {
            for (uint256 j = 0; j < 256; ++j) {
                uint256 value = coefficient(packed[i], j);
                assertLt(value, 2 * Q);
                assertEq(value, Q + Reference.GAMMA1 - Reference.encodedZ(z, 640 * i, j));
            }
        }
    }

    /// The norm of z must be below gamma1 - beta. One coefficient at the limits decides, at every position of a word.
    function test_the_norm_of_z_is_checked() public view {
        uint256 bound = Reference.GAMMA1 - Reference.BETA;
        uint256[6] memory encoded = [
            Reference.GAMMA1 - bound,
            Reference.GAMMA1 - bound + 1,
            Reference.GAMMA1 + bound - 1,
            Reference.GAMMA1 + bound,
            0,
            2 * Reference.GAMMA1 - 1
        ];
        uint256[4] memory starts = [uint256(0), 248, 632, 1272];
        for (uint256 k = 0; k < 6; ++k) {
            for (uint256 n = 0; n < 32; ++n) {
                uint256 position = starts[n / 8] + n % 8;
                bytes memory z = new bytes(3200);
                for (uint256 j = 0; j < 1280; ++j) {
                    uint256 value = j == position ? encoded[k] : Reference.GAMMA1;
                    for (uint256 i = 0; i < 3; ++i) {
                        uint256 bits = (value << (4 * (j % 2))) >> (8 * i);
                        // forge-lint: disable-next-line(unsafe-typecast)
                        z[5 * (j / 2) + 2 * (j % 2) + i] |= bytes1(uint8(bits));
                    }
                }
                assertEq(Reference.encodedZ(z, 0, position), encoded[k]);
                (, bool inRange) = this.unpackZ(z);
                assertEq(inRange, k == 1 || k == 2);
            }
        }
    }

    // The hints.

    function checkHints(bytes memory y) private pure returns (bool valid) {
        uint256[6] memory masks;
        uint256[6] memory expected;
        (valid,, masks) = _parseHintBytes65(y);
        bool expectedValid;
        (expectedValid, expected) = Reference.hintBitUnpack(y);
        assertEq(valid, expectedValid);
        if (valid) assertEq(keccak256(abi.encode(masks)), keccak256(abi.encode(expected)));
    }

    /// Valid encodings, and the same encodings with one changed byte.
    function testFuzz_hints_are_decoded(uint256 seed, uint256 position, uint8 value) public pure {
        bytes memory y = new bytes(61);
        uint256 index = 0;
        for (uint256 i = 0; i < 6; ++i) {
            uint256 next = sample(seed, i, 40);
            for (uint256 n = sample(seed, 6 + i, 14); n != 0 && index < 55 && next < 256; --n) {
                // forge-lint: disable-next-line(unsafe-typecast)
                y[index++] = bytes1(uint8(next));
                next += 1 + sample(seed, 100 + index, 30);
            }
            // forge-lint: disable-next-line(unsafe-typecast)
            y[55 + i] = bytes1(uint8(index));
        }
        assertTrue(checkHints(y));
        y[position % 61] = bytes1(value);
        checkHints(y);
    }

    /// Every value of every count, on indices that also increase from one polynomial to the next. A decoder that skips a
    /// check of the counts would accept some of these encodings.
    function test_the_counts_of_the_hints_are_checked() public pure {
        uint8[6][4] memory counts =
            [[55, 55, 55, 55, 55, 55], [10, 20, 30, 40, 50, 55], [0, 0, 0, 0, 0, 55], [0, 0, 0, 0, 0, 0]];
        for (uint256 k = 0; k < 4; ++k) {
            bytes memory y = new bytes(61);
            for (uint256 j = 0; j < counts[k][5]; ++j) {
                // forge-lint: disable-next-line(unsafe-typecast)
                y[j] = bytes1(uint8(j));
            }
            for (uint256 i = 0; i < 6; ++i) {
                y[55 + i] = bytes1(counts[k][i]);
            }
            assertTrue(checkHints(y));
            for (uint256 i = 0; i < 6; ++i) {
                for (uint256 value = 0; value < 256; ++value) {
                    // forge-lint: disable-next-line(unsafe-typecast)
                    y[55 + i] = bytes1(uint8(value));
                    checkHints(y);
                }
                y[55 + i] = bytes1(counts[k][i]);
            }
        }
    }

    function testFuzz_random_hints(bytes32 a, bytes32 b) public pure {
        checkHints(bytes.concat(a, bytes29(b)));
    }

    /// forge-config: default.fuzz.runs = 32
    function testFuzz_hints_are_used(uint256 seed, uint256[6] memory hints) public pure {
        uint256[][] memory w = new uint256[][](6);
        bytes memory expected = new bytes(768);
        for (uint256 i = 0; i < 6; ++i) {
            uint256[256] memory polynomial;
            for (uint256 j = 0; j < 256; ++j) {
                uint256 value = sample(seed, 256 * i + j, Q);
                if (seed % 4 == 1) {
                    // Values next to the borders of the decomposition.
                    uint256 border = sample(seed - 1, 256 * i + j, 33) * Reference.GAMMA2;
                    value = addmod(border, Q - 2 + sample(seed - 1, 2000 + j, 5), Q);
                }
                polynomial[j] = value;
                uint256 high = Reference.useHint((hints[i] >> j) & 1 == 1, value);
                // forge-lint: disable-next-line(unsafe-typecast)
                expected[128 * i + j / 2] |= bytes1(uint8(high << (4 * (j % 2))));
            }
            w[i] = pack(polynomial);
        }
        assertEq(useHintPacked65(hints, w), expected);
    }

    // The challenge.

    function testFuzz_the_challenge_is_packed(uint256 seed) public pure {
        bytes memory codes = new bytes(256 + 32);
        uint256[256] memory expected;
        for (uint256 j = 0; j < 256; ++j) {
            uint256 code = sample(seed & ~uint256(1), j, 3);
            // forge-lint: disable-next-line(unsafe-typecast)
            codes[j] = bytes1(uint8(code));
            expected[j] = code == 2 ? Q - 1 : code;
        }
        uint256 pointer;
        assembly ("memory-safe") {
            pointer := add(codes, 32)
        }
        uint256[] memory packed = new uint256[](64);
        _packBallCodes(pointer, packed);
        assertEq(packed, pack(expected));
    }

    // The transforms. An error of one in a coefficient seldom changes the commitment, so they are also compared alone.

    /// forge-config: default.fuzz.runs = 64
    function testFuzz_the_forward_transform(uint256 seed, bool largest) public pure {
        uint256[256] memory w;
        for (uint256 j = 0; j < 256; ++j) {
            w[j] = largest ? 2 * Q - 1 : sample(seed, j, 2 * Q);
        }
        checkForward(w);
    }

    /// A Montgomery product can be slightly larger than q. Of all values below 2q, 101 give such a product in the first
    /// layer, too few for random tests. Subtracted from zero, they need the offset of 2q in front of a multiplication.
    function test_the_forward_transform_on_products_above_q() public pure {
        uint24[4] memory rare = [5_365_715, 10_731_430, 16_097_145, 1_100_281];
        for (uint256 i = 0; i < 4; ++i) {
            uint256 product = uint256(rare[i]) * 25_847;
            uint256 reduced = (product + ((product * 4_236_238_847) % 2 ** 32) * Q) >> 32;
            assertGt(reduced, Q);
            uint256[256] memory w;
            for (uint256 j = 128; j < 256; ++j) {
                w[j] = rare[i];
            }
            checkForward(w);
        }
    }

    function checkForward(uint256[256] memory w) private pure {
        uint256[256] memory table = Reference.zetas();
        uint256[] memory packed = pack(w);
        uint256[] memory split = new uint256[](128);
        (uint256 forward,) = _tablesMont();
        uint256 target;
        assembly ("memory-safe") {
            target := add(split, 32)
        }
        nttFwMontPackedFusedTbSplit(packed, forward, target);
        for (uint256 j = 0; j < 256; ++j) {
            w[j] %= Q;
        }
        Reference.ntt(w, table);
        // Word 2m has the coefficients 4m and 4m + 2 at the bits 0 and 64, word 2m + 1 the other two at 32 and 96.
        for (uint256 m = 0; m < 64; ++m) {
            for (uint256 i = 0; i < 4; ++i) {
                uint256 value = (split[2 * m + i % 2] >> (32 * i)) & type(uint32).max;
                assertLt(value, 17 * Q);
                assertEq(value % Q, w[4 * m + i]);
            }
            assertEq(split[2 * m] >> 96, 0);
            assertEq(split[2 * m + 1] >> 128, 0);
        }
    }

    /// The layers from length 4 on. The two layers before them are part of the matrix kernel.
    /// forge-config: default.fuzz.runs = 64
    function testFuzz_the_inverse_transform(uint256 seed, uint256 choice) public pure {
        uint256[256] memory table = Reference.zetas();
        uint256[256] memory w;
        for (uint256 j = 0; j < 256; ++j) {
            // Either all values, or those of one half of the last layers, are the largest ones.
            if (choice % 4 == 0) w[j] = Q - 1;
            else if (choice % 4 == 1) w[j] = j < 128 ? 0 : Q - 1;
            else if (choice % 4 == 2) w[j] = j % 128 < 64 ? 0 : Q - 1;
            else w[j] = sample(seed, j, Q);
        }
        uint256[] memory packed = pack(w);
        (, uint256 inverse) = _tablesMont();
        nttInvMontPackedTailTb(packed, inverse);
        Reference.inverseNtt(w, table, 4);
        assertEq(packed, pack(w));
    }

    // The matrix, the transforms and the hints together: w1Encode(UseHint(h, NTT^-1(A * NTT(z) - NTT(c) * t1))).

    /// forge-config: default.fuzz.runs = 24
    function testFuzz_the_commitment_is_computed(uint256 seed, uint256[6] memory hints) public view {
        uint256[256] memory table = Reference.zetas();
        uint256[][] memory z = new uint256[][](5);
        uint256[256][6] memory transformed;
        for (uint256 i = 0; i < 5; ++i) {
            uint256[256] memory lazyZ;
            for (uint256 j = 0; j < 256; ++j) {
                // The decoder returns values from 1 to 2q - 1.
                lazyZ[j] = 1 + sample(seed, 256 * i + j, 2 * Q - 1);
                transformed[i][j] = lazyZ[j] % Q;
            }
            z[i] = pack(lazyZ);
            Reference.ntt(transformed[i], table);
        }
        for (uint256 j = 0; j < 256; ++j) {
            transformed[5][j] = sample(seed, 1280 + j, Q);
        }
        uint256[] memory c = pack(transformed[5]);
        Reference.ntt(transformed[5], table);

        uint256[256][6] memory w;
        bytes[36] memory parts;
        for (uint256 n = 0; n < 36; ++n) {
            uint256[256] memory polynomial;
            (uint256 row, uint256 column) = n < 30 ? (n / 5, n % 5) : (n - 30, 5);
            for (uint256 j = 0; j < 256; ++j) {
                uint256 value = sample(seed, 10_000 + 256 * n + j, Q);
                polynomial[j] = value;
                if (column == 5) value = (Q - value) % Q;
                w[row][j] = addmod(w[row][j], mulmod(value, transformed[column][j], Q), Q);
            }
            parts[n] = encode(polynomial);
        }
        bytes memory key;
        for (uint256 n = 0; n < 36; n += 6) {
            key = bytes.concat(key, parts[n], parts[n + 1], parts[n + 2], parts[n + 3], parts[n + 4], parts[n + 5]);
        }
        key = bytes.concat(key, bytes32(uint256(64)), new bytes(64));

        bytes memory expected = new bytes(768);
        for (uint256 i = 0; i < 6; ++i) {
            Reference.inverseNtt(w[i], table, 1);
            for (uint256 j = 0; j < 256; ++j) {
                uint256 high = Reference.useHint((hints[i] >> j) & 1 == 1, w[i][j]);
                // forge-lint: disable-next-line(unsafe-typecast)
                expected[128 * i + j / 2] |= bytes1(uint8(high << (4 * (j % 2))));
            }
        }
        assertEq(this.core2(key, z, c, hints), expected);
    }
}
