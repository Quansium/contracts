// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {Harness} from "./Harness.sol";

contract Sha512Test is Test {
    Harness private harness = new Harness();

    /// Examples of NIST for SHA-512, the empty message and a message whose padding needs a second block.
    function test_examples() public view {
        assertEq(
            harness.sha512(""),
            hex"cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assertEq(
            harness.sha512("abc"),
            hex"ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assertEq(
            harness.sha512(
                "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            ),
            hex"8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        );
    }

    /// One digest over the digests of the messages 0x00, 0x0001, ... of every length up to 300 bytes.
    /// The expected value comes from `hashlib` of Python, see `scripts/sha512_lengths.py`.
    function test_every_length_up_to_300_bytes() public view {
        bytes32 state;
        bytes memory message;
        for (uint256 length = 0; length <= 300; length++) {
            state = sha256(bytes.concat(state, harness.sha512(message)));
            // The value is meant to wrap around at 256.
            // forge-lint: disable-next-line(unsafe-typecast)
            message = bytes.concat(message, bytes1(uint8(length)));
        }
        assertEq(state, EXPECTED);
    }

    bytes32 private constant EXPECTED = 0xd4cdda8c8285979b43337f862fcb421acb29334488ce71282334087577342543;
}
