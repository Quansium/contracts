// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.39;

import {MlDsa65Verifier} from "../../src/mldsa/MlDsa65Verifier.sol";
import {Shake256} from "../../src/mldsa/Shake256.sol";
import {Harness} from "../Harness.sol";
import {Vectors} from "../Vectors.sol";
import {Reference} from "./Reference.sol";

/// Opens SampleInBall for tests with a stream that is too short.
contract Sampler is MlDsa65Verifier {
    function draw(bytes memory stream) external pure returns (bool complete, uint8[256] memory result) {
        uint256 codes;
        (complete, codes) = _drawCoefficients(stream);
        for (uint256 i = 0; i < 256; ++i) {
            uint256 value;
            assembly ("memory-safe") {
                value := byte(0, mload(add(codes, i)))
            }
            // forge-lint: disable-next-line(unsafe-typecast)
            result[i] = uint8(value);
        }
    }
}

contract MlDsa65VerifierTest is Vectors {
    struct Case {
        bool valid;
        bytes key;
        bytes message;
        bytes context;
        bytes signature;
    }

    MlDsa65Verifier private verifier;

    function setUp() public {
        verifier = new MlDsa65Verifier();
    }

    function read(string memory group, uint256 index) private view returns (Case memory) {
        string memory json = load(group, index);
        return Case({
            valid: vm.parseJsonBool(json, ".valid"),
            key: hexValue(json, ".key"),
            message: hexValue(json, ".message"),
            context: hexValue(json, ".context"),
            signature: hexValue(json, ".signature")
        });
    }

    function firstValid() private view returns (Case memory test) {
        for (uint256 i = 0; !test.valid; ++i) {
            test = read("acvp", i);
        }
    }

    function check(Case memory test) private view returns (bool) {
        return verifier.verify(test.key, test.message, test.signature, test.context);
    }

    function test_acvp() public view {
        uint256 valid = 0;
        assertEq(count("acvp"), 15);
        for (uint256 i = 0; i < 15; ++i) {
            Case memory test = read("acvp", i);
            assertEq(check(test), test.valid);
            if (test.valid) ++valid;
        }
        assertEq(valid, 3);
    }

    function test_the_example_of_rfc_10073() public view {
        assertEq(count("rfc10073"), 2);
        assertTrue(check(read("rfc10073", 0)));
        assertTrue(check(read("rfc10073", 1)));
    }

    /// The hybrid signatures of Core, with both components checked.
    function test_signatures_of_core() public {
        vm.setEvmVersion("osaka");
        Harness harness = new Harness();
        uint256 number = count("signatures-signatures");
        for (uint256 i = 0; i < number; ++i) {
            string memory json = load("signatures-signatures", i);
            bytes memory field = hexValue(json, ".signatureField");
            bytes memory representative = hexValue(json, ".representative");
            bytes32 commitment = word(json, ".commitment");
            assertTrue(harness.isValid(field, commitment, representative, verifier));
        }
    }

    function test_malformed_input_is_not_valid() public view {
        Case memory test = firstValid();
        assertTrue(check(test));
        assertFalse(verifier.verify("", test.message, test.signature, test.context));
        assertFalse(verifier.verify(bytes.concat(test.key, hex"00"), test.message, test.signature, test.context));
        assertFalse(verifier.verify(test.key, test.message, "", test.context));
        assertFalse(verifier.verify(test.key, test.message, bytes.concat(test.signature, hex"00"), test.context));
        assertFalse(verifier.verify(test.key, test.message, test.signature, new bytes(256)));
        // The length words of the polynomials and of tr.
        for (uint256 i = 0; i <= 36; ++i) {
            test.key[1056 * i + 31] ^= 0x01;
            assertFalse(check(test));
            test.key[1056 * i + 31] ^= 0x01;
        }
        assertTrue(check(test));
    }

    /// forge-config: default.fuzz.runs = 200
    function testFuzz_a_changed_bit_is_not_valid(uint256 part, uint256 position, uint8 bit) public view {
        Case memory test = firstValid();
        bytes memory target = [test.key, test.message, test.signature, test.context][part % 4];
        position %= target.length;
        target[position] ^= bytes1(uint8(1) << (bit % 8));
        assertFalse(check(test));
    }

    /// The context and the message are separate, so bytes cannot move from one to the other.
    function test_the_border_of_the_context_is_signed() public view {
        Case memory test = firstValid();
        bytes memory longer = bytes.concat(test.context, test.message[0]);
        bytes memory rest = new bytes(test.message.length - 1);
        for (uint256 i = 0; i < rest.length; ++i) {
            rest[i] = test.message[i + 1];
        }
        assertFalse(verifier.verify(test.key, rest, test.signature, longer));
    }

    function test_the_verifier_reverts_without_enough_gas() public view {
        Case memory test = firstValid();
        bytes memory data = abi.encodeCall(verifier.verify, (test.key, test.message, test.signature, test.context));
        for (uint256 limit = 50_000; limit < 1_000_000; limit += 50_000) {
            (bool success,) = address(verifier).staticcall{gas: limit}(data);
            assertFalse(success);
        }
    }

    function test_a_short_stream_is_not_complete() public {
        Sampler sampler = new Sampler();
        // The byte 0xff is larger than every index except the last one, so nothing is accepted.
        bytes memory stream = new bytes(136);
        for (uint256 i = 0; i < 136; ++i) {
            stream[i] = 0xff;
        }
        (bool complete,) = sampler.draw(stream);
        assertFalse(complete);
        // 48 accepted bytes are one too few. The last byte of the stream completes the polynomial.
        for (uint256 i = 0; i < 47; ++i) {
            stream[8 + i] = 0x00;
        }
        (complete,) = sampler.draw(stream);
        assertFalse(complete);
        stream[134] = 0x00;
        stream[135] = 0xfe;
        uint8[256] memory codes;
        (complete, codes) = sampler.draw(stream);
        assertTrue(complete);
        // Each draw of 0 moves the coefficient 0 to the index and sets it to -1 again. The last draw does this with 254.
        for (uint256 i = 0; i < 256; ++i) {
            assertEq(codes[i], i == 0 || i >= 208 ? 2 : 0);
        }
        // Without the last byte the same stream is not complete.
        assembly ("memory-safe") {
            mstore(stream, 135)
        }
        (complete,) = sampler.draw(stream);
        assertFalse(complete);
    }

    function testFuzz_the_challenge_is_drawn(uint256 seed) public {
        Sampler sampler = new Sampler();
        bytes memory stream = new bytes(136);
        for (uint256 i = 0; i < 136; ++i) {
            stream[i] = keccak256(abi.encode(seed, i))[0];
            // Half of the streams have mostly large bytes, so that they often draw the index itself or are too short.
            if (seed % 2 == 1 && i % 4 != 0) stream[i] |= 0xf0;
        }
        (bool complete, uint8[256] memory codes) = sampler.draw(stream);
        (bool expected, uint256[256] memory c) = Reference.sampleInBall(stream);
        assertEq(complete, expected);
        for (uint256 i = 0; complete && i < 256; ++i) {
            assertEq(codes[i], c[i] == Reference.Q - 1 ? 2 : c[i]);
        }
    }

    /// Input that is malformed is not hashed.
    function test_malformed_input_is_rejected_first() public {
        Case memory test = firstValid();
        vm.expectCall(verifier.shake256(), "", 0);
        assertFalse(verifier.verify(test.key, test.message, test.signature, new bytes(256)));
        assertFalse(verifier.verify(test.key, test.message, new bytes(3308), test.context));
        assertFalse(verifier.verify(new bytes(38_112), test.message, test.signature, test.context));
    }

    function test_a_failed_hash_reverts() public {
        Case memory test = firstValid();
        vm.mockCallRevert(verifier.shake256(), bytes(""), bytes(""));
        vm.expectRevert(MlDsa65Verifier.Shake256Failed.selector);
        check(test);
        vm.clearMockedCalls();
        // A call to an address without code succeeds and returns nothing.
        vm.etch(verifier.shake256(), "");
        vm.expectRevert(MlDsa65Verifier.Shake256Failed.selector);
        check(test);
    }

    function test_the_code_fits_the_limits() public view {
        assertLe(address(verifier).code.length, 24_576);
        assertEq(verifier.shake256().codehash, keccak256(type(Shake256).runtimeCode));
    }
}
