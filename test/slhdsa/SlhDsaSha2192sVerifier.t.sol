// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {SlhDsaSha2192sVerifier} from "../../src/slhdsa/SlhDsaSha2192sVerifier.sol";
import {Vectors} from "../Vectors.sol";

contract SlhDsaSha2192sVerifierTest is Vectors {
    struct Case {
        bool valid;
        bytes key;
        bytes message;
        bytes context;
        bytes signature;
    }

    uint256 private constant SIGNATURE_BYTES = 16_224;

    SlhDsaSha2192sVerifier private verifier;

    function setUp() public {
        verifier = new SlhDsaSha2192sVerifier();
    }

    function read(uint256 index) private view returns (Case memory) {
        string memory json = load("slhdsa", index);
        return Case({
            valid: vm.parseJsonBool(json, ".valid"),
            key: hexValue(json, ".key"),
            message: hexValue(json, ".message"),
            context: hexValue(json, ".context"),
            signature: hexValue(json, ".signature")
        });
    }

    /// Recovery request of Core, encoded here from its content.
    function recovery(string memory group, uint256 index) private view returns (Case memory) {
        string memory json = load(group, index);
        // The counter is a decimal number in a string, as the chain ID.
        uint64 counter = uint64(vm.parseUint(text(json, ".counter")));
        return Case({
            valid: true,
            key: hexValue(json, ".recoveryPublicKey"),
            message: abi.encodePacked(counter, word(json, ".newCommitment")),
            context: abi.encodePacked("QUANSIUM-REC-1", uint64(chainId(json)), addressValue(json, ".account")),
            signature: hexValue(json, ".signature")
        });
    }

    function check(Case memory test) private view returns (bool) {
        return verifier.verify(test.key, test.message, test.signature, test.context);
    }

    function test_acvp() public view {
        uint256 valid = 0;
        assertEq(count("slhdsa"), 14);
        for (uint256 i = 0; i < 14; ++i) {
            Case memory test = read(i);
            assertEq(check(test), test.valid);
            if (test.valid) ++valid;
        }
        assertEq(valid, 2);
    }

    function test_recovery_requests_of_core() public view {
        assertEq(count("recovery-signatures"), 2);
        for (uint256 i = 0; i < 2; ++i) {
            Case memory test = recovery("recovery-signatures", i);
            string memory json = load("recovery-signatures", i);
            assertEq(test.message, hexValue(json, ".message"));
            assertEq(test.context, hexValue(json, ".context"));
            assertTrue(check(test));
        }
        assertGt(count("recovery-invalidSignatures"), 0);
        for (uint256 i = 0; i < count("recovery-invalidSignatures"); ++i) {
            assertFalse(check(recovery("recovery-invalidSignatures", i)));
        }
    }

    /// Every node of the signature matters: one changed bit in any of them is enough.
    function test_a_changed_node_is_rejected() public view {
        Case memory test = recovery("recovery-signatures", 0);
        // The step is coprime to 24, so the changed byte has every position in a node.
        for (uint256 i = 7; i < SIGNATURE_BYTES; i += 24 * 7 + 1) {
            test.signature[i] ^= 0x10;
            assertFalse(check(test));
            test.signature[i] ^= 0x10;
        }
        assertTrue(check(test));
    }

    /// forge-config: default.fuzz.runs = 64
    function testFuzz_a_changed_bit_is_rejected(uint256 position, uint8 bit) public view {
        Case memory test = recovery("recovery-signatures", 1);
        test.signature[position % SIGNATURE_BYTES] ^= bytes1(uint8(1) << (bit % 8));
        assertFalse(check(test));
    }

    function test_changed_keys_and_messages_are_rejected() public view {
        Case memory test = recovery("recovery-signatures", 0);
        for (uint256 i = 0; i < 48; i += 5) {
            test.key[i] ^= 0x01;
            assertFalse(check(test));
            test.key[i] ^= 0x01;
        }
        test.message[39] ^= 0x01;
        assertFalse(check(test));
        test.message[39] ^= 0x01;
        test.context[41] ^= 0x01;
        assertFalse(check(test));
        test.context[41] ^= 0x01;
        // The last byte of the context moves to the message.
        bytes memory message = test.message;
        test.message = abi.encodePacked(test.context[41], message);
        bytes memory context = new bytes(41);
        for (uint256 i = 0; i < 41; ++i) {
            context[i] = test.context[i];
        }
        test.context = context;
        assertFalse(check(test));
    }

    function test_wrong_lengths_are_rejected() public view {
        Case memory test = recovery("recovery-signatures", 0);
        bytes memory key = test.key;
        bytes memory signature = test.signature;
        test.key = abi.encodePacked(key, bytes1(0));
        assertFalse(check(test));
        test.key = "";
        assertFalse(check(test));
        test.key = key;
        test.signature = abi.encodePacked(signature, bytes1(0));
        assertFalse(check(test));
        test.signature = "";
        assertFalse(check(test));
        test.signature = signature;
        assertTrue(check(test));
    }

    /// A context of 256 bytes would have the length byte 0 and pass as an empty context with a longer message. No
    /// signature for such a message is available, so the test shows that the verifier stops before the first hash.
    function test_a_context_above_255_bytes_is_rejected() public view {
        Case memory test = recovery("recovery-signatures", 0);
        test.context = new bytes(256);
        uint256 gas = gasleft();
        assertFalse(check(test));
        assertLt(gas - gasleft(), 100_000);
        test.context = new bytes(255);
        gas = gasleft();
        assertFalse(check(test));
        assertGt(gas - gasleft(), 10_000_000);
    }

    /// Verification must fit into a transaction of 32 million gas together with its calldata and the account.
    function test_the_gas_is_below_the_limit() public view {
        Case memory test = recovery("recovery-signatures", 0);
        uint256 gas = gasleft();
        check(test);
        assertLt(gas - gasleft(), 22_000_000);
    }
}
