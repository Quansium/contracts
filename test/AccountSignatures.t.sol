// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {AccountSignatures} from "../src/AccountSignatures.sol";
import {PackedUserOperation} from "../src/interfaces/PackedUserOperation.sol";
import {Harness, RecordedVerifier} from "./Harness.sol";
import {Vectors} from "./Vectors.sol";

contract AccountSignaturesTest is Vectors {
    bytes private constant LABEL = "COMPSIG-MLDSA65-ECDSA-P256-SHA512";
    uint256 private constant MLDSA_START = 38_178;
    uint256 private constant ECDSA_START = 41_487;
    uint256 private constant N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
    bytes8 private constant MAGIC = 0x22e325a297439656;

    Harness private harness;
    RecordedVerifier private verifier;

    function setUp() public {
        // The precompile for P-256 exists since Osaka. The contracts themselves are compiled for Prague.
        vm.setEvmVersion("osaka");
        harness = new Harness();
        verifier = new RecordedVerifier();
        // The ML-DSA-65 component of the valid cases is accepted, and nothing else.
        uint256 cases = count("signatures-signatures");
        for (uint256 i = 0; i < cases; i++) {
            string memory json = load("signatures-signatures", i);
            bytes memory field = hexValue(json, ".signatureField");
            verifier.accept(
                slice(field, 1, 38_113),
                hexValue(json, ".representative"),
                slice(field, MLDSA_START, ECDSA_START),
                LABEL
            );
        }
    }

    function test_contexts_match_core() public view {
        uint256 cases = count("signatures-contexts");
        assertGt(cases, 0);
        for (uint256 i = 0; i < cases; i++) {
            string memory json = load("signatures-contexts", i);
            bytes memory ctx = harness.context(purpose(json), chainId(json), addressValue(json, ".account"));
            assertEq(ctx, hexValue(json, ".context"));
        }
    }

    function test_a_chain_id_above_64_bits_is_rejected() public {
        vm.expectRevert(AccountSignatures.ChainIdTooLarge.selector);
        harness.context(AccountSignatures.MESSAGE, uint256(type(uint64).max) + 1, address(this));
    }

    function test_operation_messages_match_core() public view {
        uint256 cases = count("signatures-operations");
        assertGt(cases, 0);
        for (uint256 i = 0; i < cases; i++) {
            string memory json = load("signatures-operations", i);
            bytes memory message = harness.operationMessage(addressValue(json, ".entryPoint"), operation(json));
            assertEq(message, hexValue(json, ".message"), text(json, ".comment"));
        }
    }

    function test_invalid_operations_are_rejected() public {
        uint256 cases = count("signatures-invalidOperations");
        assertGt(cases, 0);
        for (uint256 i = 0; i < cases; i++) {
            string memory json = load("signatures-invalidOperations", i);
            PackedUserOperation memory op = operation(json);
            address entryPoint = addressValue(json, ".entryPoint");
            vm.expectRevert(AccountSignatures.InvalidPaymasterSignatureLength.selector);
            harness.operationMessage(entryPoint, op);
        }
    }

    function test_valid_signatures_are_accepted() public view {
        uint256 cases = count("signatures-signatures");
        assertGt(cases, 0);
        for (uint256 i = 0; i < cases; i++) {
            string memory json = load("signatures-signatures", i);
            bytes memory signedValue = representative(json);
            assertEq(signedValue, hexValue(json, ".representative"), text(json, ".comment"));
            assertTrue(isValid(json, signedValue), text(json, ".comment"));
        }
    }

    function test_invalid_signatures_are_rejected() public view {
        uint256 cases = count("signatures-invalidSignatures");
        uint256 checked;
        for (uint256 i = 0; i < cases; i++) {
            string memory json = load("signatures-invalidSignatures", i);
            // This case names another ML-DSA-65 public key, which an account never receives.
            if (equal(text(json, ".reason"), "key-mismatch")) continue;
            assertFalse(isValid(json, representative(json)), text(json, ".comment"));
            checked++;
        }
        assertEq(checked, cases - 1);
    }

    function test_both_components_are_required() public {
        string memory json = load("signatures-signatures", 0);
        bytes memory signedValue = representative(json);
        bytes memory field = hexValue(json, ".signatureField");
        bytes32 commitment = word(json, ".commitment");
        assertTrue(harness.isValid(field, commitment, signedValue, verifier));

        // A verifier that accepts nothing stands for an ML-DSA-65 component that is not valid.
        assertFalse(harness.isValid(field, commitment, signedValue, new RecordedVerifier()));

        // The last byte belongs to `s`, so only the ECDSA component changes.
        field[field.length - 1] ^= 0x01;
        assertFalse(harness.isValid(field, commitment, signedValue, verifier));
    }

    function test_the_prefix_of_the_p256_key_is_checked() public view {
        string memory json = load("signatures-signatures", 0);
        bytes memory signedValue = representative(json);
        bytes memory field = hexValue(json, ".signatureField");
        field[38_113] = 0x06;
        // The commitment matches the changed key, so only the prefix can reject it.
        bytes32 commitment = harness.commitment(slice(field, 1, MLDSA_START));
        assertFalse(harness.isValid(field, commitment, signedValue, verifier));
    }

    function testFuzz_short_and_random_fields_are_rejected(bytes calldata field, bytes32 commitment) public view {
        assertFalse(harness.isValid(field, commitment, "", verifier));
    }

    /// Any change of one byte of a valid field makes it invalid.
    function testFuzz_a_changed_byte_is_rejected(uint256 position, uint8 change) public view {
        string memory json = load("signatures-signatures", 2);
        bytes memory field = hexValue(json, ".signatureField");
        position = bound(position, 0, field.length - 1);
        change = uint8(bound(change, 1, 255));
        field[position] ^= bytes1(change);
        assertFalse(harness.isValid(field, word(json, ".commitment"), hexValue(json, ".representative"), verifier));
    }

    /// Every pair of `r` and `s` with a valid ECDSA signature is accepted in its minimal encoding only.
    function testFuzz_ecdsa_encodings(uint256 key, bytes32 seed) public {
        key = bound(key, 1, N - 1);
        string memory json = load("signatures-signatures", 0);
        bytes memory signedValue = abi.encodePacked(seed);
        bytes memory valid = hexValue(json, ".signatureField");
        (uint256 x, uint256 y) = vm.publicKeyP256(key);
        (bytes32 r, bytes32 s) = vm.signP256(key, sha256(signedValue));
        bytes memory head =
            bytes.concat(slice(valid, 0, 38_113), hex"04", abi.encode(x, y), slice(valid, MLDSA_START, ECDSA_START));
        bytes32 commitment = harness.commitment(slice(head, 1, MLDSA_START));
        verifier.accept(slice(head, 1, 38_113), signedValue, slice(head, MLDSA_START, ECDSA_START), LABEL);

        bytes memory minimalR = minimal(uint256(r));
        bytes memory minimalS = minimal(uint256(s));
        assertTrue(harness.isValid(bytes.concat(head, sequence(minimalR, minimalS)), commitment, signedValue, verifier));

        // A byte after `s` that the length of the sequence covers.
        bytes memory longer = bytes.concat(sequence(minimalR, minimalS), hex"00");
        longer[1] = bytes1(uint8(longer[1]) + 1);
        assertFalse(harness.isValid(bytes.concat(head, longer), commitment, signedValue, verifier));

        bytes memory longR = bytes.concat(hex"00", minimalR);
        bytes memory longS = bytes.concat(hex"00", minimalS);
        assertFalse(harness.isValid(bytes.concat(head, sequence(longR, minimalS)), commitment, signedValue, verifier));
        assertFalse(harness.isValid(bytes.concat(head, sequence(minimalR, longS)), commitment, signedValue, verifier));
        // Without the leading zero, a value with the highest bit set is negative.
        if (minimalR[0] == 0) {
            bytes memory negative = slice(minimalR, 1, minimalR.length);
            bytes memory encoded = sequence(negative, minimalS);
            assertFalse(harness.isValid(bytes.concat(head, encoded), commitment, signedValue, verifier));
        }
    }

    /// The encoding equals a plain concatenation of the fields for operations without a paymaster signature.
    function testFuzz_operation_messages(address entryPoint, PackedUserOperation calldata op) public view {
        bytes calldata data = op.paymasterAndData;
        vm.assume(data.length < 62 || bytes8(data[data.length - 8:]) != MAGIC);
        bytes memory expected = bytes.concat(
            abi.encodePacked(uint8(1), entryPoint, op.nonce, op.accountGasLimits, op.preVerificationGas, op.gasFees),
            abi.encodePacked(uint32(op.initCode.length), op.initCode),
            abi.encodePacked(uint32(op.callData.length), op.callData),
            abi.encodePacked(uint32(data.length), data)
        );
        assertEq(harness.operationMessage(entryPoint, op), expected);
    }

    /// The signature of a paymaster is not part of the message, and everything in front of it is.
    function testFuzz_paymaster_signatures_are_left_out(
        PackedUserOperation memory op,
        bytes memory paymasterData,
        bytes memory signature
    ) public {
        vm.assume(signature.length > 0 && signature.length <= type(uint16).max);
        bytes memory front = bytes.concat(new bytes(52), paymasterData);
        op.paymasterAndData = abi.encodePacked(front, signature, uint16(signature.length), MAGIC);
        bytes memory message = harness.operationMessage(address(1), op);
        assertEq(
            slice(message, message.length - front.length - 12, message.length),
            abi.encodePacked(uint32(front.length + 8), front, MAGIC)
        );

        // A length that reaches into the first 52 bytes is rejected.
        uint256 tooLong = front.length + signature.length - 52 + 1;
        vm.assume(tooLong <= type(uint16).max);
        op.paymasterAndData = abi.encodePacked(front, signature, uint16(tooLong), MAGIC);
        vm.expectRevert(AccountSignatures.InvalidPaymasterSignatureLength.selector);
        harness.operationMessage(address(1), op);
    }

    function representative(string memory json) private view returns (bytes memory) {
        bytes memory message = vm.keyExistsJson(json, ".operation")
            ? harness.operationMessage(addressValue(json, ".entryPoint"), operation(json))
            : hexValue(json, ".hash");
        bytes memory ctx = harness.context(purpose(json), chainId(json), addressValue(json, ".account"));
        return harness.representative(ctx, message);
    }

    function isValid(string memory json, bytes memory signedValue) private view returns (bool) {
        return harness.isValid(hexValue(json, ".signatureField"), word(json, ".commitment"), signedValue, verifier);
    }

    function minimal(uint256 value) private pure returns (bytes memory encoded) {
        encoded = abi.encodePacked(value);
        uint256 start;
        while (start < 31 && encoded[start] == 0) start++;
        encoded = slice(encoded, start, 32);
        if (uint8(encoded[0]) >= 0x80) encoded = bytes.concat(hex"00", encoded);
    }

    function sequence(bytes memory r, bytes memory s) private pure returns (bytes memory) {
        return abi.encodePacked(
            hex"30", uint8(r.length + s.length + 4), hex"02", uint8(r.length), r, hex"02", uint8(s.length), s
        );
    }

    function slice(bytes memory data, uint256 start, uint256 end) private pure returns (bytes memory part) {
        part = new bytes(end - start);
        assembly ("memory-safe") {
            mcopy(add(part, 32), add(add(data, 32), start), sub(end, start))
        }
    }
}
