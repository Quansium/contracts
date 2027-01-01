// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.39;

import {AccountKeys} from "../src/AccountKeys.sol";
import {Harness} from "./Harness.sol";
import {Vectors} from "./Vectors.sol";

contract AccountKeysTest is Vectors {
    Harness private harness = new Harness();

    function test_commitments_match_core() public view {
        uint256 cases = count("keys-accountKeys");
        assertGt(cases, 0);
        for (uint256 i = 0; i < cases; i++) {
            string memory json = load("keys-accountKeys", i);
            bytes memory keys = bytes.concat(hexValue(json, ".expandedKey"), hexValue(json, ".p256PublicKey"));
            assertEq(keys.length, AccountKeys.EXPANDED_KEY_BYTES + AccountKeys.P256_KEY_BYTES);
            assertEq(harness.commitment(keys), word(json, ".commitment"));
        }
    }

    function test_recovery_key_ids_match_core() public view {
        uint256 cases = count("keys-recoveryKeys");
        assertGt(cases, 0);
        for (uint256 i = 0; i < cases; i++) {
            string memory json = load("keys-recoveryKeys", i);
            assertEq(harness.recoveryKeyId(hexValue(json, ".recoveryPublicKey")), word(json, ".id"));
        }
    }

    function test_salts_match_core() public view {
        uint256 cases = count("keys-salts");
        assertGt(cases, 0);
        for (uint256 i = 0; i < cases; i++) {
            string memory json = load("keys-salts", i);
            bytes32 salt = harness.salt(word(json, ".commitment"), hexValue(json, ".recoveryPublicKey"));
            assertEq(salt, word(json, ".salt"));
        }
    }

    function testFuzz_recovery_keys_of_another_length_are_rejected(bytes calldata key) public {
        vm.assume(key.length != AccountKeys.RECOVERY_KEY_BYTES);
        vm.expectRevert(AccountKeys.InvalidRecoveryKeyLength.selector);
        harness.recoveryKeyId(key);
        if (key.length != 0) {
            vm.expectRevert(AccountKeys.InvalidRecoveryKeyLength.selector);
            harness.salt(bytes32(0), key);
        }
    }
}
