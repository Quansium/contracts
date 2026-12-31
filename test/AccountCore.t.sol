// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {QuansiumAccount} from "../src/QuansiumAccount.sol";
import {AccountProxy} from "../src/AccountProxy.sol";
import {ISlhDsaSha2192sVerifier} from "../src/interfaces/ISlhDsaSha2192sVerifier.sol";
import {PackedUserOperation} from "../src/interfaces/PackedUserOperation.sol";
import {MlDsa65Verifier} from "../src/mldsa/MlDsa65Verifier.sol";
import {Vectors} from "./Vectors.sol";

/// Accounts with the real ML-DSA-65 verifier and signatures of Core 0.1.0.
contract AccountCoreTest is Vectors {
    address private constant ENTRY_POINT = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;

    QuansiumAccount private implementation;

    function setUp() public {
        vm.setEvmVersion("osaka");
        implementation = new QuansiumAccount(new MlDsa65Verifier(), ISlhDsaSha2192sVerifier(address(0)));
    }

    /// Puts an account with the key of the vector at the address that Core signed for.
    function place(string memory json) private returns (QuansiumAccount account) {
        address location = addressValue(json, ".account");
        vm.chainId(chainId(json));
        vm.etch(location, address(new AccountProxy(address(implementation))).code);
        vm.store(
            location,
            0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc,
            bytes32(uint256(uint160(address(implementation))))
        );
        account = QuansiumAccount(location);
        account.initialize(word(json, ".commitment"), "");
    }

    function signedOperation(string memory json) private pure returns (PackedUserOperation memory result) {
        result = operation(json);
        result.signature = hexValue(json, ".signatureField");
    }

    function validate(QuansiumAccount account, PackedUserOperation memory op) private returns (uint256) {
        vm.prank(ENTRY_POINT);
        return account.validateUserOp(op, 0, 0);
    }

    function test_an_operation_signed_by_core_is_valid() public {
        string memory json = load("signatures-signatures", 0);
        require(equal(text(json, ".purpose"), "operation"), "another vector");
        QuansiumAccount account = place(json);
        PackedUserOperation memory op = signedOperation(json);
        assertEq(validate(account, op), 0);

        op.nonce += 1;
        assertEq(validate(account, op), 1);
        op.nonce -= 1;
        op.callData[op.callData.length - 1] ^= 0x01;
        assertEq(validate(account, op), 1);
        op.callData[op.callData.length - 1] ^= 0x01;
        vm.chainId(99_901);
        assertEq(validate(account, op), 1);
    }

    /// Core signed this call of `execute` with the purpose for configuration changes.
    function test_an_operation_with_another_purpose_is_not_valid() public {
        string memory json = load("signatures-signatures", 1);
        require(equal(text(json, ".purpose"), "configuration"), "another vector");
        assertEq(validate(place(json), signedOperation(json)), 1);
    }

    function test_messages_signed_by_core_are_valid() public {
        uint256 checked;
        for (uint256 i = 0; i < count("signatures-signatures"); ++i) {
            string memory json = load("signatures-signatures", i);
            if (!equal(text(json, ".purpose"), "message")) {
                continue;
            }
            // Two vectors use the same account.
            uint256 snapshot = vm.snapshotState();
            QuansiumAccount account = place(json);
            bytes32 hash = word(json, ".hash");
            bytes memory signature = hexValue(json, ".signatureField");
            assertEq(account.isValidSignature(hash, signature), bytes4(0x1626ba7e));
            assertEq(account.isValidSignature(~hash, signature), bytes4(0xffffffff));
            assertEq(account.isValidSignature(hash, ""), bytes4(0xffffffff));
            vm.revertToState(snapshot);
            ++checked;
        }
        assertGt(checked, 0);
    }
}
