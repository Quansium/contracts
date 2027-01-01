// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.39;

import {QuansiumAccount} from "../src/QuansiumAccount.sol";
import {AccountKeys} from "../src/AccountKeys.sol";
import {AccountProxy} from "../src/AccountProxy.sol";
import {AccountSignatures} from "../src/AccountSignatures.sol";
import {ImplementationSlot} from "../src/ImplementationSlot.sol";
import {PackedUserOperation} from "../src/interfaces/PackedUserOperation.sol";
import {AccountFixture, IEntryPoint, Target} from "./AccountFixture.sol";

/// Sends HYPE with 2,300 gas, as WHYPE does.
contract Sender {
    function send(address payable to) external payable {
        to.transfer(msg.value);
    }
}

contract QuansiumAccountTest is AccountFixture {
    function transfer(address to, uint256 value) private pure returns (bytes memory) {
        return abi.encodeCall(QuansiumAccount.execute, (to, value, ""));
    }

    function set(uint256 value) private view returns (bytes memory) {
        return abi.encodeCall(QuansiumAccount.execute, (address(target), 0, abi.encodeCall(Target.set, (value))));
    }

    // Operations

    function test_the_first_operation_deploys_the_account_and_pays_for_gas() public {
        address account = factory.addressOf(owner.commitment, recoveryKey);
        vm.deal(account, 1 ether);
        PackedUserOperation memory operation = unsigned(account, transfer(stranger, 0.25 ether));
        operation.initCode =
            abi.encodePacked(factory, abi.encodeCall(factory.createAccount, (owner.commitment, recoveryKey)));
        signOperation(operation, owner, AccountSignatures.OPERATION);
        assertTrue(submit(operation));

        assertEq(stranger.balance, 0.25 ether);
        assertGt(beneficiary.balance, 0);
        // The account paid everything itself. What it did not use stays as its deposit.
        assertEq(account.balance + ENTRY_POINT.balanceOf(account) + beneficiary.balance, 0.75 ether);
        assertEq(QuansiumAccount(account).accountKey(), owner.commitment);
    }

    function test_the_first_operation_works_after_a_deployment_by_a_third_party() public {
        address account = factory.addressOf(owner.commitment, "");
        vm.deal(account, 1 ether);
        PackedUserOperation memory operation = unsigned(account, set(5));
        operation.initCode = abi.encodePacked(factory, abi.encodeCall(factory.createAccount, (owner.commitment, "")));
        signOperation(operation, owner, AccountSignatures.OPERATION);
        vm.prank(stranger);
        factory.createAccount(owner.commitment, "");
        assertTrue(submit(operation));
        assertEq(target.value(), 5);
        assertEq(target.caller(), account);
    }

    function test_an_operation_cannot_be_repeated() public {
        QuansiumAccount account = deployed("");
        PackedUserOperation memory operation = unsigned(address(account), set(1));
        signOperation(operation, owner, AccountSignatures.OPERATION);
        assertTrue(submit(operation));
        PackedUserOperation[] memory operations = new PackedUserOperation[](1);
        operations[0] = operation;
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA25 invalid account nonce"));
        vm.prank(bundler, bundler);
        ENTRY_POINT.handleOps(operations, beneficiary);
    }

    function test_both_components_are_needed() public {
        QuansiumAccount account = deployed("");
        PackedUserOperation memory operation = unsigned(address(account), set(1));
        signOperation(operation, owner, AccountSignatures.OPERATION);
        bytes memory signature = operation.signature;

        // First byte of the ML-DSA-65 component.
        signature[38_178] ^= 0x01;
        expectRefused(operation);
        signature[38_178] ^= 0x01;
        // Last byte of `s` in the ECDSA component.
        signature[signature.length - 1] ^= 0x01;
        expectRefused(operation);
        signature[signature.length - 1] ^= 0x01;
        assertTrue(submit(operation));
    }

    function test_signatures_of_others_are_refused() public {
        QuansiumAccount account = deployed("");
        PackedUserOperation memory operation = unsigned(address(account), set(1));
        signOperation(operation, other, AccountSignatures.OPERATION);
        expectRefused(operation);
        operation.signature = "";
        expectRefused(operation);
        // The same keys sign for another account.
        bytes memory message = harness.operationMessage(address(ENTRY_POINT), operation);
        operation.signature = sign(owner, AccountSignatures.OPERATION, stranger, message);
        expectRefused(operation);
    }

    function test_every_function_needs_its_own_purpose() public {
        QuansiumAccount account = deployed(recoveryKey);
        QuansiumAccount.Call[] memory calls = new QuansiumAccount.Call[](0);
        bytes[9] memory data = [
            set(1),
            abi.encodeCall(QuansiumAccount.executeBatch, (calls)),
            abi.encodeCall(QuansiumAccount.rotateAccountKey, (other.commitment)),
            abi.encodeCall(QuansiumAccount.setRecoveryKey, ("")),
            abi.encodeCall(QuansiumAccount.cancelRecovery, ()),
            abi.encodeCall(QuansiumAccount.requestUpgrade, (address(implementation))),
            abi.encodeCall(QuansiumAccount.cancelUpgrade, ()),
            abi.encodeCall(QuansiumAccount.requestDelayChange, (3 days)),
            abi.encodeCall(QuansiumAccount.cancelDelayChange, ())
        ];
        for (uint256 i = 0; i < data.length; ++i) {
            PackedUserOperation memory operation = unsigned(address(account), data[i]);
            signOperation(operation, owner, i < 2 ? AccountSignatures.CONFIGURATION : AccountSignatures.OPERATION);
            expectRefused(operation);
            signOperation(operation, owner, AccountSignatures.MESSAGE);
            expectRefused(operation);
        }
    }

    function test_operations_cannot_call_other_functions() public {
        QuansiumAccount account = deployed(recoveryKey);
        bytes[8] memory data = [
            bytes(""),
            hex"b61d27",
            abi.encodeCall(QuansiumAccount.initialize, (other.commitment, "")),
            abi.encodeCall(QuansiumAccount.completeUpgrade, ()),
            abi.encodeCall(QuansiumAccount.completeRecovery, ()),
            abi.encodeCall(QuansiumAccount.completeDelayChange, ()),
            abi.encodeCall(QuansiumAccount.accountKey, ()),
            // `executeUserOp`, which the EntryPoint would pass on in another form.
            abi.encodePacked(bytes4(0x8dd7712f), set(1))
        ];
        for (uint256 i = 0; i < data.length; ++i) {
            PackedUserOperation memory operation = unsigned(address(account), data[i]);
            signOperation(operation, owner, AccountSignatures.OPERATION);
            // forge-lint: disable-next-line(unsafe-typecast)
            bytes4 selector = bytes4(data[i]);
            expectReverted(operation, abi.encodeWithSelector(QuansiumAccount.NotAnAccountFunction.selector, selector));
        }
    }

    function test_only_the_entry_point_calls_protected_functions() public {
        QuansiumAccount account = deployed(recoveryKey);
        PackedUserOperation memory operation = unsigned(address(account), set(1));
        signOperation(operation, owner, AccountSignatures.OPERATION);
        QuansiumAccount.Call[] memory calls = new QuansiumAccount.Call[](0);
        bytes[10] memory data = [
            abi.encodeCall(QuansiumAccount.validateUserOp, (operation, 0, 1 ether)),
            set(1),
            abi.encodeCall(QuansiumAccount.executeBatch, (calls)),
            abi.encodeCall(QuansiumAccount.rotateAccountKey, (other.commitment)),
            abi.encodeCall(QuansiumAccount.setRecoveryKey, ("")),
            abi.encodeCall(QuansiumAccount.cancelRecovery, ()),
            abi.encodeCall(QuansiumAccount.requestUpgrade, (address(implementation))),
            abi.encodeCall(QuansiumAccount.cancelUpgrade, ()),
            abi.encodeCall(QuansiumAccount.requestDelayChange, (3 days)),
            abi.encodeCall(QuansiumAccount.cancelDelayChange, ())
        ];
        address[3] memory callers = [stranger, address(account), address(factory)];
        for (uint256 i = 0; i < data.length; ++i) {
            for (uint256 j = 0; j < callers.length; ++j) {
                vm.prank(callers[j]);
                (bool success, bytes memory result) = address(account).call(data[i]);
                assertFalse(success);
                assertEq(result, abi.encodeWithSelector(QuansiumAccount.NotEntryPoint.selector));
            }
        }
    }

    /// Two operations have the same message exactly when they have the same hash in the EntryPoint, so nobody can
    /// change a field that the EntryPoint covers and keep the signature of the owner.
    function testFuzz_the_message_covers_what_the_entry_point_covers(
        PackedUserOperation memory operation,
        bytes memory paymasterData,
        bytes memory first,
        bytes memory second,
        uint8 kind
    ) public view {
        vm.assume(first.length <= type(uint16).max && second.length <= type(uint16).max);
        // The EntryPoint treats the prefix 0x7702 as a delegation of the sender.
        operation.initCode = bytes.concat(bytes1(0xff), operation.initCode);
        bytes memory front = bytes.concat(new bytes(52), paymasterData);
        operation.paymasterAndData = withPaymasterSignature(front, first);
        bytes32 hash = ENTRY_POINT.getUserOpHash(operation);
        bytes32 message = keccak256(harness.operationMessage(address(ENTRY_POINT), operation));

        kind %= 9;
        if (kind == 0) operation.paymasterAndData = withPaymasterSignature(front, second);
        if (kind == 1) operation.paymasterAndData = withPaymasterSignature(bytes.concat(front, second), first);
        if (kind == 2) operation.paymasterAndData = bytes.concat(front, second);
        if (kind == 3) operation.nonce ^= 1;
        if (kind == 4) operation.accountGasLimits ^= bytes32(uint256(1));
        if (kind == 5) operation.preVerificationGas ^= 1;
        if (kind == 6) operation.gasFees ^= bytes32(uint256(1));
        if (kind == 7) operation.initCode = bytes.concat(operation.initCode, second);
        if (kind == 8) operation.callData = bytes.concat(operation.callData, second);
        bool sameHash = ENTRY_POINT.getUserOpHash(operation) == hash;
        bool sameMessage = keccak256(harness.operationMessage(address(ENTRY_POINT), operation)) == message;
        assertEq(sameMessage, sameHash);
    }

    function withPaymasterSignature(bytes memory front, bytes memory signature) private pure returns (bytes memory) {
        // The length was checked by the caller.
        // forge-lint: disable-next-line(unsafe-typecast)
        return abi.encodePacked(front, signature, uint16(signature.length), bytes8(0x22e325a297439656));
    }

    // Calls

    function test_a_batch_makes_its_calls_in_order() public {
        QuansiumAccount account = deployed("");
        QuansiumAccount.Call[] memory calls = new QuansiumAccount.Call[](3);
        calls[0] = QuansiumAccount.Call(address(target), 0, abi.encodeCall(Target.set, (1)));
        calls[1] = QuansiumAccount.Call(address(target), 2 ether, abi.encodeCall(Target.set, (2)));
        calls[2] = QuansiumAccount.Call(stranger, 1 ether, "");
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.executeBatch, (calls))));
        assertEq(target.value(), 2);
        assertEq(address(target).balance, 2 ether);
        assertEq(stranger.balance, 1 ether);
    }

    function test_a_failed_call_undoes_the_whole_batch() public {
        QuansiumAccount account = deployed("");
        QuansiumAccount.Call[] memory calls = new QuansiumAccount.Call[](2);
        calls[0] = QuansiumAccount.Call(address(target), 1 ether, abi.encodeCall(Target.set, (1)));
        calls[1] = QuansiumAccount.Call(address(target), 0, abi.encodeCall(Target.refuse, (7)));
        assertFalse(run(account, abi.encodeCall(QuansiumAccount.executeBatch, (calls))));
        assertEq(failure(), abi.encodeWithSelector(Target.Refused.selector, 7));
        assertEq(target.value(), 0);
        assertEq(address(target).balance, 0);
    }

    function test_an_account_does_not_call_itself() public {
        QuansiumAccount account = deployed("");
        bytes memory rotate = abi.encodeCall(QuansiumAccount.rotateAccountKey, (other.commitment));
        assertFalse(run(account, abi.encodeCall(QuansiumAccount.execute, (address(account), 0, rotate))));
        assertEq(failure(), abi.encodeWithSelector(QuansiumAccount.CallToAccount.selector));
        QuansiumAccount.Call[] memory calls = new QuansiumAccount.Call[](1);
        calls[0] = QuansiumAccount.Call(address(account), 0, rotate);
        assertFalse(run(account, abi.encodeCall(QuansiumAccount.executeBatch, (calls))));
        assertEq(failure(), abi.encodeWithSelector(QuansiumAccount.CallToAccount.selector));
        assertEq(account.accountKey(), owner.commitment);
    }

    function test_the_owner_withdraws_the_deposit() public {
        QuansiumAccount account = deployed("");
        ENTRY_POINT.depositTo{value: 3 ether}(address(account));
        bytes memory withdraw = abi.encodeCall(IEntryPoint.withdrawTo, (payable(stranger), 1 ether));
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.execute, (address(ENTRY_POINT), 0, withdraw))));
        assertEq(stranger.balance, 1 ether);
    }

    function test_an_account_receives_hype_with_little_gas() public {
        QuansiumAccount account = deployed("");
        new Sender().send{value: 1 ether}(payable(address(account)));
        assertEq(address(account).balance, 11 ether);
    }

    // Keys

    function test_a_rotated_key_replaces_the_old_one() public {
        QuansiumAccount account = deployed("");
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.rotateAccountKey, (other.commitment))));
        assertTrue(emitted(address(account), QuansiumAccount.AccountKeySet.selector, other.commitment));
        PackedUserOperation memory operation = unsigned(address(account), set(1));
        signOperation(operation, owner, AccountSignatures.OPERATION);
        expectRefused(operation);
        assertTrue(runAs(other, account, set(2)));
        assertEq(target.value(), 2);

        assertFalse(runAs(other, account, abi.encodeCall(QuansiumAccount.rotateAccountKey, (0))));
        assertEq(failure(), abi.encodeWithSelector(QuansiumAccount.InvalidAccountKey.selector));
    }

    /// A holder of the old key may have requested changes, so none of them takes effect after the rotation.
    function test_rotation_cancels_every_pending_change() public {
        QuansiumAccount account = deployed(recoveryKey);
        address next = address(newImplementation());
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.requestUpgrade, (next))));
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.requestDelayChange, (3 days))));
        bytes memory signature = recoverySignature(address(account), 0, other.commitment);
        account.requestRecovery(0, other.commitment, signature);

        Signer memory fresh = signer("fresh");
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.rotateAccountKey, (fresh.commitment))));
        assertTrue(emitted(address(account), QuansiumAccount.RecoveryCancelled.selector, other.commitment));
        assertTrue(
            emitted(address(account), QuansiumAccount.UpgradeCancelled.selector, bytes32(uint256(uint160(next))))
        );
        (, uint256 readyAt) = account.pendingDelayChange();
        assertEq(readyAt, 0);

        vm.warp(START + 30 days);
        vm.expectRevert(QuansiumAccount.NothingPending.selector);
        account.completeRecovery();
        vm.expectRevert(QuansiumAccount.NothingPending.selector);
        account.completeUpgrade();
        vm.expectRevert(QuansiumAccount.NothingPending.selector);
        account.completeDelayChange();
        assertEq(account.accountKey(), fresh.commitment);
        assertEq(account.implementation(), address(implementation));
        assertEq(account.delay(), 7 days);
        assertEq(account.recoveryKey(), recoveryKey);

        // The cancelled recovery request cannot be submitted again.
        assertEq(account.recoveryCounter(), 1);
        vm.expectRevert(QuansiumAccount.InvalidRecoveryCounter.selector);
        account.requestRecovery(0, other.commitment, signature);
    }

    function test_rotation_without_pending_changes_keeps_the_counter() public {
        QuansiumAccount account = deployed(recoveryKey);
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.rotateAccountKey, (other.commitment))));
        assertEq(account.recoveryCounter(), 0);
        requestRecovery(account);
    }

    function test_the_recovery_key_is_added_replaced_and_removed() public {
        QuansiumAccount account = deployed("");
        assertFalse(run(account, abi.encodeCall(QuansiumAccount.setRecoveryKey, (""))));
        assertEq(failure(), abi.encodeWithSelector(QuansiumAccount.NoRecoveryKey.selector));
        assertFalse(run(account, abi.encodeCall(QuansiumAccount.setRecoveryKey, (new bytes(47)))));
        assertEq(failure(), abi.encodeWithSelector(AccountKeys.InvalidRecoveryKeyLength.selector));
        assertEq(account.recoveryCounter(), 0);

        assertTrue(run(account, abi.encodeCall(QuansiumAccount.setRecoveryKey, (recoveryKey))));
        assertEq(account.recoveryKey(), recoveryKey);
        assertTrue(
            emitted(address(account), QuansiumAccount.RecoveryKeySet.selector, harness.recoveryKeyId(recoveryKey))
        );
        assertEq(account.recoveryCounter(), 1);

        bytes memory replacement = abi.encodePacked(keccak256("a"), bytes16(keccak256("b")));
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.setRecoveryKey, (replacement))));
        assertEq(account.recoveryKey(), replacement);
        assertEq(account.recoveryCounter(), 2);

        assertTrue(run(account, abi.encodeCall(QuansiumAccount.setRecoveryKey, (""))));
        assertEq(account.recoveryKey(), "");
        assertTrue(emitted(address(account), QuansiumAccount.RecoveryKeySet.selector, 0));
        assertEq(account.recoveryCounter(), 3);
    }

    // Recovery

    function test_recovery_replaces_the_key_after_the_delay() public {
        QuansiumAccount account = deployed(recoveryKey);
        requestRecovery(account);
        (bytes32 key, uint256 readyAt) = account.pendingRecovery();
        assertEq(key, other.commitment);
        assertEq(readyAt, START + 7 days);
        // The current key still works, and nobody completes the request early.
        assertTrue(run(account, set(1)));
        vm.warp(readyAt - 1);
        vm.expectRevert(abi.encodeWithSelector(QuansiumAccount.NotReady.selector, readyAt));
        account.completeRecovery();

        vm.warp(readyAt);
        vm.expectEmit(address(account));
        emit QuansiumAccount.RecoveryCompleted(other.commitment);
        vm.expectEmit(address(account));
        emit QuansiumAccount.AccountKeySet(other.commitment);
        vm.prank(stranger);
        account.completeRecovery();
        assertEq(account.accountKey(), other.commitment);
        assertEq(account.recoveryCounter(), 1);
        assertEq(account.recoveryKey(), recoveryKey);
        (key, readyAt) = account.pendingRecovery();
        assertEq(key, 0);
        assertEq(readyAt, 0);
        assertTrue(runAs(other, account, set(2)));
        vm.expectRevert(QuansiumAccount.NothingPending.selector);
        account.completeRecovery();
    }

    function test_a_recovery_request_must_match_the_account() public {
        QuansiumAccount account = deployed(recoveryKey);
        bytes32 key = other.commitment;
        bytes memory signature = recoverySignature(address(account), 0, key);

        vm.expectRevert(QuansiumAccount.InvalidRecoveryCounter.selector);
        account.requestRecovery(1, key, signature);
        vm.expectRevert(QuansiumAccount.InvalidRecoverySignature.selector);
        account.requestRecovery(0, owner.commitment, signature);
        vm.expectRevert(QuansiumAccount.InvalidRecoverySignature.selector);
        account.requestRecovery(0, key, new bytes(16_224));
        vm.expectRevert(QuansiumAccount.InvalidRecoverySignature.selector);
        account.requestRecovery(0, key, abi.encodePacked(signature, bytes1(0)));
        bytes memory empty = recoverySignature(address(account), 0, 0);
        vm.expectRevert(QuansiumAccount.InvalidAccountKey.selector);
        account.requestRecovery(0, 0, empty);
        // The request of another account with the same recovery key.
        bytes memory foreign = recoverySignature(stranger, 0, key);
        vm.expectRevert(QuansiumAccount.InvalidRecoverySignature.selector);
        account.requestRecovery(0, key, foreign);
        // The same account on another chain.
        vm.chainId(99_901);
        vm.expectRevert(QuansiumAccount.InvalidRecoverySignature.selector);
        account.requestRecovery(0, key, signature);
        vm.chainId(99_801);

        account.requestRecovery(0, key, signature);
        vm.expectRevert(QuansiumAccount.AlreadyPending.selector);
        account.requestRecovery(0, key, signature);
    }

    /// The account must check the length itself, also if a verifier would accept another one.
    function test_the_length_of_a_recovery_signature_is_checked() public {
        QuansiumAccount account = deployed(recoveryKey);
        bytes memory longer = new bytes(16_225);
        bytes memory message = abi.encodePacked(uint64(0), other.commitment);
        slhdsa.accept(
            recoveryKey, message, longer, abi.encodePacked("QUANSIUM-REC-1", uint64(99_801), address(account))
        );
        vm.expectRevert(QuansiumAccount.InvalidRecoverySignature.selector);
        account.requestRecovery(0, other.commitment, longer);
    }

    function test_a_cancelled_recovery_request_cannot_return() public {
        QuansiumAccount account = deployed(recoveryKey);
        bytes memory signature = recoverySignature(address(account), 0, other.commitment);
        account.requestRecovery(0, other.commitment, signature);
        vm.warp(START + 8 days);
        // A request that is ready can still be cancelled.
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.cancelRecovery, ())));
        assertTrue(emitted(address(account), QuansiumAccount.RecoveryCancelled.selector, other.commitment));
        assertEq(account.recoveryCounter(), 1);
        vm.expectRevert(QuansiumAccount.NothingPending.selector);
        account.completeRecovery();
        vm.expectRevert(QuansiumAccount.InvalidRecoveryCounter.selector);
        account.requestRecovery(0, other.commitment, signature);

        assertFalse(run(account, abi.encodeCall(QuansiumAccount.cancelRecovery, ())));
        assertEq(failure(), abi.encodeWithSelector(QuansiumAccount.NothingPending.selector));
        assertEq(account.recoveryCounter(), 1);
    }

    function test_a_new_recovery_key_cancels_the_request() public {
        QuansiumAccount account = deployed(recoveryKey);
        requestRecovery(account);
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.setRecoveryKey, (""))));
        assertTrue(emitted(address(account), QuansiumAccount.RecoveryCancelled.selector, other.commitment));
        assertEq(account.recoveryCounter(), 1);
        vm.warp(START + 8 days);
        vm.expectRevert(QuansiumAccount.NothingPending.selector);
        account.completeRecovery();
    }

    /// The owner makes a signed request invalid without another recovery key.
    function test_registering_the_same_recovery_key_invalidates_signed_requests() public {
        QuansiumAccount account = deployed(recoveryKey);
        bytes memory signature = recoverySignature(address(account), 0, other.commitment);
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.setRecoveryKey, (recoveryKey))));
        assertEq(account.recoveryKey(), recoveryKey);
        vm.expectRevert(QuansiumAccount.InvalidRecoveryCounter.selector);
        account.requestRecovery(0, other.commitment, signature);
    }

    function test_recovery_cancels_the_other_changes() public {
        QuansiumAccount account = deployed(recoveryKey);
        address next = address(newImplementation());
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.requestUpgrade, (next))));
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.requestDelayChange, (3 days))));
        vm.warp(START + 1 days);
        requestRecovery(account);

        // Both changes are ready before the recovery, but it holds them back.
        vm.warp(START + 7 days);
        vm.expectRevert(QuansiumAccount.AlreadyPending.selector);
        account.completeUpgrade();
        vm.expectRevert(QuansiumAccount.AlreadyPending.selector);
        account.completeDelayChange();

        vm.warp(START + 8 days);
        vm.expectEmit(address(account));
        emit QuansiumAccount.UpgradeCancelled(next);
        vm.expectEmit(address(account));
        emit QuansiumAccount.DelayChangeCancelled(3 days);
        account.completeRecovery();
        vm.expectRevert(QuansiumAccount.NothingPending.selector);
        account.completeUpgrade();
        vm.expectRevert(QuansiumAccount.NothingPending.selector);
        account.completeDelayChange();
        assertEq(account.implementation(), address(implementation));
        assertEq(account.delay(), 7 days);
    }

    function test_other_changes_continue_after_a_cancelled_recovery() public {
        QuansiumAccount account = deployed(recoveryKey);
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.requestDelayChange, (30 days))));
        requestRecovery(account);
        vm.warp(START + 7 days);
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.cancelRecovery, ())));
        account.completeDelayChange();
        assertEq(account.delay(), 30 days);
    }

    // Upgrade

    function test_an_upgrade_takes_effect_after_the_delay() public {
        QuansiumAccount account = deployed(recoveryKey);
        address next = address(newImplementation());
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.requestUpgrade, (next))));
        assertTrue(
            emitted(address(account), QuansiumAccount.UpgradeRequested.selector, bytes32(uint256(uint160(next))))
        );
        (address pending, uint256 readyAt) = account.pendingUpgrade();
        assertEq(pending, next);
        assertEq(readyAt, START + 7 days);
        assertFalse(run(account, abi.encodeCall(QuansiumAccount.requestUpgrade, (next))));
        assertEq(failure(), abi.encodeWithSelector(QuansiumAccount.AlreadyPending.selector));

        vm.warp(readyAt - 1);
        vm.expectRevert(abi.encodeWithSelector(QuansiumAccount.NotReady.selector, readyAt));
        account.completeUpgrade();
        vm.warp(readyAt);
        vm.expectEmit(address(account));
        emit ImplementationSlot.Upgraded(next);
        vm.prank(stranger);
        account.completeUpgrade();
        assertEq(account.implementation(), next);
        // The state stays, and the owner can upgrade again.
        assertEq(account.accountKey(), owner.commitment);
        assertEq(account.recoveryKey(), recoveryKey);
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.requestUpgrade, (address(implementation)))));
    }

    function test_a_cancelled_upgrade_does_not_take_effect() public {
        QuansiumAccount account = deployed("");
        assertFalse(run(account, abi.encodeCall(QuansiumAccount.cancelUpgrade, ())));
        assertEq(failure(), abi.encodeWithSelector(QuansiumAccount.NothingPending.selector));
        address next = address(newImplementation());
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.requestUpgrade, (next))));
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.cancelUpgrade, ())));
        assertTrue(
            emitted(address(account), QuansiumAccount.UpgradeCancelled.selector, bytes32(uint256(uint160(next))))
        );
        vm.warp(START + 8 days);
        vm.expectRevert(QuansiumAccount.NothingPending.selector);
        account.completeUpgrade();
    }

    function test_an_upgrade_needs_an_implementation() public {
        QuansiumAccount account = deployed("");
        address[4] memory wrong =
            [address(0), stranger, address(target), address(new AccountProxy(address(implementation)))];
        for (uint256 i = 0; i < wrong.length; ++i) {
            assertFalse(run(account, abi.encodeCall(QuansiumAccount.requestUpgrade, (wrong[i]))));
            assertEq(failure(), abi.encodeWithSelector(ImplementationSlot.InvalidImplementation.selector, wrong[i]));
        }
        // The check runs again when the upgrade takes effect.
        address next = address(newImplementation());
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.requestUpgrade, (next))));
        vm.warp(START + 7 days);
        vm.etch(next, address(target).code);
        vm.expectRevert(abi.encodeWithSelector(ImplementationSlot.InvalidImplementation.selector, next));
        account.completeUpgrade();
    }

    // Delay

    function test_a_new_delay_takes_effect_after_the_old_one() public {
        QuansiumAccount account = deployed("");
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.requestDelayChange, (3 days))));
        (uint256 pending, uint256 readyAt) = account.pendingDelayChange();
        assertEq(pending, 3 days);
        assertEq(readyAt, START + 7 days);
        assertEq(account.delay(), 7 days);
        assertFalse(run(account, abi.encodeCall(QuansiumAccount.requestDelayChange, (4 days))));
        assertEq(failure(), abi.encodeWithSelector(QuansiumAccount.AlreadyPending.selector));
        // A request keeps the delay that was in force when it was recorded.
        vm.warp(START + 6 days);
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.requestUpgrade, (address(implementation)))));

        vm.expectRevert(abi.encodeWithSelector(QuansiumAccount.NotReady.selector, readyAt));
        account.completeDelayChange();
        vm.warp(readyAt);
        vm.expectEmit(address(account));
        emit QuansiumAccount.DelaySet(3 days);
        account.completeDelayChange();
        assertEq(account.delay(), 3 days);
        (, readyAt) = account.pendingUpgrade();
        assertEq(readyAt, START + 13 days);
        vm.expectRevert(QuansiumAccount.NothingPending.selector);
        account.completeDelayChange();
    }

    function test_the_delay_stays_within_its_bounds() public {
        QuansiumAccount account = deployed("");
        uint256[4] memory wrong = [uint256(0), 3 days - 1, 30 days + 1, (1 << 32) + 7 days];
        for (uint256 i = 0; i < wrong.length; ++i) {
            assertFalse(run(account, abi.encodeCall(QuansiumAccount.requestDelayChange, (wrong[i]))));
            assertEq(failure(), abi.encodeWithSelector(QuansiumAccount.InvalidDelay.selector));
        }
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.requestDelayChange, (30 days))));
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.cancelDelayChange, ())));
        (uint256 pending, uint256 readyAt) = account.pendingDelayChange();
        assertEq(pending, 0);
        assertEq(readyAt, 0);
        assertFalse(run(account, abi.encodeCall(QuansiumAccount.cancelDelayChange, ())));
        assertEq(failure(), abi.encodeWithSelector(QuansiumAccount.NothingPending.selector));
    }

    // Messages

    function test_message_signatures_are_bound_to_purpose_and_account() public {
        QuansiumAccount account = deployed("");
        QuansiumAccount second = QuansiumAccount(factory.createAccount(owner.commitment, recoveryKey));
        bytes32 hash = keccak256("message");
        bytes memory signature = sign(owner, AccountSignatures.MESSAGE, address(account), abi.encodePacked(hash));
        assertEq(account.isValidSignature(hash, signature), bytes4(0x1626ba7e));
        assertEq(second.isValidSignature(hash, signature), bytes4(0xffffffff));
        signature = sign(owner, AccountSignatures.OPERATION, address(account), abi.encodePacked(hash));
        assertEq(account.isValidSignature(hash, signature), bytes4(0xffffffff));
        signature = sign(other, AccountSignatures.MESSAGE, address(account), abi.encodePacked(hash));
        assertEq(account.isValidSignature(hash, signature), bytes4(0xffffffff));
    }
}
