// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {QuansiumAccount} from "../src/QuansiumAccount.sol";
import {AccountFactory} from "../src/AccountFactory.sol";
import {AccountKeys} from "../src/AccountKeys.sol";
import {AccountProxy} from "../src/AccountProxy.sol";
import {ImplementationSlot} from "../src/ImplementationSlot.sol";
import {AccountFixture} from "./AccountFixture.sol";

/// Answers `proxiableUUID` with given bytes, as a result or as an error.
contract Answer {
    bytes private answer;
    bool private fails;

    constructor(bytes memory newAnswer, bool newFails) {
        answer = newAnswer;
        fails = newFails;
    }

    fallback() external {
        bytes memory result = answer;
        bool failed = fails;
        assembly ("memory-safe") {
            if failed { revert(add(result, 32), mload(result)) }
            return(add(result, 32), mload(result))
        }
    }
}

contract AccountFactoryTest is AccountFixture {
    function test_the_address_follows_the_specification() public {
        bytes32 codeHash = keccak256(abi.encodePacked(type(AccountProxy).creationCode, abi.encode(implementation)));
        bytes32 salt = harness.salt(owner.commitment, recoveryKey);
        bytes32 hash = keccak256(abi.encodePacked(bytes1(0xff), address(factory), salt, codeHash));
        address expected = address(uint160(uint256(hash)));

        assertEq(factory.PROXY_CODE_HASH(), codeHash);
        assertEq(factory.addressOf(owner.commitment, recoveryKey), expected);
        assertEq(expected.code.length, 0);
        assertEq(factory.createAccount(owner.commitment, recoveryKey), expected);
        assertGt(expected.code.length, 0);
    }

    function test_the_address_depends_on_every_initial_setting() public {
        address account = factory.addressOf(owner.commitment, recoveryKey);
        assertNotEq(account, factory.addressOf(owner.commitment, ""));
        assertNotEq(account, factory.addressOf(other.commitment, recoveryKey));
        AccountFactory second = new AccountFactory(address(newImplementation()));
        assertNotEq(factory.PROXY_CODE_HASH(), second.PROXY_CODE_HASH());
    }

    function test_a_new_account_has_the_initial_settings() public {
        address expected = factory.addressOf(owner.commitment, recoveryKey);
        vm.expectEmit(address(factory));
        emit AccountFactory.AccountCreated(expected);
        vm.expectEmit(expected);
        emit ImplementationSlot.Upgraded(address(implementation));
        vm.expectEmit(expected);
        emit QuansiumAccount.DelaySet(7 days);
        vm.expectEmit(expected);
        emit QuansiumAccount.AccountKeySet(owner.commitment);
        vm.expectEmit(expected);
        emit QuansiumAccount.RecoveryKeySet(harness.recoveryKeyId(recoveryKey));
        vm.prank(stranger);
        QuansiumAccount account = QuansiumAccount(factory.createAccount(owner.commitment, recoveryKey));

        assertEq(account.accountKey(), owner.commitment);
        assertEq(account.recoveryKey(), recoveryKey);
        assertEq(account.recoveryCounter(), 0);
        assertEq(account.delay(), 7 days);
        assertEq(account.implementation(), address(implementation));
        assertEq(account.ENTRY_POINT(), address(ENTRY_POINT));
    }

    function test_an_account_without_a_recovery_key() public {
        QuansiumAccount account = QuansiumAccount(factory.createAccount(owner.commitment, ""));
        assertEq(account.recoveryKey(), "");
        vm.expectRevert(QuansiumAccount.NoRecoveryKey.selector);
        account.requestRecovery(0, other.commitment, new bytes(16_224));
    }

    function test_a_second_call_changes_nothing() public {
        QuansiumAccount account = deployed("");
        assertTrue(run(account, abi.encodeCall(QuansiumAccount.rotateAccountKey, (other.commitment))));
        vm.recordLogs();
        assertEq(factory.createAccount(owner.commitment, ""), address(account));
        assertEq(vm.getRecordedLogs().length, 0);
        assertEq(account.accountKey(), other.commitment);
    }

    function test_an_account_is_initialized_only_once() public {
        QuansiumAccount account = deployed("");
        vm.expectRevert(QuansiumAccount.AlreadyInitialized.selector);
        account.initialize(other.commitment, "");
        vm.expectRevert(QuansiumAccount.AlreadyInitialized.selector);
        implementation.initialize(other.commitment, "");
        assertEq(implementation.accountKey(), 0);
    }

    function test_wrong_initial_settings_are_rejected() public {
        vm.expectRevert(AccountKeys.InvalidRecoveryKeyLength.selector);
        factory.createAccount(owner.commitment, new bytes(47));
        vm.expectRevert(AccountKeys.InvalidRecoveryKeyLength.selector);
        factory.createAccount(owner.commitment, new bytes(49));
        vm.expectRevert(QuansiumAccount.InvalidAccountKey.selector);
        factory.createAccount(0, "");
    }

    function test_a_factory_needs_an_implementation() public {
        bytes32 slot = ImplementationSlot.SLOT;
        address[7] memory wrong = [
            address(0),
            address(target),
            address(deployed("")),
            address(new Answer(abi.encode(slot), true)),
            address(new Answer(abi.encode(slot, 0), false)),
            address(new Answer(abi.encodePacked(bytes31(slot)), false)),
            address(new Answer(abi.encode(~slot), false))
        ];
        // The right answer is accepted.
        new AccountFactory(address(new Answer(abi.encode(slot), false)));
        for (uint256 i = 0; i < wrong.length; ++i) {
            vm.expectRevert(abi.encodeWithSelector(ImplementationSlot.InvalidImplementation.selector, wrong[i]));
            new AccountFactory(wrong[i]);
        }
    }

    function test_the_storage_slots_follow_their_standards() public {
        assertEq(ImplementationSlot.SLOT, bytes32(uint256(keccak256("eip1967.proxy.implementation")) - 1));
        // ERC-7201. The first item of the state is the account key.
        bytes32 id = bytes32(uint256(keccak256("quansium.storage.Account")) - 1);
        bytes32 location = keccak256(abi.encode(id)) & ~bytes32(uint256(0xff));
        assertEq(vm.load(address(deployed("")), location), owner.commitment);
    }
}
