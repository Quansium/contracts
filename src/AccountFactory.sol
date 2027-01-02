// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.39;

import {QuansiumAccount} from "./QuansiumAccount.sol";
import {AccountKeys} from "./AccountKeys.sol";
import {AccountProxy} from "./AccountProxy.sol";
import {ImplementationSlot} from "./ImplementationSlot.sol";

/// Creates accounts of one implementation. The address of an account commits to the factory, the implementation and the
/// initial keys. The contract has no owner, and any party can call it.
contract AccountFactory {
    /// Implementation of new accounts.
    address public immutable IMPLEMENTATION;
    /// `keccak256(proxyCreationCode)` in the computation of the address.
    bytes32 public immutable PROXY_CODE_HASH;

    /// Shows that this factory created the account. The initial keys follow in the events of the account.
    event AccountCreated(address indexed account);

    // The check rejects the zero address too.
    // forge-lint: disable-next-line(missing-zero-check)
    constructor(address implementation) {
        ImplementationSlot.check(implementation);
        IMPLEMENTATION = implementation;
        PROXY_CODE_HASH = keccak256(bytes.concat(type(AccountProxy).creationCode, abi.encode(implementation)));
    }

    /// Creates the account, or returns its address if it exists.
    /// @param accountKey Commitment to the account key.
    /// @param recoveryKey Recovery key of 48 bytes, or an empty value for an account without one.
    function createAccount(bytes32 accountKey, bytes calldata recoveryKey) external returns (address account) {
        bytes32 salt = AccountKeys.salt(accountKey, recoveryKey);
        account = _addressOf(salt);
        if (account.code.length != 0) {
            return account;
        }
        emit AccountCreated(account);
        AccountProxy proxy = new AccountProxy{salt: salt}(IMPLEMENTATION);
        QuansiumAccount(address(proxy)).initialize(accountKey, recoveryKey);
    }

    /// Address of the account with these initial keys, whether it exists or not.
    function addressOf(bytes32 accountKey, bytes calldata recoveryKey) external view returns (address) {
        return _addressOf(AccountKeys.salt(accountKey, recoveryKey));
    }

    function _addressOf(bytes32 salt) private view returns (address) {
        bytes32 hash = keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, PROXY_CODE_HASH));
        return address(uint160(uint256(hash)));
    }
}
