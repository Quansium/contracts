// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

/// Storage slot of ERC-1967 that holds the implementation of a proxy.
library ImplementationSlot {
    /// `keccak256("eip1967.proxy.implementation") - 1`.
    bytes32 internal constant SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    /// Event of ERC-1967.
    event Upgraded(address indexed implementation);

    error InvalidImplementation(address implementation);

    function get() internal view returns (address implementation) {
        assembly ("memory-safe") {
            implementation := sload(SLOT)
        }
    }

    /// Checks the implementation and stores it.
    function set(address implementation) internal {
        check(implementation);
        assembly ("memory-safe") {
            sstore(SLOT, implementation)
        }
        emit Upgraded(implementation);
    }

    /// Requires that the contract reports this slot through `proxiableUUID` of ERC-1822.
    /// This finds a mistake that would leave an account without an upgrade function. It does not prove that the
    /// code is safe.
    function check(address implementation) internal view {
        (bool success, bytes memory result) = implementation.staticcall(abi.encodeWithSignature("proxiableUUID()"));
        if (!success || result.length != 32 || abi.decode(result, (bytes32)) != SLOT) {
            revert InvalidImplementation(implementation);
        }
    }
}
