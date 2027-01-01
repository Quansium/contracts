// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.39;

import {ImplementationSlot} from "./ImplementationSlot.sol";

/// Proxy of ERC-1967 that holds the state of one account. It has no administrator and no function of its own.
/// The upgrade function is part of the implementation.
contract AccountProxy {
    constructor(address implementation) {
        ImplementationSlot.set(implementation);
    }

    /// Accepts HYPE without a call to the implementation, so a transfer with only 2,300 gas succeeds too.
    receive() external payable {}

    fallback() external payable {
        address implementation = ImplementationSlot.get();
        // The call ends here, so the memory of Solidity can be overwritten.
        assembly {
            calldatacopy(0, 0, calldatasize())
            let success := delegatecall(gas(), implementation, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch success
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}
