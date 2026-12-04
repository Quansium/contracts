// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.30;

import {Sha512} from "./Sha512.sol";

/// Exposes the SHA-512 library for correctness checks and gas measurement.
contract Sha512Meter {
    function digest(bytes calldata message) external pure returns (bytes memory) {
        return Sha512.hash(message);
    }
}
