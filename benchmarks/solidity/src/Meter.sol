// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.30;

/// Measures the gas of a static call, including the cold account access.
contract Meter {
    function measure(address target, bytes calldata input)
        external
        view
        returns (uint256 used, bool success, bytes memory result)
    {
        bytes memory data = input;
        uint256 start = gasleft();
        (success, result) = target.staticcall(data);
        used = start - gasleft();
    }
}
