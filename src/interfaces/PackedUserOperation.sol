// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.39;

/// User operation as the EntryPoint passes it to an account, as defined in ERC-4337.
struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    bytes32 accountGasLimits;
    uint256 preVerificationGas;
    bytes32 gasFees;
    bytes paymasterAndData;
    bytes signature;
}
