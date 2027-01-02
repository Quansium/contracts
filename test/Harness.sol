// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.39;

import {AccountKeys} from "../src/AccountKeys.sol";
import {AccountSignatures} from "../src/AccountSignatures.sol";
import {Sha512} from "../src/Sha512.sol";
import {IMlDsa65Verifier} from "../src/interfaces/IMlDsa65Verifier.sol";
import {PackedUserOperation} from "../src/interfaces/PackedUserOperation.sol";

/// Exposes the libraries to the tests.
contract Harness {
    function commitment(bytes calldata keys) external pure returns (bytes32) {
        return AccountKeys.commitment(keys);
    }

    function recoveryKeyId(bytes calldata recoveryKey) external pure returns (bytes32) {
        return AccountKeys.recoveryKeyId(recoveryKey);
    }

    function salt(bytes32 accountKey, bytes calldata recoveryKey) external pure returns (bytes32) {
        return AccountKeys.salt(accountKey, recoveryKey);
    }

    function context(bytes14 purpose, uint256 chainId, address account) external pure returns (bytes memory) {
        return AccountSignatures.context(purpose, chainId, account);
    }

    function operationMessage(address entryPoint, PackedUserOperation calldata operation)
        external
        pure
        returns (bytes memory)
    {
        return AccountSignatures.operationMessage(entryPoint, operation);
    }

    function representative(bytes calldata ctx, bytes calldata message) external pure returns (bytes memory) {
        return AccountSignatures.representative(ctx, message);
    }

    function isValid(bytes calldata field, bytes32 accountKey, bytes calldata signedValue, IMlDsa65Verifier verifier)
        external
        view
        returns (bool)
    {
        return AccountSignatures.isValid(field, accountKey, signedValue, verifier);
    }

    function sha512(bytes calldata message) external pure returns (bytes memory) {
        return Sha512.hash(message);
    }
}

/// Stands in for the ML-DSA-65 verifier: accepts exactly the inputs that a test registered.
contract RecordedVerifier is IMlDsa65Verifier {
    mapping(bytes32 => bool) private accepted;

    function accept(bytes calldata key, bytes calldata message, bytes calldata signature, bytes calldata context)
        external
    {
        accepted[keccak256(abi.encode(key, message, signature, context))] = true;
    }

    function verify(bytes calldata key, bytes calldata message, bytes calldata signature, bytes calldata context)
        external
        view
        returns (bool)
    {
        return accepted[keccak256(abi.encode(key, message, signature, context))];
    }
}
