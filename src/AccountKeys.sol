// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

/// Commitments and identifiers of the keys of an account, version 1 of the specification of account keys.
library AccountKeys {
    /// Length of the expanded ML-DSA-65 key `K`.
    uint256 internal constant EXPANDED_KEY_BYTES = 38_112;
    /// Length of the uncompressed P-256 public key `Q`.
    uint256 internal constant P256_KEY_BYTES = 65;
    /// Length of the SLH-DSA-SHA2-192s public key `R`.
    uint256 internal constant RECOVERY_KEY_BYTES = 48;

    error InvalidRecoveryKeyLength();

    /// Account key commitment `C`.
    /// @param keys `K || Q`, which stand next to each other in the signature field.
    function commitment(bytes calldata keys) internal pure returns (bytes32) {
        return sha256(abi.encodePacked("QUANSIUM-KEY-1", keys));
    }

    /// Identifier of a recovery key in the recovery key event.
    function recoveryKeyId(bytes memory recoveryKey) internal pure returns (bytes32) {
        if (recoveryKey.length != RECOVERY_KEY_BYTES) {
            revert InvalidRecoveryKeyLength();
        }
        return sha256(abi.encodePacked("QUANSIUM-RID-1", recoveryKey));
    }

    /// Salt of the account address, which commits to the initial settings.
    /// @param recoveryKey Recovery key of 48 bytes, or an empty value for an account without one.
    function salt(bytes32 accountKey, bytes memory recoveryKey) internal pure returns (bytes32) {
        if (recoveryKey.length == 0) {
            return sha256(abi.encodePacked("QUANSIUM-ACC-1", accountKey, uint8(0)));
        }
        if (recoveryKey.length != RECOVERY_KEY_BYTES) {
            revert InvalidRecoveryKeyLength();
        }
        return sha256(abi.encodePacked("QUANSIUM-ACC-1", accountKey, uint8(1), recoveryKey));
    }
}
