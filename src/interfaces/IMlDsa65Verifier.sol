// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.39;

/// Verifier of ML-DSA-65 signatures as defined in FIPS 204. Accounts call every verifier through this interface.
interface IMlDsa65Verifier {
    /// @param key Expanded public key of 38,112 bytes, as defined in the specification of account keys.
    /// @param message Message as passed to ML-DSA.Verify.
    /// @param signature Signature of 3,309 bytes.
    /// @param context Context of ML-DSA, at most 255 bytes.
    /// @return True only if the signature is valid.
    function verify(bytes calldata key, bytes calldata message, bytes calldata signature, bytes calldata context)
        external
        view
        returns (bool);
}
