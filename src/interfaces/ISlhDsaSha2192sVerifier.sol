// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.39;

/// Verifier of SLH-DSA-SHA2-192s signatures as defined in FIPS 205. Accounts use it only for recovery requests.
interface ISlhDsaSha2192sVerifier {
    /// @param key Public key of 48 bytes, `PK.seed || PK.root`.
    /// @param message Message as passed to `slh_verify`.
    /// @param signature Signature of 16,224 bytes.
    /// @param context Context of `slh_verify`, at most 255 bytes.
    /// @return True only if the signature is valid.
    function verify(bytes calldata key, bytes calldata message, bytes calldata signature, bytes calldata context)
        external
        view
        returns (bool);
}
