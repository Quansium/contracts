// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.30;

import {Sha512} from "./Sha512.sol";

interface IMlDsa65Verifier {
    function verify(bytes calldata pk, bytes calldata m, bytes calldata signature, bytes calldata ctx)
        external
        view
        returns (bool);
}

/// Verification of id-MLDSA65-ECDSA-P256-SHA512 as defined in RFC 10073, for measurement.
/// The ML-DSA-65 component is verified by an external verifier that takes the expanded key.
contract CompositeMlDsa65P256 {
    bytes32 private constant PREFIX = "CompositeAlgorithmSignatures2025";
    bytes private constant LABEL = "COMPSIG-MLDSA65-ECDSA-P256-SHA512";
    uint256 private constant MLDSA_SIGNATURE_BYTES = 3309;
    address private constant P256VERIFY = address(0x100);

    IMlDsa65Verifier public immutable mldsa;

    constructor(IMlDsa65Verifier verifier) {
        mldsa = verifier;
    }

    /// Returns true only if both component signatures are valid for the message and context.
    function verify(
        bytes calldata mldsaKey,
        bytes calldata p256Key,
        bytes calldata message,
        bytes calldata context,
        bytes calldata signature
    ) external view returns (bool) {
        if (context.length > 255 || p256Key.length != 64 || signature.length <= MLDSA_SIGNATURE_BYTES) {
            return false;
        }
        bytes memory representative = messageRepresentative(message, context);
        (bool parsed, uint256 r, uint256 s) = parseSignature(signature[MLDSA_SIGNATURE_BYTES:]);
        if (!parsed || !verifyP256(representative, r, s, p256Key)) {
            return false;
        }
        return mldsa.verify(mldsaKey, representative, signature[:MLDSA_SIGNATURE_BYTES], LABEL);
    }

    /// M' = Prefix || Label || len(ctx) || ctx || SHA-512(M). The caller checks the length of the context.
    function messageRepresentative(bytes calldata message, bytes calldata context) private pure returns (bytes memory) {
        // The length fits into one byte, see verify. Only the context has a variable length.
        // forge-lint: disable-next-line(unsafe-typecast,encode-packed-collision)
        return abi.encodePacked(PREFIX, LABEL, uint8(context.length), context, Sha512.hash(message));
    }

    function verifyP256(bytes memory representative, uint256 r, uint256 s, bytes calldata key)
        private
        view
        returns (bool)
    {
        (bool success, bytes memory result) = P256VERIFY.staticcall(abi.encodePacked(sha256(representative), r, s, key));
        return success && result.length == 32 && abi.decode(result, (uint256)) == 1;
    }

    /// Strict DER decoding of ECDSA-Sig-Value.
    function parseSignature(bytes calldata der) private pure returns (bool, uint256, uint256) {
        if (der.length < 8 || der.length > 72 || der[0] != 0x30 || uint8(der[1]) != der.length - 2) {
            return (false, 0, 0);
        }
        (bool validR, uint256 r, uint256 next) = parseInteger(der, 2);
        if (!validR) {
            return (false, 0, 0);
        }
        (bool validS, uint256 s, uint256 end) = parseInteger(der, next);
        if (!validS || end != der.length) {
            return (false, 0, 0);
        }
        return (true, r, s);
    }

    function parseInteger(bytes calldata der, uint256 offset)
        private
        pure
        returns (bool valid, uint256 value, uint256 end)
    {
        if (offset + 2 > der.length || der[offset] != 0x02) {
            return (false, 0, 0);
        }
        uint256 length = uint8(der[offset + 1]);
        uint256 start = offset + 2;
        end = start + length;
        if (length == 0 || length > 33 || end > der.length) {
            return (false, 0, 0);
        }
        uint8 first = uint8(der[start]);
        if (first & 0x80 != 0) {
            return (false, 0, 0);
        }
        if (first == 0) {
            if (length == 1 || uint8(der[start + 1]) & 0x80 == 0) {
                return (false, 0, 0);
            }
        } else if (length == 33) {
            return (false, 0, 0);
        }
        if (length == 33) {
            start += 1;
        }
        value = uint256(bytes32(der[start:end])) >> (8 * (32 - (end - start)));
        valid = true;
    }
}
