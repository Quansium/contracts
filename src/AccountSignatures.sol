// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {AccountKeys} from "./AccountKeys.sol";
import {Sha512} from "./Sha512.sol";
import {IMlDsa65Verifier} from "./interfaces/IMlDsa65Verifier.sol";
import {PackedUserOperation} from "./interfaces/PackedUserOperation.sol";

/// Hybrid signatures of an account, version 1 of the specification of account signatures.
/// A signature is valid only if its ML-DSA-65 component and its ECDSA P-256 component are both valid.
library AccountSignatures {
    /// Labels of the purposes. A signature for one purpose is never valid for another one.
    bytes14 internal constant OPERATION = "QUANSIUM-OPS-1";
    bytes14 internal constant CONFIGURATION = "QUANSIUM-CFG-1";
    bytes14 internal constant MESSAGE = "QUANSIUM-MSG-1";

    /// Prefix and label of id-MLDSA65-ECDSA-P256-SHA512 in RFC 10073.
    bytes32 private constant PREFIX = "CompositeAlgorithmSignatures2025";
    bytes private constant LABEL = "COMPSIG-MLDSA65-ECDSA-P256-SHA512";

    address private constant P256_VERIFY = address(0x100);

    /// The signature field is `u8(1) || K || Q || mldsaSignature || ecdsaSignature`.
    uint256 private constant KEYS_START = 1;
    uint256 private constant P256_KEY_START = KEYS_START + AccountKeys.EXPANDED_KEY_BYTES;
    uint256 private constant MLDSA_START = P256_KEY_START + AccountKeys.P256_KEY_BYTES;
    uint256 private constant ECDSA_START = MLDSA_START + 3309;
    uint256 private constant MIN_ECDSA_BYTES = 8;
    uint256 private constant MAX_ECDSA_BYTES = 72;

    /// Value at the end of `paymasterAndData` that marks a paymaster signature in EntryPoint 0.9.
    bytes8 private constant PAYMASTER_SIGNATURE_MAGIC = 0x22e325a297439656;
    /// Paymaster address, its two gas limits, the length of the signature and the magic value.
    uint256 private constant MIN_PAYMASTER_WITH_SIGNATURE = 62;

    error ChainIdTooLarge();
    error FieldTooLong();
    error InvalidPaymasterSignatureLength();

    /// Context `ctx`, which names the purpose, the chain and the account.
    function context(bytes14 purpose, uint256 chainId, address account) internal pure returns (bytes memory) {
        if (chainId > type(uint64).max) {
            revert ChainIdTooLarge();
        }
        // The value was checked above.
        // forge-lint: disable-next-line(unsafe-typecast)
        return abi.encodePacked(purpose, uint64(chainId), account);
    }

    /// Message `M` of a user operation.
    function operationMessage(address entryPoint, PackedUserOperation calldata operation)
        internal
        pure
        returns (bytes memory)
    {
        bytes memory head = abi.encodePacked(
            uint8(1),
            entryPoint,
            operation.nonce,
            operation.accountGasLimits,
            operation.preVerificationGas,
            operation.gasFees
        );
        bytes memory paymaster = signedPaymasterData(operation.paymasterAndData);
        return bytes.concat(
            head,
            length32(operation.initCode.length),
            operation.initCode,
            length32(operation.callData.length),
            operation.callData,
            length32(paymaster.length),
            paymaster
        );
    }

    /// Representative `M'` of RFC 10073, which both components sign.
    function representative(bytes memory ctx, bytes memory message) internal pure returns (bytes memory) {
        // The context of an account has 42 bytes, so its length fits into one byte.
        // forge-lint: disable-next-line(unsafe-typecast)
        return bytes.concat(PREFIX, LABEL, bytes1(uint8(ctx.length)), ctx, Sha512.hash(message));
    }

    /// Checks a signature field against the stored commitment of the account key.
    /// @return False for every signature that is not valid, also if its encoding is wrong.
    function isValid(bytes calldata field, bytes32 commitment, bytes memory signedValue, IMlDsa65Verifier verifier)
        internal
        view
        returns (bool)
    {
        if (
            field.length < ECDSA_START + MIN_ECDSA_BYTES || field.length > ECDSA_START + MAX_ECDSA_BYTES
                || field[0] != 0x01 || field[P256_KEY_START] != 0x04
        ) {
            return false;
        }
        (bool parsed, uint256 r, uint256 s) = parseEcdsa(field[ECDSA_START:]);
        if (!parsed || AccountKeys.commitment(field[KEYS_START:MLDSA_START]) != commitment) {
            return false;
        }
        if (!isValidP256(sha256(signedValue), r, s, field[P256_KEY_START + 1:MLDSA_START])) {
            return false;
        }
        return verifier.verify(field[KEYS_START:P256_KEY_START], signedValue, field[MLDSA_START:ECDSA_START], LABEL);
    }

    /// Part of `paymasterAndData` that EntryPoint 0.9 includes in its operation hash.
    function signedPaymasterData(bytes calldata data) private pure returns (bytes memory) {
        uint256 length = data.length;
        if (length < MIN_PAYMASTER_WITH_SIGNATURE || bytes8(data[length - 8:]) != PAYMASTER_SIGNATURE_MAGIC) {
            return data;
        }
        uint256 signatureLength = uint16(bytes2(data[length - 10:length - 8]));
        if (signatureLength == 0) {
            return data;
        }
        if (signatureLength > length - MIN_PAYMASTER_WITH_SIGNATURE) {
            revert InvalidPaymasterSignatureLength();
        }
        return bytes.concat(data[:length - 10 - signatureLength], PAYMASTER_SIGNATURE_MAGIC);
    }

    function length32(uint256 length) private pure returns (bytes4) {
        if (length > type(uint32).max) {
            revert FieldTooLong();
        }
        // The value was checked above.
        // forge-lint: disable-next-line(unsafe-typecast)
        return bytes4(uint32(length));
    }

    /// The precompile of RIP-7212 and EIP-7951 returns 1 for a valid signature and no data otherwise.
    /// It rejects `r` and `s` outside of `[1, n - 1]` and keys that are not on the curve.
    function isValidP256(bytes32 digest, uint256 r, uint256 s, bytes calldata coordinates) private view returns (bool) {
        (bool success, bytes memory result) = P256_VERIFY.staticcall(abi.encodePacked(digest, r, s, coordinates));
        return success && result.length == 32 && abi.decode(result, (uint256)) == 1;
    }

    /// Minimal DER encoding of `ECDSA-Sig-Value`.
    function parseEcdsa(bytes calldata der) private pure returns (bool valid, uint256 r, uint256 s) {
        if (der[0] != 0x30 || uint8(der[1]) != der.length - 2) {
            return (false, 0, 0);
        }
        uint256 end;
        (valid, r, end) = parseInteger(der, 2);
        if (!valid) {
            return (false, 0, 0);
        }
        (valid, s, end) = parseInteger(der, end);
        if (!valid || end != der.length) {
            return (false, 0, 0);
        }
    }

    /// Reads a positive INTEGER of at most 32 bytes without unnecessary leading zeros.
    function parseInteger(bytes calldata der, uint256 offset)
        private
        pure
        returns (bool valid, uint256 value, uint256 end)
    {
        if (offset + 2 >= der.length || der[offset] != 0x02) {
            return (false, 0, 0);
        }
        uint256 length = uint8(der[offset + 1]);
        uint256 start = offset + 2;
        end = start + length;
        if (length == 0 || length > 33 || end > der.length) {
            return (false, 0, 0);
        }
        uint8 first = uint8(der[start]);
        if (first == 0) {
            // A leading zero is allowed only in front of a byte whose highest bit is set, so zero itself is rejected.
            if (length == 1 || uint8(der[start + 1]) < 0x80) {
                return (false, 0, 0);
            }
            start += 1;
        } else if (first >= 0x80 || length == 33) {
            return (false, 0, 0);
        }
        value = uint256(bytes32(der[start:end])) >> (8 * (32 - (end - start)));
        valid = true;
    }
}
