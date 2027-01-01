// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.39;

import {IMlDsa65Verifier} from "../interfaces/IMlDsa65Verifier.sol";
import {
    _packBallCodes,
    checkPubKeyCalldata65,
    dilithiumCore1PackedCalldata65,
    dilithiumCore2Calldata65
} from "./MlDsa65Kernels.sol";
import {Shake256} from "./Shake256.sol";

/// Verifier of ML-DSA-65 signatures, FIPS 204, Algorithm 3 with Algorithm 8. It has no owner and no storage.
///
/// The caller passes the expanded public key and must know that it belongs to the signer. Accounts compare its hash with
/// their commitment. The verifier checks the length and the length words of the key, not the ranges of its coefficients.
contract MlDsa65Verifier is IMlDsa65Verifier {
    uint256 private constant SIGNATURE_LENGTH = 3309;
    /// Length of the hash of the commitment, the first part of the signature.
    uint256 private constant CHALLENGE_LENGTH = 48;
    /// Position of tr = SHAKE256(pk, 64), the last field of the expanded key.
    uint256 private constant TR_START = 38_048;
    /// Number of coefficients of the challenge that are not zero.
    uint256 private constant TAU = 49;
    uint256 private constant SHAKE256_RATE = 136;
    bytes32 private constant ONE_BLOCK = bytes32(uint256(1));

    /// The contract that computes SHAKE256. The constructor creates it, so its code is part of this contract.
    address public immutable shake256;

    error Shake256Failed();

    constructor() {
        shake256 = address(new Shake256());
    }

    /// @inheritdoc IMlDsa65Verifier
    /// @dev Malformed input returns false. The call reverts only if it runs out of gas.
    function verify(bytes calldata key, bytes calldata message, bytes calldata signature, bytes calldata context)
        external
        view
        returns (bool)
    {
        if (signature.length != SIGNATURE_LENGTH || context.length > 255 || !checkPubKeyCalldata65(key)) return false;

        (bool wellFormed, uint256[][] memory z, uint256[6] memory hints) = dilithiumCore1PackedCalldata65(signature);
        if (!wellFormed) return false;

        bytes calldata challenge = signature[:CHALLENGE_LENGTH];
        bytes memory commitment = dilithiumCore2Calldata65(key, z, _sampleInBall(challenge), hints);

        // The byte 0 marks signatures without prehash, FIPS 204, Algorithm 3. The length was checked above.
        // forge-lint: disable-next-line(unsafe-typecast)
        bytes2 prefix = bytes2(uint16(context.length));
        bytes memory mu = _shake256(bytes.concat(ONE_BLOCK, key[TR_START:], prefix, context, message), 64);
        bytes memory expected = _shake256(bytes.concat(ONE_BLOCK, mu, commitment), CHALLENGE_LENGTH);
        return keccak256(expected) == keccak256(challenge);
    }

    /// SampleInBall, FIPS 204, Algorithm 29, in the packed form of the kernels. A second block is needed with a
    /// probability of about 2^-30. In that case the sampling starts again with a longer output.
    function _sampleInBall(bytes calldata challenge) private view returns (uint256[] memory polynomial) {
        polynomial = new uint256[](64);
        for (uint256 blocks = 1;; ++blocks) {
            bytes memory stream = _shake256(bytes.concat(bytes32(blocks), challenge), blocks * SHAKE256_RATE);
            (bool complete, uint256 codes) = _drawCoefficients(stream);
            if (complete) {
                _packBallCodes(codes, polynomial);
                return polynomial;
            }
        }
    }

    /// Draws the coefficients of SampleInBall from the stream. The result is a pointer to one byte for each
    /// coefficient: 0, 1, or 2 for -1. It is not complete if the stream was too short.
    function _drawCoefficients(bytes memory stream) internal pure returns (bool complete, uint256 codes) {
        assembly ("memory-safe") {
            codes := mload(0x40)
            mstore(0x40, add(codes, 256))
            calldatacopy(codes, calldatasize(), 256)

            let position := add(stream, 32)
            let end := add(position, mload(stream))
            // The first eight bytes are the signs, with the first sign in the lowest bit.
            let signs := 0
            for { let i := 0 } lt(i, 8) { i := add(i, 1) } {
                signs := or(signs, shl(shl(3, i), byte(0, mload(add(position, i)))))
            }
            position := add(position, 8)

            let index := sub(256, TAU)
            for {} and(lt(index, 256), lt(position, end)) { position := add(position, 1) } {
                let drawn := byte(0, mload(position))
                if gt(drawn, index) { continue }
                mstore8(add(codes, index), byte(0, mload(add(codes, drawn))))
                mstore8(add(codes, drawn), add(1, and(signs, 1)))
                signs := shr(1, signs)
                index := add(index, 1)
            }
            complete := eq(index, 256)
        }
    }

    /// The first `length` bytes of SHAKE256. The input starts with the number of blocks as a word.
    function _shake256(bytes memory input, uint256 length) private view returns (bytes memory output) {
        address target = shake256;
        bool success;
        output = new bytes(length);
        assembly ("memory-safe") {
            success := staticcall(gas(), target, add(input, 32), mload(input), add(output, 32), length)
            success := and(success, iszero(lt(returndatasize(), length)))
        }
        // forge-lint: disable-next-line(require-revert-in-loop)
        if (!success) revert Shake256Failed();
    }
}
