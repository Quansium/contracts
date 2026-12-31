// SPDX-License-Identifier: MIT
// Derived from slhdsa-solidity, Copyright (c) 2026 SKALE Labs. See README.md in this directory for the changes.
pragma solidity 0.8.37;

import {Sha512} from "../Sha512.sol";
import {ISlhDsaSha2192sVerifier} from "../interfaces/ISlhDsaSha2192sVerifier.sol";

/// Verifier of SLH-DSA-SHA2-192s signatures as defined in FIPS 205. It has no owner and no storage.
///
/// A node is a value of n = 24 bytes, held in the upper bytes of a word whose other bytes are zero. An address is held
/// in the compressed form of section 11.2, in the upper 22 bytes of a word:
///
///     layer (1) || tree (8) || type (1) || key pair (4) || chain or height (4) || hash or index (4)
contract SlhDsaSha2192sVerifier is ISlhDsaSha2192sVerifier {
    // Parameters of FIPS 205, Table 2.
    uint256 private constant N = 24;
    uint256 private constant LAYERS = 7;
    uint256 private constant XMSS_HEIGHT = 9;
    uint256 private constant FORS_HEIGHT = 14;
    uint256 private constant FORS_TREES = 17;
    /// Chains of a WOTS+ signature: 48 for the digits of the message and 3 for the checksum.
    uint256 private constant CHAINS = 51;
    uint256 private constant MESSAGE_CHAINS = 48;

    uint256 private constant FORS_TREE_BYTES = (1 + FORS_HEIGHT) * N;
    uint256 private constant XMSS_BYTES = (CHAINS + XMSS_HEIGHT) * N;
    uint256 private constant SIGNATURE_BYTES = N + FORS_TREES * FORS_TREE_BYTES + LAYERS * XMSS_BYTES;

    // Types of an address. WOTS_HASH is 0.
    uint256 private constant WOTS_PK = 1 << 176;
    uint256 private constant TREE = 2 << 176;
    uint256 private constant FORS_TREE = 3 << 176;
    uint256 private constant FORS_ROOTS = 4 << 176;

    // Positions of the parts of an address.
    uint256 private constant LAYER = 248;
    uint256 private constant TREE_ADDRESS = 184;
    uint256 private constant KEY_PAIR = 144;
    uint256 private constant CHAIN_OR_HEIGHT = 112;
    uint256 private constant HASH_OR_INDEX = 80;

    uint256 private constant ADDRESS_BYTES = 22;
    /// Mask of a node.
    uint256 private constant NODE = 0xffffffffffffffffffffffffffffffffffffffffffffffff0000000000000000;

    /// Memory that is used again by every hash of one verification.
    struct Work {
        // Input of F: PK.seed || zeros (40) || address (22) || node (24)
        bytes f;
        // Last block of the input of H: address (22) || two nodes (48) || padding
        bytes h;
        // SHA-512 state after the first block, PK.seed || zeros (104)
        uint256[8] seedState;
        uint256[8] state;
        uint256[80] w;
        bytes k;
    }

    /// @inheritdoc ISlhDsaSha2192sVerifier
    function verify(bytes calldata key, bytes calldata message, bytes calldata signature, bytes calldata context)
        external
        view
        returns (bool)
    {
        // FIPS 205, Algorithms 24 and 20.
        if (key.length != 2 * N || signature.length != SIGNATURE_BYTES || context.length > 255) {
            return false;
        }
        (uint256 indices, uint256 tree, uint256 leaf) = _digest(key, message, signature, context);
        Work memory work = _prepare(uint256(bytes32(key[:N])));

        uint256 node = _forsKey(work, signature, indices, (tree << TREE_ADDRESS) | (leaf << KEY_PAIR));
        uint256 offset = N + FORS_TREES * FORS_TREE_BYTES;
        // Algorithm 13, ht_verify.
        for (uint256 layer = 0; layer < LAYERS; ++layer) {
            node = _xmssRoot(work, signature, offset, node, (layer << LAYER) | (tree << TREE_ADDRESS), leaf);
            leaf = tree & ((1 << XMSS_HEIGHT) - 1);
            tree >>= XMSS_HEIGHT;
            offset += XMSS_BYTES;
        }
        return node == uint256(bytes32(key[N:]));
    }

    /// The digest of the message and its parts, Algorithm 20. H_msg returns 39 bytes, which MGF1 takes from one output of SHA-512.
    /// @return indices Word whose first 238 bits are the 17 indices of the FORS trees.
    function _digest(bytes calldata key, bytes calldata message, bytes calldata signature, bytes calldata context)
        private
        pure
        returns (uint256 indices, uint256 tree, uint256 leaf)
    {
        // The length was checked by the caller.
        // forge-lint: disable-next-line(unsafe-typecast)
        bytes memory encoded = bytes.concat(bytes1(0), bytes1(uint8(context.length)), context, message);
        bytes memory inner = Sha512.hash(bytes.concat(signature[:N], key, encoded));
        bytes memory digest = Sha512.hash(bytes.concat(signature[:N], key[:N], inner, bytes4(0)));
        assembly ("memory-safe") {
            indices := mload(add(digest, 32))
            tree := and(shr(200, mload(add(digest, 62))), 0x3fffffffffffff)
            leaf := and(shr(240, mload(add(digest, 69))), 0x1ff)
        }
    }

    function _prepare(uint256 seed) private pure returns (Work memory work) {
        work.k = Sha512.roundConstants();
        work.f = bytes.concat(bytes24(bytes32(seed)), new bytes(40 + ADDRESS_BYTES + N));
        work.h = _padded(2);
        work.seedState = Sha512.initialState();
        Sha512.schedule(bytes.concat(bytes24(bytes32(seed)), new bytes(104)), 0, work.w);
        Sha512.compress(work.seedState, work.w, work.k);
    }

    /// Blocks for an address and some nodes, with the padding of a message that starts with one more block.
    function _padded(uint256 nodes) private pure returns (bytes memory) {
        uint256 length = ADDRESS_BYTES + nodes * N;
        uint256 zeros = 127 - ((length + 16) % 128);
        // The longest input has 1,374 bytes.
        // forge-lint: disable-next-line(unsafe-typecast)
        bytes16 bits = bytes16(uint128((128 + length) * 8));
        return bytes.concat(new bytes(length), bytes1(0x80), new bytes(zeros), bits);
    }

    // FORS

    /// Algorithm 17, fors_pkFromSig.
    function _forsKey(Work memory work, bytes calldata signature, uint256 indices, uint256 position)
        private
        view
        returns (uint256)
    {
        bytes memory roots = _padded(FORS_TREES);
        for (uint256 i = 0; i < FORS_TREES; ++i) {
            uint256 index = (i << FORS_HEIGHT) | (indices >> (256 - FORS_HEIGHT));
            indices <<= FORS_HEIGHT;
            uint256 offset = N + i * FORS_TREE_BYTES;
            uint256 leaf = _f(work, position | FORS_TREE | (index << HASH_OR_INDEX), _node(signature, offset));
            _store(roots, i, _climb(work, signature, offset + N, leaf, position | FORS_TREE, index, FORS_HEIGHT));
        }
        return _t(work, roots, position | FORS_ROOTS);
    }

    // XMSS and WOTS+

    /// Algorithm 11, xmss_pkFromSig.
    function _xmssRoot(
        Work memory work,
        bytes calldata signature,
        uint256 offset,
        uint256 message,
        uint256 position,
        uint256 leaf
    ) private view returns (uint256) {
        uint256 key = _wotsKey(work, signature, offset, message, position | (leaf << KEY_PAIR));
        return _climb(work, signature, offset + CHAINS * N, key, position | TREE, leaf, XMSS_HEIGHT);
    }

    /// Algorithm 8, wots_pkFromSig.
    function _wotsKey(Work memory work, bytes calldata signature, uint256 offset, uint256 message, uint256 position)
        private
        view
        returns (uint256)
    {
        bytes memory ends = _padded(CHAINS);
        uint256 checksum = 0;
        for (uint256 i = 0; i < CHAINS; ++i) {
            uint256 digit;
            if (i < MESSAGE_CHAINS) {
                digit = (message >> (252 - 4 * i)) & 15;
                checksum += 15 - digit;
            } else {
                // The three digits of the checksum, the highest one first.
                digit = (checksum >> (4 * (CHAINS - 1 - i))) & 15;
            }
            uint256 start = _node(signature, offset + i * N);
            _store(ends, i, _chain(work, start, digit, position | (i << CHAIN_OR_HEIGHT)));
        }
        return _t(work, ends, position | WOTS_PK);
    }

    /// Algorithm 5, chain, from the step of the digit to the end.
    function _chain(Work memory work, uint256 node, uint256 step, uint256 position) private view returns (uint256) {
        for (; step < 15; ++step) {
            node = _f(work, position | (step << HASH_OR_INDEX), node);
        }
        return node;
    }

    /// Computes the root of a Merkle tree from a leaf and its authentication path.
    /// @param offset Position of the path in the signature.
    /// @param index Index of the leaf. For FORS it counts the leaves of all trees.
    function _climb(
        Work memory work,
        bytes calldata signature,
        uint256 offset,
        uint256 node,
        uint256 position,
        uint256 index,
        uint256 height
    ) private pure returns (uint256) {
        for (uint256 level = 1; level <= height; ++level) {
            uint256 sibling = _node(signature, offset);
            offset += N;
            (uint256 left, uint256 right) = index & 1 == 0 ? (node, sibling) : (sibling, node);
            index >>= 1;
            node = _h(work, position | (level << CHAIN_OR_HEIGHT) | (index << HASH_OR_INDEX), left, right);
        }
        return node;
    }

    // Hash functions of section 11.2.2

    /// F, with SHA-256.
    function _f(Work memory work, uint256 position, uint256 node) private view returns (uint256 result) {
        bytes memory input = work.f;
        assembly ("memory-safe") {
            mstore(add(input, 96), position)
            mstore(add(input, 118), or(node, and(mload(add(input, 118)), not(NODE))))
            // The precompile fails only if the gas runs out.
            // forge-lint: disable-next-line(require-revert-in-loop)
            if iszero(staticcall(gas(), 2, add(input, 32), 110, 0, 32)) { revert(0, 0) }
            result := and(mload(0), NODE)
        }
    }

    /// H, with SHA-512.
    function _h(Work memory work, uint256 position, uint256 left, uint256 right) private pure returns (uint256) {
        bytes memory input = work.h;
        assembly ("memory-safe") {
            mstore(add(input, 32), position)
            mstore(add(input, 54), left)
            // Keeps the byte 0x80 that follows the second node.
            mstore(add(input, 78), or(right, shl(56, 0x80)))
        }
        return _sha512(work, input);
    }

    /// T, with SHA-512, for the nodes that `_store` wrote into the input.
    function _t(Work memory work, bytes memory input, uint256 position) private pure returns (uint256) {
        assembly ("memory-safe") {
            let start := add(input, 32)
            // The 10 bytes after the address belong to the first node.
            mstore(start, or(position, and(mload(start), 0xffffffffffffffffffff)))
        }
        return _sha512(work, input);
    }

    /// SHA-512 of the block with PK.seed and the padded input, truncated to a node.
    function _sha512(Work memory work, bytes memory input) private pure returns (uint256 node) {
        uint256[8] memory state = work.state;
        uint256[8] memory seedState = work.seedState;
        assembly ("memory-safe") {
            mcopy(state, seedState, 256)
        }
        for (uint256 offset = 0; offset < input.length; offset += 128) {
            Sha512.schedule(input, offset, work.w);
            Sha512.compress(state, work.w, work.k);
        }
        assembly ("memory-safe") {
            node := or(or(shl(192, mload(state)), shl(128, mload(add(state, 32)))), shl(64, mload(add(state, 64))))
        }
    }

    // Access to nodes

    /// Node at a position of the signature, whose length was checked.
    function _node(bytes calldata signature, uint256 offset) private pure returns (uint256 node) {
        assembly ("memory-safe") {
            node := and(calldataload(add(signature.offset, offset)), NODE)
        }
    }

    /// Writes a node into the input of T.
    function _store(bytes memory input, uint256 index, uint256 node) private pure {
        assembly ("memory-safe") {
            let target := add(add(input, 54), mul(index, 24))
            mstore(target, or(node, and(mload(target), not(NODE))))
        }
    }
}
