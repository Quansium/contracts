// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {Test} from "forge-std/Test.sol";
import {AccountSignatures} from "../src/AccountSignatures.sol";
import {PackedUserOperation} from "../src/interfaces/PackedUserOperation.sol";

/// Access to the test vectors of Core, split by `scripts/split_vectors.py`.
abstract contract Vectors is Test {
    string private constant DIRECTORY = "test/vectors/generated/";

    function count(string memory group) internal view returns (uint256) {
        return vm.parseJsonUint(vm.readFile(string.concat(DIRECTORY, "counts.json")), string.concat(".", group));
    }

    function load(string memory group, uint256 index) internal view returns (string memory) {
        return vm.readFile(string.concat(DIRECTORY, group, "-", vm.toString(index), ".json"));
    }

    function hexValue(string memory json, string memory key) internal pure returns (bytes memory) {
        return vm.parseJsonBytes(json, key);
    }

    function word(string memory json, string memory key) internal pure returns (bytes32) {
        bytes memory value = hexValue(json, key);
        require(value.length == 32, "not a word");
        return bytes32(value);
    }

    function addressValue(string memory json, string memory key) internal pure returns (address) {
        bytes memory value = hexValue(json, key);
        require(value.length == 20, "not an address");
        return address(bytes20(value));
    }

    function chainId(string memory json) internal pure returns (uint256) {
        return vm.parseUint(vm.parseJsonString(json, ".chainId"));
    }

    function text(string memory json, string memory key) internal pure returns (string memory) {
        return vm.parseJsonString(json, key);
    }

    function equal(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }

    function purpose(string memory json) internal pure returns (bytes14) {
        string memory name = text(json, ".purpose");
        if (equal(name, "operation")) return AccountSignatures.OPERATION;
        if (equal(name, "configuration")) return AccountSignatures.CONFIGURATION;
        require(equal(name, "message"), "unknown purpose");
        return AccountSignatures.MESSAGE;
    }

    function operation(string memory json) internal pure returns (PackedUserOperation memory) {
        return PackedUserOperation({
            sender: addressValue(json, ".operation.sender"),
            nonce: uint256(word(json, ".operation.nonce")),
            initCode: hexValue(json, ".operation.initCode"),
            callData: hexValue(json, ".operation.callData"),
            accountGasLimits: word(json, ".operation.accountGasLimits"),
            preVerificationGas: uint256(word(json, ".operation.preVerificationGas")),
            gasFees: word(json, ".operation.gasFees"),
            paymasterAndData: hexValue(json, ".operation.paymasterAndData"),
            signature: ""
        });
    }
}
