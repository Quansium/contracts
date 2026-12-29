// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {Shake256} from "../../src/mldsa/Shake256.sol";
import {Vectors} from "../Vectors.sol";

contract Shake256Test is Vectors {
    address private shake256;

    function setUp() public {
        shake256 = address(new Shake256());
    }

    function hash(uint256 blocks, bytes memory message) private view returns (bytes memory output) {
        bool success;
        (success, output) = shake256.staticcall(abi.encodePacked(blocks, message));
        assertTrue(success);
    }

    function test_outputs_match_hashlib() public view {
        string memory json = load("shake256", 0);
        bytes[] memory messages = vm.parseJsonBytesArray(json, ".messages");
        bytes[] memory outputs = vm.parseJsonBytesArray(json, ".outputs");
        assertEq(messages.length, 308);
        for (uint256 i = 0; i < messages.length; ++i) {
            assertEq(hash(3, messages[i]), outputs[i]);
        }
    }

    function test_the_number_of_blocks_sets_the_length() public view {
        bytes memory three = hash(3, "abc");
        assertEq(hash(0, "abc").length, 0);
        for (uint256 blocks = 1; blocks < 3; ++blocks) {
            bytes memory output = hash(blocks, "abc");
            assertEq(output.length, 136 * blocks);
            for (uint256 i = 0; i < output.length; ++i) {
                assertEq(output[i], three[i]);
            }
        }
    }

    function test_an_input_without_the_number_of_blocks_reverts() public view {
        (bool success,) = shake256.staticcall(new bytes(31));
        assertFalse(success);
    }
}
