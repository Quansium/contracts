// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {QuansiumAccount} from "../src/QuansiumAccount.sol";
import {AccountFactory} from "../src/AccountFactory.sol";
import {AccountSignatures} from "../src/AccountSignatures.sol";
import {IMlDsa65Verifier} from "../src/interfaces/IMlDsa65Verifier.sol";
import {ISlhDsaSha2192sVerifier} from "../src/interfaces/ISlhDsaSha2192sVerifier.sol";
import {PackedUserOperation} from "../src/interfaces/PackedUserOperation.sol";
import {Vm} from "forge-std/Vm.sol";
import {Harness, RecordedVerifier} from "./Harness.sol";
import {Vectors} from "./Vectors.sol";

interface IEntryPoint {
    error FailedOp(uint256 opIndex, string reason);
    error FailedOpWithRevert(uint256 opIndex, string reason, bytes inner);

    event UserOperationEvent(
        bytes32 indexed userOpHash,
        address indexed sender,
        address indexed paymaster,
        uint256 nonce,
        bool success,
        uint256 actualGasCost,
        uint256 actualGasUsed
    );

    function handleOps(PackedUserOperation[] calldata ops, address payable beneficiary) external;
    function getNonce(address sender, uint192 key) external view returns (uint256);
    function balanceOf(address account) external view returns (uint256);
    function depositTo(address account) external payable;
    function withdrawTo(address payable withdrawAddress, uint256 withdrawAmount) external;
    function senderCreator() external view returns (address);
    function getUserOpHash(PackedUserOperation calldata userOp) external view returns (bytes32);
}

/// Contract that the accounts call.
contract Target {
    uint256 public value;
    address public caller;

    error Refused(uint256 value);

    function set(uint256 newValue) external payable {
        value = newValue;
        caller = msg.sender;
    }

    function refuse(uint256 refused) external pure {
        revert Refused(refused);
    }
}

/// Accounts behind the code of the EntryPoint 0.9 from Elysium testnet.
///
/// The ECDSA component of every signature is real. The ML-DSA-65 and the SLH-DSA component are accepted only for the
/// exact inputs that a test signed. Signatures of Core with the real ML-DSA-65 verifier are checked in
/// `AccountCore.t.sol`.
abstract contract AccountFixture is Vectors {
    struct Signer {
        uint256 p256Key;
        bytes keys;
        bytes32 commitment;
    }

    IEntryPoint internal constant ENTRY_POINT = IEntryPoint(0x433709009B8330FDa32311DF1C2AFA402eD8D009);
    bytes internal constant LABEL = "COMPSIG-MLDSA65-ECDSA-P256-SHA512";
    uint256 internal constant START = 1_800_000_000;
    uint256 internal constant FEE = 1 gwei;

    address internal bundler = makeAddr("bundler");
    address payable internal beneficiary = payable(makeAddr("beneficiary"));
    address internal stranger = makeAddr("stranger");

    Harness internal harness;
    RecordedVerifier internal mldsa;
    RecordedVerifier internal slhdsa;
    QuansiumAccount internal implementation;
    AccountFactory internal factory;
    Target internal target;
    Signer internal owner;
    Signer internal other;
    bytes internal recoveryKey;
    Vm.Log[] internal operationLogs;

    function setUp() public virtual {
        // The precompile for P-256 exists since Osaka. The contracts themselves are compiled for Prague.
        vm.setEvmVersion("osaka");
        vm.chainId(99_801);
        vm.warp(START);
        string memory json = vm.readFile("test/vectors/generated/entrypoint.json");
        vm.etch(address(ENTRY_POINT), vm.parseJsonBytes(json, ".entryPoint"));
        vm.etch(ENTRY_POINT.senderCreator(), vm.parseJsonBytes(json, ".senderCreator"));

        harness = new Harness();
        mldsa = new RecordedVerifier();
        slhdsa = new RecordedVerifier();
        implementation = newImplementation();
        factory = new AccountFactory(address(implementation));
        target = new Target();
        owner = signer("owner");
        other = signer("other");
        recoveryKey = abi.encodePacked(keccak256("recovery"), bytes16(keccak256("key")));
    }

    function newImplementation() internal returns (QuansiumAccount) {
        return new QuansiumAccount(IMlDsa65Verifier(address(mldsa)), ISlhDsaSha2192sVerifier(address(slhdsa)));
    }

    function signer(string memory name) internal returns (Signer memory result) {
        (, result.p256Key) = makeAddrAndKey(name);
        (uint256 x, uint256 y) = vm.publicKeyP256(result.p256Key);
        bytes memory expanded = new bytes(38_112);
        bytes32 id = keccak256(bytes(name));
        assembly ("memory-safe") {
            mstore(add(expanded, 32), id)
        }
        result.keys = abi.encodePacked(expanded, bytes1(0x04), x, y);
        result.commitment = harness.commitment(result.keys);
    }

    /// Account that exists and holds 10 HYPE.
    function deployed(bytes memory recovery) internal returns (QuansiumAccount account) {
        account = QuansiumAccount(factory.createAccount(owner.commitment, recovery));
        vm.deal(address(account), 10 ether);
    }

    function sign(Signer memory by, bytes14 purpose, address account, bytes memory message)
        internal
        returns (bytes memory)
    {
        bytes memory signedValue = harness.representative(harness.context(purpose, block.chainid, account), message);
        bytes memory component = new bytes(3309);
        bytes32 digest = keccak256(signedValue);
        assembly ("memory-safe") {
            mstore(add(component, 32), digest)
        }
        bytes memory expanded = new bytes(38_112);
        for (uint256 i = 0; i < 32; ++i) {
            expanded[i] = by.keys[i];
        }
        mldsa.accept(expanded, signedValue, component, LABEL);
        (bytes32 r, bytes32 s) = vm.signP256(by.p256Key, sha256(signedValue));
        return abi.encodePacked(bytes1(0x01), by.keys, component, der(r, s));
    }

    function der(bytes32 r, bytes32 s) internal pure returns (bytes memory) {
        bytes memory body = abi.encodePacked(derInteger(r), derInteger(s));
        // forge-lint: disable-next-line(unsafe-typecast)
        return abi.encodePacked(bytes1(0x30), uint8(body.length), body);
    }

    function derInteger(bytes32 value) private pure returns (bytes memory result) {
        uint256 start;
        while (value[start] == 0) {
            ++start;
        }
        for (uint256 i = start; i < 32; ++i) {
            result = abi.encodePacked(result, value[i]);
        }
        if (uint8(value[start]) >= 0x80) {
            result = abi.encodePacked(bytes1(0), result);
        }
        // forge-lint: disable-next-line(unsafe-typecast)
        result = abi.encodePacked(bytes1(0x02), uint8(result.length), result);
    }

    function unsigned(address account, bytes memory callData) internal view returns (PackedUserOperation memory) {
        return PackedUserOperation({
            sender: account,
            nonce: ENTRY_POINT.getNonce(account, 0),
            initCode: "",
            callData: callData,
            accountGasLimits: bytes32(abi.encodePacked(uint128(30_000_000), uint128(2_000_000))),
            preVerificationGas: 100_000,
            gasFees: bytes32(abi.encodePacked(uint128(FEE), uint128(FEE))),
            paymasterAndData: "",
            signature: ""
        });
    }

    function signOperation(PackedUserOperation memory operation, Signer memory by, bytes14 purpose) internal {
        bytes memory message = harness.operationMessage(address(ENTRY_POINT), operation);
        operation.signature = sign(by, purpose, operation.sender, message);
    }

    /// Sends an operation through the EntryPoint.
    /// @return success Whether the call of the account succeeded.
    function submit(PackedUserOperation memory operation) internal returns (bool success) {
        PackedUserOperation[] memory operations = new PackedUserOperation[](1);
        operations[0] = operation;
        vm.recordLogs();
        vm.prank(bundler, bundler);
        ENTRY_POINT.handleOps(operations, beneficiary);
        Vm.Log[] memory recorded = vm.getRecordedLogs();
        delete operationLogs;
        for (uint256 i = 0; i < recorded.length; ++i) {
            operationLogs.push(recorded[i]);
        }
        for (uint256 i = 0; i < operationLogs.length; ++i) {
            if (operationLogs[i].topics[0] == IEntryPoint.UserOperationEvent.selector) {
                (, success,,) = abi.decode(operationLogs[i].data, (uint256, bool, uint256, uint256));
                return success;
            }
        }
        revert("no operation event");
    }

    /// Signs with the owner and submits. The purpose is the one that the account expects.
    function run(QuansiumAccount account, bytes memory callData) internal returns (bool) {
        return runAs(owner, account, callData);
    }

    function runAs(Signer memory by, QuansiumAccount account, bytes memory callData) internal returns (bool) {
        PackedUserOperation memory operation = unsigned(address(account), callData);
        bytes4 selector = bytes4(callData);
        bool execution =
            selector == QuansiumAccount.execute.selector || selector == QuansiumAccount.executeBatch.selector;
        signOperation(operation, by, execution ? AccountSignatures.OPERATION : AccountSignatures.CONFIGURATION);
        return submit(operation);
    }

    /// Submits an operation that the validation refuses with the failure value of ERC-4337.
    function expectRefused(PackedUserOperation memory operation) internal {
        PackedUserOperation[] memory operations = new PackedUserOperation[](1);
        operations[0] = operation;
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        vm.prank(bundler, bundler);
        ENTRY_POINT.handleOps(operations, beneficiary);
    }

    /// Submits an operation whose validation ends with an error of the account.
    function expectReverted(PackedUserOperation memory operation, bytes memory inner) internal {
        PackedUserOperation[] memory operations = new PackedUserOperation[](1);
        operations[0] = operation;
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOpWithRevert.selector, 0, "AA23 reverted", inner));
        vm.prank(bundler, bundler);
        ENTRY_POINT.handleOps(operations, beneficiary);
    }

    /// Whether the last operation emitted an event of the account with this first topic and second topic.
    function emitted(address by, bytes32 selector, bytes32 topic) internal view returns (bool) {
        for (uint256 i = 0; i < operationLogs.length; ++i) {
            if (
                operationLogs[i].emitter == by && operationLogs[i].topics[0] == selector
                    && operationLogs[i].topics.length > 1 && operationLogs[i].topics[1] == topic
            ) {
                return true;
            }
        }
        return false;
    }

    /// Reason with which the last operation failed inside the account.
    function failure() internal view returns (bytes memory) {
        bytes32 selector = keccak256("UserOperationRevertReason(bytes32,address,uint256,bytes)");
        for (uint256 i = 0; i < operationLogs.length; ++i) {
            if (operationLogs[i].topics[0] == selector) {
                (, bytes memory reason) = abi.decode(operationLogs[i].data, (uint256, bytes));
                return reason;
            }
        }
        return "";
    }

    function recoverySignature(address account, uint64 counter, bytes32 newKey) internal returns (bytes memory result) {
        result = new bytes(16_224);
        bytes memory message = abi.encodePacked(counter, newKey);
        bytes32 digest = keccak256(abi.encodePacked(account, message));
        assembly ("memory-safe") {
            mstore(add(result, 32), digest)
        }
        bytes memory ctx = abi.encodePacked("QUANSIUM-REC-1", uint64(block.chainid), account);
        slhdsa.accept(recoveryKey, message, result, ctx);
    }

    /// Records a recovery request for the key `other`, sent by a stranger.
    function requestRecovery(QuansiumAccount account) internal {
        uint64 counter = account.recoveryCounter();
        bytes memory signature = recoverySignature(address(account), counter, other.commitment);
        vm.prank(stranger);
        account.requestRecovery(counter, other.commitment, signature);
    }
}
