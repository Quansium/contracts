// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {AccountKeys} from "./AccountKeys.sol";
import {AccountSignatures} from "./AccountSignatures.sol";
import {ImplementationSlot} from "./ImplementationSlot.sol";
import {IMlDsa65Verifier} from "./interfaces/IMlDsa65Verifier.sol";
import {ISlhDsaSha2192sVerifier} from "./interfaces/ISlhDsaSha2192sVerifier.sol";
import {PackedUserOperation} from "./interfaces/PackedUserOperation.sol";

/// Implementation of a Quansium account for the EntryPoint 0.9 of ERC-4337.
///
/// Every operation needs a hybrid signature of ML-DSA-65 and ECDSA P-256. Calls to other contracts and changes of the
/// configuration are signed for different purposes, so an application that asks for a call never gets a change of the
/// keys, the delay or the code.
///
/// An account is a proxy that delegates to this contract. The contract has no owner and no administrator.
contract QuansiumAccount {
    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    struct PendingRecovery {
        bytes32 accountKey;
        uint64 readyAt;
    }

    struct PendingUpgrade {
        address implementation;
        uint64 readyAt;
    }

    struct PendingDelay {
        uint32 delay;
        uint64 readyAt;
    }

    /// State of an account. A pending change exists if its `readyAt` is not zero.
    /// @custom:storage-location erc7201:quansium.storage.Account
    struct State {
        bytes32 accountKey;
        bytes32 recoveryKeySeed;
        // The recovery key has 48 bytes: 32 in the slot above and 16 here.
        bytes16 recoveryKeyEnd;
        bool hasRecoveryKey;
        uint32 delay;
        uint64 recoveryCounter;
        PendingRecovery recovery;
        PendingUpgrade upgrade;
        PendingDelay delayChange;
    }

    /// `keccak256(abi.encode(uint256(keccak256("quansium.storage.Account")) - 1)) & ~bytes32(uint256(0xff))`.
    bytes32 private constant STATE_LOCATION = 0x444ab0296471e3ad97e25bd550bb02b28a640adbdb7adfa40525ea88104a3100;

    /// Canonical address of the EntryPoint 0.9.
    address public constant ENTRY_POINT = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;

    uint256 public constant MIN_DELAY = 3 days;
    uint256 public constant MAX_DELAY = 30 days;
    uint32 public constant INITIAL_DELAY = 7 days;

    /// Label of the context of recovery requests.
    bytes14 private constant RECOVERY = "QUANSIUM-REC-1";
    uint256 private constant RECOVERY_SIGNATURE_BYTES = 16_224;

    bytes4 private constant VALID_MESSAGE = 0x1626ba7e;
    bytes4 private constant INVALID_MESSAGE = 0xffffffff;
    uint256 private constant SIG_VALIDATION_FAILED = 1;

    IMlDsa65Verifier public immutable ML_DSA_65_VERIFIER;
    ISlhDsaSha2192sVerifier public immutable SLH_DSA_SHA2_192S_VERIFIER;
    /// Address of this contract, which differs from `address(this)` when an account delegates to it.
    address private immutable SELF = address(this);

    event AccountKeySet(bytes32 indexed commitment);
    event RecoveryKeySet(bytes32 indexed id);
    event DelaySet(uint256 delay);
    event RecoveryRequested(bytes32 indexed accountKey, uint256 readyAt);
    event RecoveryCancelled(bytes32 indexed accountKey);
    event RecoveryCompleted(bytes32 indexed accountKey);
    event UpgradeRequested(address indexed implementation, uint256 readyAt);
    event UpgradeCancelled(address indexed implementation);
    event DelayChangeRequested(uint256 delay, uint256 readyAt);
    event DelayChangeCancelled(uint256 delay);

    error AlreadyInitialized();
    error NotEntryPoint();
    error NotAnAccountFunction(bytes4 selector);
    error CallToAccount();
    error InvalidAccountKey();
    error NoRecoveryKey();
    error InvalidDelay();
    error InvalidRecoveryCounter();
    error InvalidRecoverySignature();
    error AlreadyPending();
    error NothingPending();
    error NotReady(uint256 readyAt);
    error OnlyImplementation();

    modifier onlyEntryPoint() {
        _requireEntryPoint();
        _;
    }

    constructor(IMlDsa65Verifier mlDsa65Verifier, ISlhDsaSha2192sVerifier slhDsaSha2192sVerifier) {
        ML_DSA_65_VERIFIER = mlDsa65Verifier;
        SLH_DSA_SHA2_192S_VERIFIER = slhDsaSha2192sVerifier;
        // The implementation counts as initialized and has no key, so it cannot be used as an account.
        _state().delay = INITIAL_DELAY;
    }

    /// Sets the initial keys. The factory calls it in the transaction that creates the proxy.
    /// @param recoveryKey_ Recovery key of 48 bytes, or an empty value for an account without one.
    function initialize(bytes32 accountKey_, bytes calldata recoveryKey_) external {
        State storage state = _state();
        if (state.delay != 0) {
            revert AlreadyInitialized();
        }
        state.delay = INITIAL_DELAY;
        emit DelaySet(INITIAL_DELAY);
        _setAccountKey(accountKey_);
        if (recoveryKey_.length != 0) {
            _setRecoveryKey(recoveryKey_);
        }
    }

    // Validation

    /// Validation of ERC-4337. A signature that is not valid gives the failure value instead of an error.
    function validateUserOp(PackedUserOperation calldata operation, bytes32, uint256 missingAccountFunds)
        external
        onlyEntryPoint
        returns (uint256 validationData)
    {
        bytes14 purpose = _purposeOf(operation.callData);
        bytes memory message = AccountSignatures.operationMessage(ENTRY_POINT, operation);
        if (!_isValid(purpose, message, operation.signature)) {
            validationData = SIG_VALIDATION_FAILED;
        }
        if (missingAccountFunds != 0) {
            // The EntryPoint checks its balance itself, so the result is not needed.
            (bool paid,) = ENTRY_POINT.call{value: missingAccountFunds}("");
            paid;
        }
    }

    /// Message signatures of ERC-1271.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        return _isValid(AccountSignatures.MESSAGE, abi.encodePacked(hash), signature) ? VALID_MESSAGE : INVALID_MESSAGE;
    }

    // Execution, signed with the purpose for operations

    /// Calls another contract or sends HYPE. An error of the call is passed on.
    function execute(address target, uint256 value, bytes calldata data) external onlyEntryPoint {
        _call(target, value, data);
    }

    /// Makes several calls. If one of them fails, none takes effect.
    function executeBatch(Call[] calldata calls) external onlyEntryPoint {
        // The calls take effect together or not at all, so an error ends the whole batch.
        for (uint256 i = 0; i < calls.length; ++i) {
            _call(calls[i].target, calls[i].value, calls[i].data);
        }
    }

    // Configuration, signed with the purpose for configuration changes

    /// Replaces the account key at once and cancels every pending change, so nothing that a holder of the old key
    /// requested takes effect later. The recovery key stays.
    function rotateAccountKey(bytes32 newAccountKey) external onlyEntryPoint {
        State storage state = _state();
        if (state.recovery.readyAt != 0) {
            _clearRecovery(state);
            ++state.recoveryCounter;
        }
        _clearUpgradeAndDelayChange(state);
        _setAccountKey(newAccountKey);
    }

    /// Adds or replaces the recovery key, or removes it if the value is empty. A pending recovery request is cancelled.
    function setRecoveryKey(bytes calldata newRecoveryKey) external onlyEntryPoint {
        State storage state = _state();
        if (state.recovery.readyAt != 0) {
            _clearRecovery(state);
        }
        // One step covers the change of the key and the cancellation: no earlier request stays valid.
        ++state.recoveryCounter;
        if (newRecoveryKey.length != 0) {
            _setRecoveryKey(newRecoveryKey);
            return;
        }
        if (!state.hasRecoveryKey) {
            revert NoRecoveryKey();
        }
        state.hasRecoveryKey = false;
        state.recoveryKeySeed = 0;
        state.recoveryKeyEnd = 0;
        emit RecoveryKeySet(0);
    }

    /// Cancels a pending recovery request.
    function cancelRecovery() external onlyEntryPoint {
        State storage state = _state();
        if (state.recovery.readyAt == 0) {
            revert NothingPending();
        }
        _clearRecovery(state);
        ++state.recoveryCounter;
    }

    /// Requests a new implementation, which takes effect after the delay.
    function requestUpgrade(address newImplementation) external onlyEntryPoint {
        State storage state = _state();
        if (state.upgrade.readyAt != 0) {
            revert AlreadyPending();
        }
        ImplementationSlot.check(newImplementation);
        uint64 readyAt = _readyAt(state);
        state.upgrade = PendingUpgrade(newImplementation, readyAt);
        emit UpgradeRequested(newImplementation, readyAt);
    }

    /// Cancels a pending upgrade.
    function cancelUpgrade() external onlyEntryPoint {
        State storage state = _state();
        if (state.upgrade.readyAt == 0) {
            revert NothingPending();
        }
        _clearUpgrade(state);
    }

    /// Requests another delay, which takes effect after the current one.
    function requestDelayChange(uint256 newDelay) external onlyEntryPoint {
        State storage state = _state();
        if (state.delayChange.readyAt != 0) {
            revert AlreadyPending();
        }
        if (newDelay < MIN_DELAY || newDelay > MAX_DELAY) {
            revert InvalidDelay();
        }
        uint64 readyAt = _readyAt(state);
        // The value was checked above.
        // forge-lint: disable-next-line(unsafe-typecast)
        state.delayChange = PendingDelay(uint32(newDelay), readyAt);
        emit DelayChangeRequested(newDelay, readyAt);
    }

    /// Cancels a pending change of the delay.
    function cancelDelayChange() external onlyEntryPoint {
        State storage state = _state();
        if (state.delayChange.readyAt == 0) {
            revert NothingPending();
        }
        _clearDelayChange(state);
    }

    // Open to any party

    /// Records a recovery request that is signed with the recovery key.
    /// @param counter Recovery counter of the account at the time of signing.
    function requestRecovery(uint64 counter, bytes32 newAccountKey, bytes calldata signature) external {
        State storage state = _state();
        if (!state.hasRecoveryKey) {
            revert NoRecoveryKey();
        }
        if (state.recovery.readyAt != 0) {
            revert AlreadyPending();
        }
        if (counter != state.recoveryCounter) {
            revert InvalidRecoveryCounter();
        }
        if (newAccountKey == 0) {
            revert InvalidAccountKey();
        }
        if (
            signature.length != RECOVERY_SIGNATURE_BYTES
                || !SLH_DSA_SHA2_192S_VERIFIER.verify(
                    _recoveryKey(state),
                    abi.encodePacked(counter, newAccountKey),
                    signature,
                    AccountSignatures.context(RECOVERY, block.chainid, address(this))
                )
        ) {
            revert InvalidRecoverySignature();
        }
        uint64 readyAt = _readyAt(state);
        state.recovery = PendingRecovery(newAccountKey, readyAt);
        emit RecoveryRequested(newAccountKey, readyAt);
    }

    /// Replaces the account key after the delay and cancels the other pending changes.
    function completeRecovery() external {
        State storage state = _state();
        _requireReady(state.recovery.readyAt);
        bytes32 newAccountKey = state.recovery.accountKey;
        delete state.recovery;
        ++state.recoveryCounter;
        _clearUpgradeAndDelayChange(state);
        emit RecoveryCompleted(newAccountKey);
        _setAccountKey(newAccountKey);
    }

    /// Replaces the implementation after the delay. A pending recovery request holds it back.
    function completeUpgrade() external {
        State storage state = _state();
        _requireReady(state.upgrade.readyAt);
        _requireNoRecovery(state);
        address newImplementation = state.upgrade.implementation;
        delete state.upgrade;
        ImplementationSlot.set(newImplementation);
    }

    /// Applies a new delay after the current one. A pending recovery request holds it back.
    function completeDelayChange() external {
        State storage state = _state();
        _requireReady(state.delayChange.readyAt);
        _requireNoRecovery(state);
        uint32 newDelay = state.delayChange.delay;
        delete state.delayChange;
        state.delay = newDelay;
        emit DelaySet(newDelay);
    }

    // Views

    /// Commitment to the account key.
    function accountKey() external view returns (bytes32) {
        return _state().accountKey;
    }

    /// Recovery key of 48 bytes, or an empty value.
    function recoveryKey() external view returns (bytes memory) {
        State storage state = _state();
        return state.hasRecoveryKey ? _recoveryKey(state) : bytes("");
    }

    /// Counter that the next recovery request must contain.
    function recoveryCounter() external view returns (uint64) {
        return _state().recoveryCounter;
    }

    /// Delay of recovery, upgrades and changes of the delay, in seconds.
    function delay() external view returns (uint256) {
        return _state().delay;
    }

    /// New account key and the time from which it can be completed, or zeros.
    function pendingRecovery() external view returns (bytes32 newAccountKey, uint256 readyAt) {
        PendingRecovery storage pending = _state().recovery;
        return (pending.accountKey, pending.readyAt);
    }

    /// New implementation and the time from which it can be completed, or zeros.
    function pendingUpgrade() external view returns (address newImplementation, uint256 readyAt) {
        PendingUpgrade storage pending = _state().upgrade;
        return (pending.implementation, pending.readyAt);
    }

    /// New delay and the time from which it can be completed, or zeros.
    function pendingDelayChange() external view returns (uint256 newDelay, uint256 readyAt) {
        PendingDelay storage pending = _state().delayChange;
        return (pending.delay, pending.readyAt);
    }

    /// Implementation that the account uses.
    function implementation() external view returns (address) {
        return ImplementationSlot.get();
    }

    /// Slot of the implementation, as defined in ERC-1822. An account does not answer, because a proxy that delegates
    /// to another proxy would not work.
    function proxiableUUID() external view returns (bytes32) {
        if (address(this) != SELF) {
            revert OnlyImplementation();
        }
        return ImplementationSlot.SLOT;
    }

    // Internal functions

    function _state() private pure returns (State storage state) {
        assembly ("memory-safe") {
            state.slot := STATE_LOCATION
        }
    }

    function _requireEntryPoint() private view {
        if (msg.sender != ENTRY_POINT) {
            revert NotEntryPoint();
        }
    }

    /// Selects the purpose from the function that the operation calls. Other functions are rejected.
    function _purposeOf(bytes calldata callData) private pure returns (bytes14) {
        // Missing bytes are read as zeros, and no function of the account has such an identifier.
        // forge-lint: disable-next-line(unsafe-typecast)
        bytes4 selector = bytes4(callData);
        if (selector == this.execute.selector || selector == this.executeBatch.selector) {
            return AccountSignatures.OPERATION;
        }
        if (
            selector == this.rotateAccountKey.selector || selector == this.setRecoveryKey.selector
                || selector == this.cancelRecovery.selector || selector == this.requestUpgrade.selector
                || selector == this.cancelUpgrade.selector || selector == this.requestDelayChange.selector
                || selector == this.cancelDelayChange.selector
        ) {
            return AccountSignatures.CONFIGURATION;
        }
        revert NotAnAccountFunction(selector);
    }

    function _isValid(bytes14 purpose, bytes memory message, bytes calldata signature) private view returns (bool) {
        bytes memory ctx = AccountSignatures.context(purpose, block.chainid, address(this));
        return AccountSignatures.isValid(
            signature, _state().accountKey, AccountSignatures.representative(ctx, message), ML_DSA_65_VERIFIER
        );
    }

    function _call(address target, uint256 value, bytes calldata data) private {
        if (target == address(this)) {
            // forge-lint: disable-next-line(require-revert-in-loop)
            revert CallToAccount();
        }
        // The owner signed the target and the value.
        // forge-lint: disable-next-line(calls-loop, arbitrary-send-eth)
        (bool success, bytes memory result) = target.call{value: value}(data);
        if (!success) {
            assembly ("memory-safe") {
                // forge-lint: disable-next-line(require-revert-in-loop)
                revert(add(result, 32), mload(result))
            }
        }
    }

    function _setAccountKey(bytes32 newAccountKey) private {
        if (newAccountKey == 0) {
            revert InvalidAccountKey();
        }
        _state().accountKey = newAccountKey;
        emit AccountKeySet(newAccountKey);
    }

    function _setRecoveryKey(bytes calldata newRecoveryKey) private {
        // Checks the length of the key.
        bytes32 id = AccountKeys.recoveryKeyId(newRecoveryKey);
        State storage state = _state();
        state.hasRecoveryKey = true;
        state.recoveryKeySeed = bytes32(newRecoveryKey[:32]);
        state.recoveryKeyEnd = bytes16(newRecoveryKey[32:]);
        emit RecoveryKeySet(id);
    }

    function _recoveryKey(State storage state) private view returns (bytes memory) {
        return abi.encodePacked(state.recoveryKeySeed, state.recoveryKeyEnd);
    }

    function _clearRecovery(State storage state) private {
        emit RecoveryCancelled(state.recovery.accountKey);
        delete state.recovery;
    }

    function _clearUpgrade(State storage state) private {
        emit UpgradeCancelled(state.upgrade.implementation);
        delete state.upgrade;
    }

    function _clearDelayChange(State storage state) private {
        emit DelayChangeCancelled(state.delayChange.delay);
        delete state.delayChange;
    }

    function _clearUpgradeAndDelayChange(State storage state) private {
        if (state.upgrade.readyAt != 0) {
            _clearUpgrade(state);
        }
        if (state.delayChange.readyAt != 0) {
            _clearDelayChange(state);
        }
    }

    function _readyAt(State storage state) private view returns (uint64) {
        // Seconds since 1970 fit into 64 bits.
        // forge-lint: disable-next-line(unsafe-typecast)
        return uint64(block.timestamp + state.delay);
    }

    function _requireReady(uint64 readyAt) private view {
        if (readyAt == 0) {
            revert NothingPending();
        }
        // The delay has at least 3 days, so an error of some seconds does not matter.
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp < readyAt) {
            revert NotReady(readyAt);
        }
    }

    function _requireNoRecovery(State storage state) private view {
        if (state.recovery.readyAt != 0) {
            revert AlreadyPending();
        }
    }
}
