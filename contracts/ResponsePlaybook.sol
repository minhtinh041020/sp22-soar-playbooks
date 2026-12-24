// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./IAgentRegistry.sol";
import "./IResponsePlaybook.sol";

/// @title ResponsePlaybook (SP22 · SOAR Playbooks)
/// @notice Turns a confirmed consensus Decision into a bounded, tiered security response.
/// @dev Enforces three core invariants:
///      1. Consensus Exclusivity: only `consensusContract` may call `trigger()`.
///      2. Replay Impossible: each `decisionId` is processed at most once.
///      3. Executed-Once: each `actionId` transitions `None -> Requested -> Executed` (terminal).
contract ResponsePlaybook is IResponsePlaybook {
    address public immutable consensusContract;
    IAgentRegistry public immutable registry;

    uint256 public actionCount;
    uint256 public executedCount;
    mapping(uint256 => PlaybookAction) public actions;
    mapping(bytes32 => bool) public processedDecisions;
    mapping(ActionTier => uint256) public tierCounts;

    error ZeroAddress();
    error NotConsensus(address caller);
    error NotActiveResponder(address caller);
    error EmptyTarget();
    error InvalidSeverity(uint8 severity);
    error DecisionAlreadyProcessed(bytes32 decisionId);
    error ActionNotFound(uint256 actionId);
    error ActionAlreadyExecuted(uint256 actionId);

    modifier onlyConsensus() {
        if (msg.sender != consensusContract) revert NotConsensus(msg.sender);
        _;
    }

    modifier onlyActiveResponder() {
        if (!registry.isActive(msg.sender)) revert NotActiveResponder(msg.sender);
        _;
    }

    constructor(address _consensusContract, address _registry) {
        if (_consensusContract == address(0) || _registry == address(0)) {
            revert ZeroAddress();
        }
        consensusContract = _consensusContract;
        registry = IAgentRegistry(_registry);
    }

    /// @notice Maps confirmed severity (1..5) to bounded autonomy tier.
    function selectTier(uint8 severity) public pure returns (ActionTier) {
        if (severity < 1 || severity > 5) revert InvalidSeverity(severity);
        if (severity <= 2) return ActionTier.Monitor;
        if (severity <= 4) return ActionTier.RateLimit;
        return ActionTier.BlockIP;
    }

    /// @notice Triggered exclusively by the consensus contract on a confirmed Decision.
    function trigger(
        bytes32 decisionId,
        string calldata target,
        uint8 severity
    ) external override onlyConsensus returns (uint256 actionId) {
        if (bytes(target).length == 0) revert EmptyTarget();
        if (processedDecisions[decisionId]) {
            revert DecisionAlreadyProcessed(decisionId);
        }

        ActionTier tier = selectTier(severity);

        // Checks-Effects-Interactions: commit state updates before emitting event
        processedDecisions[decisionId] = true;
        actionId = ++actionCount;
        tierCounts[tier] += 1;
        uint64 nowTs = uint64(block.timestamp);

        actions[actionId] = PlaybookAction({
            decisionId: decisionId,
            target: target,
            severity: severity,
            tier: tier,
            state: ActionState.Requested,
            executor: address(0),
            success: false,
            resultHash: bytes32(0),
            requestedAt: nowTs,
            executedAt: 0
        });

        emit ActionRequested(decisionId, actionId, tier, target, severity, nowTs);
    }

    /// @notice Called exactly once by an active Responder after off-chain enforcement.
    function reportExecuted(
        uint256 actionId,
        bool success,
        bytes32 resultHash
    ) external override onlyActiveResponder {
        PlaybookAction storage act = actions[actionId];
        if (act.state == ActionState.None) revert ActionNotFound(actionId);
        if (act.state != ActionState.Requested) {
            revert ActionAlreadyExecuted(actionId);
        }

        uint64 nowTs = uint64(block.timestamp);
        act.state = ActionState.Executed;
        act.executor = msg.sender;
        act.success = success;
        act.resultHash = resultHash;
        act.executedAt = nowTs;
        executedCount += 1;

        emit ActionExecuted(
            act.decisionId,
            actionId,
            msg.sender,
            success,
            resultHash,
            nowTs
        );
    }

    /// @notice Returns the full PlaybookAction record for `actionId`.
    function getAction(uint256 actionId) external view returns (PlaybookAction memory) {
        return actions[actionId];
    }

    /// @notice Returns true iff `decisionId` has already triggered a playbook action.
    function isDecisionProcessed(bytes32 decisionId) external view returns (bool) {
        return processedDecisions[decisionId];
    }
}
