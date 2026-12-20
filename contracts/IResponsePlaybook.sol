// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IResponsePlaybook {
    enum ActionTier {
        None,
        Monitor,
        RateLimit,
        BlockIP
    }

    enum ActionState {
        None,
        Requested,
        Executed
    }

    struct PlaybookAction {
        bytes32 decisionId;
        string target;
        uint8 severity;
        ActionTier tier;
        ActionState state;
        address executor;
        bool success;
        bytes32 resultHash;
        uint64 requestedAt;
        uint64 executedAt;
    }

    event ActionRequested(
        bytes32 indexed decisionId,
        uint256 indexed actionId,
        ActionTier tier,
        string target,
        uint8 severity,
        uint64 requestedAt
    );

    event ActionExecuted(
        bytes32 indexed decisionId,
        uint256 indexed actionId,
        address indexed executor,
        bool success,
        bytes32 resultHash,
        uint64 executedAt
    );

    function trigger(
        bytes32 decisionId,
        string calldata target,
        uint8 severity
    ) external returns (uint256 actionId);

    function reportExecuted(
        uint256 actionId,
        bool success,
        bytes32 resultHash
    ) external;
}
