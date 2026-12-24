// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./IAgentRegistry.sol";
import "./IResponsePlaybook.sol";

/// @title AlertConsensusMock
/// @notice Layer-2 alert voting mock simulating quorum confirmation before triggering SP22 ResponsePlaybook.
contract AlertConsensusMock {
    enum ReportState {
        None,
        Open,
        Confirmed,
        Rejected
    }

    struct Alert {
        address reporter;
        string target;
        uint8 severity;
        bytes32 evidenceHash;
        uint16 confirmations;
        uint16 rejections;
        ReportState state;
    }

    address public immutable owner;
    IAgentRegistry public immutable registry;
    uint16 public immutable quorum;
    IResponsePlaybook public playbook;

    uint256 public alertCount;
    mapping(uint256 => Alert) public alerts;
    mapping(uint256 => mapping(address => bool)) public hasVoted;

    error NotOwner();
    error PlaybookAlreadySet();
    error PlaybookNotSet();
    error ZeroAddress();
    error InvalidQuorum();
    error EmptyTarget();
    error NotActiveAgent();
    error InvalidSeverity();
    error NotOpen();
    error ReporterCannotVote();
    error AlreadyVoted();

    event AlertReported(
        uint256 indexed id,
        address indexed reporter,
        string target,
        uint8 severity,
        bytes32 evidenceHash
    );
    event AlertConfirmed(uint256 indexed id, bytes32 indexed decisionId, uint256 actionId);
    event AlertRejected(uint256 indexed id);

    modifier onlyActive() {
        if (!registry.isActive(msg.sender)) revert NotActiveAgent();
        _;
    }

    constructor(address _registry, uint16 _quorum) {
        if (_registry == address(0)) revert ZeroAddress();
        if (_quorum == 0) revert InvalidQuorum();
        owner = msg.sender;
        registry = IAgentRegistry(_registry);
        quorum = _quorum;
    }

    /// @notice One-time binding to the ResponsePlaybook contract.
    function setPlaybook(address _playbook) external {
        if (msg.sender != owner) revert NotOwner();
        if (address(playbook) != address(0)) revert PlaybookAlreadySet();
        if (_playbook == address(0)) revert ZeroAddress();
        playbook = IResponsePlaybook(_playbook);
    }

    /// @notice Active Sentinel submits a new alert for quorum review.
    function report(
        string calldata target,
        uint8 severity,
        bytes32 evidenceHash
    ) external onlyActive returns (uint256 id) {
        if (bytes(target).length == 0) revert EmptyTarget();
        if (severity < 1 || severity > 5) revert InvalidSeverity();

        id = ++alertCount;
        alerts[id] = Alert({
            reporter: msg.sender,
            target: target,
            severity: severity,
            evidenceHash: evidenceHash,
            confirmations: 0,
            rejections: 0,
            state: ReportState.Open
        });

        emit AlertReported(id, msg.sender, target, severity, evidenceHash);
    }

    /// @notice Active Analyst votes to confirm or reject an open alert.
    /// @dev Triggers ResponsePlaybook.trigger() iff confirmations reach quorum.
    function vote(uint256 id, bool confirm) external onlyActive {
        if (address(playbook) == address(0)) revert PlaybookNotSet();
        Alert storage a = alerts[id];
        if (a.state != ReportState.Open) revert NotOpen();
        if (msg.sender == a.reporter) revert ReporterCannotVote();
        if (hasVoted[id][msg.sender]) revert AlreadyVoted();

        hasVoted[id][msg.sender] = true;

        if (confirm) {
            if (++a.confirmations >= quorum) {
                a.state = ReportState.Confirmed;
                bytes32 decisionId = keccak256(
                    abi.encode(id, a.target, a.severity, a.evidenceHash)
                );
                uint256 actionId = playbook.trigger(decisionId, a.target, a.severity);
                emit AlertConfirmed(id, decisionId, actionId);
            }
        } else {
            if (++a.rejections >= quorum) {
                a.state = ReportState.Rejected;
                emit AlertRejected(id);
            }
        }
    }
}
