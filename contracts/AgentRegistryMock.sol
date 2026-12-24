// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./IAgentRegistry.sol";

/// @title AgentRegistryMock
/// @notice Minimal registry mock used for local and CI integration testing of SP22.
contract AgentRegistryMock is IAgentRegistry {
    address public immutable registrar;
    mapping(address => bool) private _active;

    error NotRegistrar();

    event AgentStatusUpdated(address indexed agent, bool active);

    constructor() {
        registrar = msg.sender;
    }

    function setActive(address agent, bool ok) external {
        if (msg.sender != registrar) revert NotRegistrar();
        _active[agent] = ok;
        emit AgentStatusUpdated(agent, ok);
    }

    function isActive(address agent) external view override returns (bool) {
        return _active[agent];
    }
}
