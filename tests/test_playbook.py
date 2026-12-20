from pathlib import Path
import pytest
import solcx
from web3 import Web3, EthereumTesterProvider
from web3.exceptions import ContractLogicError
from eth_tester.exceptions import TransactionFailed

REVERT_ERRORS = (ContractLogicError, TransactionFailed)
CONTRACTS_DIR = Path(__file__).resolve().parent.parent / "contracts"

MOCK_REGISTRY_SOL = '''
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract MockRegistry {
    mapping(address => bool) public active;
    function setActive(address a, bool ok) external { active[a] = ok; }
    function isActive(address a) external view returns (bool) { return active[a]; }
}
'''


@pytest.fixture(scope="module")
def compiled():
    solcx.install_solc("0.8.24")
    solcx.set_solc_version("0.8.24")

    playbook_out = solcx.compile_files(
        [str(CONTRACTS_DIR / "ResponsePlaybook.sol")],
        output_values=["abi", "bin"],
        solc_version="0.8.24",
        evm_version="paris",
        base_path=str(CONTRACTS_DIR),
        allow_paths=str(CONTRACTS_DIR),
    )
    reg_out = solcx.compile_source(
        MOCK_REGISTRY_SOL,
        output_values=["abi", "bin"],
        solc_version="0.8.24",
        evm_version="paris",
    )

    pb_key = [k for k in playbook_out if k.endswith(":ResponsePlaybook")][0]
    reg_key = [k for k in reg_out if k.endswith(":MockRegistry")][0]
    return playbook_out[pb_key], reg_out[reg_key]


@pytest.fixture()
def env(compiled):
    pb_art, reg_art = compiled
    w3 = Web3(EthereumTesterProvider())
    deployer, consensus, responder, attacker = w3.eth.accounts[:4]

    Reg = w3.eth.contract(abi=reg_art["abi"], bytecode=reg_art["bin"])
    reg_tx = Reg.constructor().transact({"from": deployer})
    reg_addr = w3.eth.wait_for_transaction_receipt(reg_tx).contractAddress
    registry = w3.eth.contract(address=reg_addr, abi=reg_art["abi"])
    registry.functions.setActive(responder, True).transact({"from": deployer})

    PB = w3.eth.contract(abi=pb_art["abi"], bytecode=pb_art["bin"])
    pb_tx = PB.constructor(consensus, reg_addr).transact({"from": deployer})
    pb_addr = w3.eth.wait_for_transaction_receipt(pb_tx).contractAddress
    playbook = w3.eth.contract(address=pb_addr, abi=pb_art["abi"])

    return w3, playbook, consensus, responder, attacker


@pytest.mark.parametrize("severity,expected_tier", [(1, 1), (2, 1), (3, 2), (4, 2), (5, 3)])
def test_tier_selection(env, severity, expected_tier):
    w3, playbook, consensus, _, _ = env
    decision_id = Web3.keccak(text=f"decision-sev-{severity}")
    tx = playbook.functions.trigger(decision_id, "203.0.113.9", severity).transact({"from": consensus})
    receipt = w3.eth.wait_for_transaction_receipt(tx)
    logs = playbook.events.ActionRequested().process_receipt(receipt)

    assert len(logs) == 1
    assert logs[0]["args"]["tier"] == expected_tier
    assert logs[0]["args"]["target"] == "203.0.113.9"


def test_invalid_severity_reverts(env):
    _, playbook, consensus, _, _ = env
    for bad_sev in (0, 6):
        decision_id = Web3.keccak(text=f"bad-sev-{bad_sev}")
        with pytest.raises(REVERT_ERRORS):
            playbook.functions.trigger(decision_id, "203.0.113.9", bad_sev).transact({"from": consensus})


def test_only_consensus_can_trigger(env):
    _, playbook, _, responder, attacker = env
    decision_id = Web3.keccak(text="unauth-trigger")
    for bad_caller in (responder, attacker):
        with pytest.raises(REVERT_ERRORS):
            playbook.functions.trigger(decision_id, "203.0.113.9", 5).transact({"from": bad_caller})


def test_replay_impossible(env):
    w3, playbook, consensus, _, _ = env
    decision_id = Web3.keccak(text="decision-once")
    tx = playbook.functions.trigger(decision_id, "203.0.113.9", 3).transact({"from": consensus})
    assert w3.eth.wait_for_transaction_receipt(tx).status == 1

    with pytest.raises(REVERT_ERRORS):
        playbook.functions.trigger(decision_id, "203.0.113.9", 3).transact({"from": consensus})


def test_executed_once_and_active_responder_only(env):
    w3, playbook, consensus, responder, attacker = env
    decision_id = Web3.keccak(text="decision-exec")
    tx = playbook.functions.trigger(decision_id, "203.0.113.9", 5).transact({"from": consensus})
    receipt = w3.eth.wait_for_transaction_receipt(tx)
    action_id = playbook.events.ActionRequested().process_receipt(receipt)[0]["args"]["actionId"]
    result_hash = Web3.keccak(text="iptables-rule-applied")

    with pytest.raises(REVERT_ERRORS):
        playbook.functions.reportExecuted(action_id, True, result_hash).transact({"from": attacker})

    exec_tx = playbook.functions.reportExecuted(action_id, True, result_hash).transact({"from": responder})
    exec_receipt = w3.eth.wait_for_transaction_receipt(exec_tx)
    exec_logs = playbook.events.ActionExecuted().process_receipt(exec_receipt)
    assert len(exec_logs) == 1
    assert exec_logs[0]["args"]["success"] is True

    with pytest.raises(REVERT_ERRORS):
        playbook.functions.reportExecuted(action_id, True, result_hash).transact({"from": responder})
