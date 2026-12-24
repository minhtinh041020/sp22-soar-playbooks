from pathlib import Path
import pytest
import solcx
from web3 import Web3, EthereumTesterProvider
from web3.logs import DISCARD
from web3.exceptions import ContractLogicError
from eth_tester.exceptions import TransactionFailed

REVERT_ERRORS = (ContractLogicError, TransactionFailed)
CONTRACTS_DIR = Path(__file__).resolve().parent.parent / "contracts"
ZERO_ADDR = "0x0000000000000000000000000000000000000000"


def _ensure_solc(version: str = "0.8.24") -> None:
    installed = {str(v) for v in solcx.get_installed_solc_versions()}
    if version not in installed:
        solcx.install_solc(version)
    solcx.set_solc_version(version)


@pytest.fixture(scope="module")
def artifacts():
    _ensure_solc("0.8.24")
    sources = {
        p.name: {"content": p.read_text(encoding="utf-8")}
        for p in sorted(CONTRACTS_DIR.glob("*.sol"))
    }
    standard_input = {
        "language": "Solidity",
        "sources": sources,
        "settings": {
            "evmVersion": "paris",
            "outputSelection": {"*": {"*": ["abi", "evm.bytecode.object"]}},
        },
    }
    out = solcx.compile_standard(standard_input, solc_version="0.8.24")["contracts"]

    def pick(file_name: str, contract_name: str) -> dict:
        raw = out[file_name][contract_name]
        return {"abi": raw["abi"], "bin": raw["evm"]["bytecode"]["object"]}

    return {
        "registry": pick("AgentRegistryMock.sol", "AgentRegistryMock"),
        "consensus": pick("AlertConsensusMock.sol", "AlertConsensusMock"),
        "playbook": pick("ResponsePlaybook.sol", "ResponsePlaybook"),
    }


@pytest.fixture()
def stack(artifacts):
    w3 = Web3(EthereumTesterProvider())
    deployer, sentinel, analyst1, analyst2, responder1, responder2, attacker = w3.eth.accounts[:7]

    def deploy(art, *args):
        c = w3.eth.contract(abi=art["abi"], bytecode=art["bin"])
        tx = c.constructor(*args).transact({"from": deployer})
        addr = w3.eth.wait_for_transaction_receipt(tx).contractAddress
        return w3.eth.contract(address=addr, abi=art["abi"])

    registry = deploy(artifacts["registry"])
    for agent in (sentinel, analyst1, analyst2, responder1, responder2):
        registry.functions.setActive(agent, True).transact({"from": deployer})

    consensus = deploy(artifacts["consensus"], registry.address, 2)
    playbook = deploy(artifacts["playbook"], consensus.address, registry.address)
    consensus.functions.setPlaybook(playbook.address).transact({"from": deployer})

    return {
        "w3": w3,
        "deployer": deployer,
        "sentinel": sentinel,
        "analyst1": analyst1,
        "analyst2": analyst2,
        "responder1": responder1,
        "responder2": responder2,
        "attacker": attacker,
        "registry": registry,
        "consensus": consensus,
        "playbook": playbook,
    }


@pytest.mark.parametrize("severity,expected_tier", [(2, 1), (4, 2), (5, 3)])
def test_e2e_consensus_to_playbook_and_responder(stack, severity, expected_tier):
    w3 = stack["w3"]
    consensus = stack["consensus"]
    playbook = stack["playbook"]

    ev_hash = Web3.keccak(text=f"pcap-{severity}")
    consensus.functions.report("198.51.100.77", severity, ev_hash).transact({"from": stack["sentinel"]})
    consensus.functions.vote(1, True).transact({"from": stack["analyst1"]})
    tx = consensus.functions.vote(1, True).transact({"from": stack["analyst2"]})
    receipt = w3.eth.wait_for_transaction_receipt(tx)

    req_logs = playbook.events.ActionRequested().process_receipt(receipt, errors=DISCARD)
    assert len(req_logs) == 1
    action_id = req_logs[0]["args"]["actionId"]
    assert req_logs[0]["args"]["tier"] == expected_tier

    res_hash = Web3.keccak(text=f"rule-applied-tier-{expected_tier}")
    exec_tx = playbook.functions.reportExecuted(action_id, True, res_hash).transact({"from": stack["responder1"]})
    exec_receipt = w3.eth.wait_for_transaction_receipt(exec_tx)
    exec_logs = playbook.events.ActionExecuted().process_receipt(exec_receipt, errors=DISCARD)

    assert len(exec_logs) == 1
    assert exec_logs[0]["args"]["executor"] == stack["responder1"]
    assert playbook.functions.executedCount().call() == 1


def test_rejected_alert_never_triggers_playbook(stack):
    consensus = stack["consensus"]
    playbook = stack["playbook"]

    consensus.functions.report("203.0.113.44", 5, Web3.keccak(text="false-positive")).transact(
        {"from": stack["sentinel"]}
    )
    consensus.functions.vote(1, False).transact({"from": stack["analyst1"]})
    consensus.functions.vote(1, False).transact({"from": stack["analyst2"]})

    alert = consensus.functions.alerts(1).call()
    assert alert[6] == 3  # ReportState.Rejected
    assert playbook.functions.actionCount().call() == 0


def test_single_vote_below_quorum_never_triggers_playbook(stack):
    consensus = stack["consensus"]
    playbook = stack["playbook"]

    consensus.functions.report("203.0.113.45", 4, Web3.keccak(text="unconfirmed")).transact(
        {"from": stack["sentinel"]}
    )
    consensus.functions.vote(1, True).transact({"from": stack["analyst1"]})

    alert = consensus.functions.alerts(1).call()
    assert alert[6] == 1  # ReportState.Open
    assert playbook.functions.actionCount().call() == 0


def test_reporter_cannot_self_vote_and_duplicate_vote_reverts(stack):
    consensus = stack["consensus"]

    consensus.functions.report("203.0.113.46", 3, Web3.keccak(text="self-vote-check")).transact(
        {"from": stack["sentinel"]}
    )
    with pytest.raises(REVERT_ERRORS):
        consensus.functions.vote(1, True).transact({"from": stack["sentinel"]})

    consensus.functions.vote(1, True).transact({"from": stack["analyst1"]})
    with pytest.raises(REVERT_ERRORS):
        consensus.functions.vote(1, True).transact({"from": stack["analyst1"]})


def test_prompt_injected_agent_cannot_bypass_consensus(stack):
    playbook = stack["playbook"]
    decision_id = Web3.keccak(text="prompt-injected-direct-trigger")
    for compromised_agent in (stack["sentinel"], stack["analyst1"], stack["responder1"], stack["attacker"]):
        with pytest.raises(REVERT_ERRORS):
            playbook.functions.trigger(decision_id, "10.0.0.1", 5).transact({"from": compromised_agent})
    assert playbook.functions.actionCount().call() == 0


def test_constructor_zero_address_reverts(artifacts):
    w3 = Web3(EthereumTesterProvider())
    deployer = w3.eth.accounts[0]
    pb = w3.eth.contract(abi=artifacts["playbook"]["abi"], bytecode=artifacts["playbook"]["bin"])
    with pytest.raises(REVERT_ERRORS):
        pb.constructor(ZERO_ADDR, deployer).transact({"from": deployer})
    with pytest.raises(REVERT_ERRORS):
        pb.constructor(deployer, ZERO_ADDR).transact({"from": deployer})


def test_empty_target_reverts(artifacts):
    w3 = Web3(EthereumTesterProvider())
    deployer, consensus = w3.eth.accounts[:2]
    reg = w3.eth.contract(abi=artifacts["registry"]["abi"], bytecode=artifacts["registry"]["bin"])
    reg_addr = w3.eth.wait_for_transaction_receipt(reg.constructor().transact({"from": deployer})).contractAddress
    pb_c = w3.eth.contract(abi=artifacts["playbook"]["abi"], bytecode=artifacts["playbook"]["bin"])
    pb_addr = w3.eth.wait_for_transaction_receipt(
        pb_c.constructor(consensus, reg_addr).transact({"from": deployer})
    ).contractAddress
    pb = w3.eth.contract(address=pb_addr, abi=artifacts["playbook"]["abi"])

    with pytest.raises(REVERT_ERRORS):
        pb.functions.trigger(Web3.keccak(text="empty-target"), "", 3).transact({"from": consensus})


def test_nonexistent_action_report_reverts(stack):
    pb = stack["playbook"]
    res_hash = Web3.keccak(text="fake")
    for bad_id in (0, 999):
        with pytest.raises(REVERT_ERRORS):
            pb.functions.reportExecuted(bad_id, True, res_hash).transact({"from": stack["responder1"]})


def test_revoked_responder_midflight_blocked(stack):
    consensus = stack["consensus"]
    playbook = stack["playbook"]
    registry = stack["registry"]

    consensus.functions.report("203.0.113.50", 5, Web3.keccak(text="e1")).transact({"from": stack["sentinel"]})
    consensus.functions.vote(1, True).transact({"from": stack["analyst1"]})
    consensus.functions.vote(1, True).transact({"from": stack["analyst2"]})

    registry.functions.setActive(stack["responder1"], False).transact({"from": stack["deployer"]})

    with pytest.raises(REVERT_ERRORS):
        playbook.functions.reportExecuted(1, True, Web3.keccak(text="late")).transact({"from": stack["responder1"]})

    tx = playbook.functions.reportExecuted(1, True, Web3.keccak(text="ok")).transact({"from": stack["responder2"]})
    assert stack["w3"].eth.wait_for_transaction_receipt(tx).status == 1


def test_race_two_responders_only_first_succeeds(stack):
    consensus = stack["consensus"]
    playbook = stack["playbook"]

    consensus.functions.report("203.0.113.88", 3, Web3.keccak(text="race")).transact({"from": stack["sentinel"]})
    consensus.functions.vote(1, True).transact({"from": stack["analyst1"]})
    consensus.functions.vote(1, True).transact({"from": stack["analyst2"]})

    playbook.functions.reportExecuted(1, True, Web3.keccak(text="r1")).transact({"from": stack["responder1"]})
    with pytest.raises(REVERT_ERRORS):
        playbook.functions.reportExecuted(1, True, Web3.keccak(text="r2")).transact({"from": stack["responder2"]})

    act = playbook.functions.getAction(1).call()
    assert act[5] == stack["responder1"]
    assert act[4] == 2  # ActionState.Executed


def test_batch_invariants_and_tier_accounting(artifacts):
    w3 = Web3(EthereumTesterProvider())
    deployer, consensus, responder = w3.eth.accounts[:3]

    reg_c = w3.eth.contract(abi=artifacts["registry"]["abi"], bytecode=artifacts["registry"]["bin"])
    reg_addr = w3.eth.wait_for_transaction_receipt(reg_c.constructor().transact({"from": deployer})).contractAddress
    reg = w3.eth.contract(address=reg_addr, abi=artifacts["registry"]["abi"])
    reg.functions.setActive(responder, True).transact({"from": deployer})

    pb_c = w3.eth.contract(abi=artifacts["playbook"]["abi"], bytecode=artifacts["playbook"]["bin"])
    pb_addr = w3.eth.wait_for_transaction_receipt(
        pb_c.constructor(consensus, reg_addr).transact({"from": deployer})
    ).contractAddress
    pb = w3.eth.contract(address=pb_addr, abi=artifacts["playbook"]["abi"])

    severities = [1, 2, 3, 4, 5] * 3
    decisions = []
    for idx, sev in enumerate(severities, start=1):
        did = Web3.keccak(text=f"batch-{idx}")
        decisions.append(did)
        pb.functions.trigger(did, f"198.51.100.{idx}", sev).transact({"from": consensus})

    total = pb.functions.actionCount().call()
    t1 = pb.functions.tierCounts(1).call()
    t2 = pb.functions.tierCounts(2).call()
    t3 = pb.functions.tierCounts(3).call()

    assert total == 15
    assert (t1, t2, t3) == (6, 6, 3)
    assert t1 + t2 + t3 == total
    assert pb.functions.isDecisionProcessed(decisions[0]).call() is True
    assert pb.functions.isDecisionProcessed(Web3.keccak(text="never-seen")).call() is False

    for aid in range(1, 11):
        pb.functions.reportExecuted(aid, True, Web3.keccak(text=f"ok-{aid}")).transact({"from": responder})
    assert pb.functions.executedCount().call() == 10
    assert pb.functions.executedCount().call() <= total

    for aid in range(11, 16):
        pb.functions.reportExecuted(aid, True, Web3.keccak(text=f"ok-{aid}")).transact({"from": responder})
    assert pb.functions.executedCount().call() == total
