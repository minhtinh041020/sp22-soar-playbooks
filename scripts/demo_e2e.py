import argparse
from pathlib import Path
import solcx
from web3 import Web3, EthereumTesterProvider
from web3.logs import DISCARD
from web3.exceptions import ContractLogicError
from eth_tester.exceptions import TransactionFailed

REVERT_ERRORS = (ContractLogicError, TransactionFailed)
CONTRACTS_DIR = Path(__file__).resolve().parent.parent / "contracts"
TIER_NAMES = {1: "Monitor", 2: "RateLimit", 3: "BlockIP"}
ENFORCEMENT = {
    1: "ENABLE_DEEP_LOGGING",
    2: "APPLY_TOKEN_BUCKET_100RPM",
    3: "IPTABLES_DROP_SRC_IP",
}


def compile_all():
    installed = {str(v) for v in solcx.get_installed_solc_versions()}
    if "0.8.24" not in installed:
        solcx.install_solc("0.8.24")
    solcx.set_solc_version("0.8.24")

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

    return (
        pick("AgentRegistryMock.sol", "AgentRegistryMock"),
        pick("AlertConsensusMock.sol", "AlertConsensusMock"),
        pick("ResponsePlaybook.sol", "ResponsePlaybook"),
    )


def main():
    parser = argparse.ArgumentParser(description="SP22 SOAR Playbooks End-to-End Demo")
    parser.add_argument(
        "--rpc",
        default=None,
        help="Optional RPC URL (e.g. http://127.0.0.1:8545 for Anvil)",
    )
    args = parser.parse_args()

    w3 = Web3(Web3.HTTPProvider(args.rpc)) if args.rpc else Web3(EthereumTesterProvider())
    deployer, sentinel, analyst1, analyst2, responder, attacker = w3.eth.accounts[:6]
    reg_art, con_art, pb_art = compile_all()

    def deploy(art, *ctor_args):
        c = w3.eth.contract(abi=art["abi"], bytecode=art["bin"])
        tx = c.constructor(*ctor_args).transact({"from": deployer})
        rcpt = w3.eth.wait_for_transaction_receipt(tx)
        return w3.eth.contract(address=rcpt.contractAddress, abi=art["abi"]), rcpt.gasUsed

    registry, reg_gas = deploy(reg_art)
    for agent in (sentinel, analyst1, analyst2, responder):
        registry.functions.setActive(agent, True).transact({"from": deployer})

    consensus, con_gas = deploy(con_art, registry.address, 2)
    playbook, pb_gas = deploy(pb_art, consensus.address, registry.address)
    consensus.functions.setPlaybook(playbook.address).transact({"from": deployer})

    print("=== SP22 SOAR PLAYBOOKS END-TO-END DEMO ===")
    print(f"Deploy gas -> Registry: {reg_gas:,} | Consensus: {con_gas:,} | Playbook: {pb_gas:,}")

    scenarios = [
        ("198.51.100.10", 2, "port-scan-low"),
        ("198.51.100.20", 4, "http-flood-medium"),
        ("203.0.113.9", 5, "ransomware-c2-critical"),
    ]

    gas_rows = []
    for idx, (ip, sev, label) in enumerate(scenarios, start=1):
        ev_hash = Web3.keccak(text=label)
        consensus.functions.report(ip, sev, ev_hash).transact({"from": sentinel})
        consensus.functions.vote(idx, True).transact({"from": analyst1})
        v2_tx = consensus.functions.vote(idx, True).transact({"from": analyst2})
        v2_rcpt = w3.eth.wait_for_transaction_receipt(v2_tx)

        req = playbook.events.ActionRequested().process_receipt(v2_rcpt, errors=DISCARD)[0]["args"]
        tier_name = TIER_NAMES[req["tier"]]
        cmd = f"{ENFORCEMENT[req['tier']]} target={req['target']}"
        res_hash = Web3.keccak(text=cmd)

        ex_tx = playbook.functions.reportExecuted(req["actionId"], True, res_hash).transact(
            {"from": responder}
        )
        ex_rcpt = w3.eth.wait_for_transaction_receipt(ex_tx)
        gas_rows.append((req["actionId"], sev, tier_name, v2_rcpt.gasUsed, ex_rcpt.gasUsed))
        print(
            f"[Action #{req['actionId']}] sev={sev} -> tier={tier_name:<9} "
            f"-> cmd='{cmd}' -> EXECUTED"
        )

    # Also verify a rejected alert does not trigger ResponsePlaybook
    consensus.functions.report("198.51.100.99", 5, Web3.keccak(text="benign-false-alarm")).transact(
        {"from": sentinel}
    )
    consensus.functions.vote(4, False).transact({"from": analyst1})
    consensus.functions.vote(4, False).transact({"from": analyst2})
    assert playbook.functions.actionCount().call() == 3

    print("\n--- Security & Attack Resistance Checks ---")
    print("[PASS] Verified: Rejected alert (quorum=2 rejections) did not trigger playbook")
    checks = [
        (
            "Unauthorized direct trigger()",
            lambda: playbook.functions.trigger(Web3.keccak(text="atk"), "1.1.1.1", 5).transact(
                {"from": attacker}
            ),
        ),
        (
            "Duplicate reportExecuted()",
            lambda: playbook.functions.reportExecuted(
                1, True, Web3.keccak(text="dup")
            ).transact({"from": responder}),
        ),
        (
            "Inactive attacker reportExecuted()",
            lambda: playbook.functions.reportExecuted(
                1, True, Web3.keccak(text="atk")
            ).transact({"from": attacker}),
        ),
    ]
    for name, fn in checks:
        blocked = False
        try:
            fn()
        except REVERT_ERRORS:
            blocked = True
        assert blocked, f"Security check failed: {name}"
        print(f"[PASS] Blocked: {name}")

    print("\n--- Measured Gas Summary ---")
    print(f"{'Action':<8} {'Sev':<5} {'Tier':<10} {'Confirm+Trigger Gas':<22} {'reportExecuted Gas'}")
    for aid, sev, tier_name, g_trig, g_exec in gas_rows:
        print(f"#{aid:<7} {sev:<5} {tier_name:<10} {g_trig:<22,} {g_exec:,}")

    assert playbook.functions.actionCount().call() == 3
    assert playbook.functions.executedCount().call() == 3
    assert (
        playbook.functions.tierCounts(1).call(),
        playbook.functions.tierCounts(2).call(),
        playbook.functions.tierCounts(3).call(),
    ) == (1, 1, 1)
    print("\nDEMO PASSED: 3/3 actions executed once, 4/4 security checks verified.")


if __name__ == "__main__":
    main()
