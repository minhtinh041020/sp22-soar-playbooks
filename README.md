# SP22 · SOAR Playbooks [WP5, MAIN]

Smart-contract playbook engine for **AgentChain-Sec** that turns a confirmed on-chain `Decision` from consensus into a bounded, tiered security response (`Monitor`, `RateLimit`, `BlockIP`).

## Architecture & Invariants
- **Control Loop:** `Sentinel -> AlertConsensus -> ResponsePlaybook.trigger() -> ActionRequested -> Responder -> ResponsePlaybook.reportExecuted() -> ActionExecuted`
- **State Machine:** `None (0) -> Requested (1) -> Executed (2, terminal)`
- **Frozen Interface:** `contracts/IResponsePlaybook.sol` (`trigger`, `reportExecuted`, `ActionRequested`, `ActionExecuted`)
- **Safety Invariants:**
  1. Only `consensusContract` may call `trigger()`.
  2. Replay impossible: each `decisionId` is processed at most once.
  3. Executed-once: each `actionId` transitions to terminal `Executed` at most once by an active Responder.

## Repository Structure (Week 1 + Week 2)
- `contracts/IAgentRegistry.sol`, `contracts/IResponsePlaybook.sol` — frozen M1 interfaces
- `contracts/ResponsePlaybook.sol` — core playbook engine (`selectTier`, `trigger`, `reportExecuted`, `tierCounts`, `executedCount`, `getAction`, `isDecisionProcessed`)
- `contracts/AgentRegistryMock.sol`, `contracts/AlertConsensusMock.sol` — Layer-2 alert consensus & registry mocks (quorum voting)
- `schemas/action_requested.schema.json` — event schema for Responder & Audit Trail (SP34)
- `tests/test_playbook.py` — 9 M1 unit tests
- `tests/test_attacks_and_invariants.py` — 13 consensus integration, attack resistance, and batch invariant tests (22 tests total)
- `scripts/demo_e2e.py` — reproducible end-to-end SOAR demo with gas measurement (supports in-process EVM and `--rpc` for Anvil)
- `docs/design.md` — M1 architecture & threat model
- `docs/ci-logs/` — verifiable CI test & demo log snapshots (`w1_m1_pytest_9tests.log`, `w2_pytest_22tests.log`, `w2_demo_e2e.log`)

## Quick Start
```bash
pip install -r requirements.txt
pytest -v
python scripts/demo_e2e.py
```
