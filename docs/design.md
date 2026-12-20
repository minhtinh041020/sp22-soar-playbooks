# SP22 · SOAR Playbooks — Design Document (M1)

## 1. Scope & Control Loop
SP22 turns a confirmed `Decision` from consensus into a bounded, tiered security response:
`AlertConsensus (Confirmed)` -> `ResponsePlaybook.trigger()` -> `ActionRequested` event -> Responder enforces rule -> `ResponsePlaybook.reportExecuted()` -> `ActionExecuted` event.

## 2. State Machine
`None (0)` --[trigger() by Consensus]--> `Requested (1)` --[reportExecuted() by Active Responder]--> `Executed (2, terminal)`

## 3. Tiered Bounded Autonomy
| Severity | Tier | Autonomy Level | Response |
| :--- | :--- | :--- | :--- |
| 1-2 | Monitor | Level 1 | Passive monitoring & logging |
| 3-4 | RateLimit | Level 2 | Bounded traffic throttling |
| 5 | BlockIP | Level 3 | Full IP isolation |

## 4. Access-Control Matrix
| Function | Consensus Contract | Active Responder | Other / Attacker |
| :--- | :---: | :---: | :---: |
| `trigger()` | Allowed | Revert | Revert |
| `reportExecuted()` | Revert | Allowed | Revert |
| `selectTier()` | View | View | View |

## 5. Invariants & Threat Model
- **Replay Impossible:** `processedDecisions[decisionId]` transitions `false -> true` at most once.
- **Executed-Once:** Each `actionId` enters terminal state `Executed` at most once.
- **Only Consensus Triggers:** `actionCount` increments iff `msg.sender == consensusContract`.
