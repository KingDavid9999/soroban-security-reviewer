---
name: soroban-security-reviewer
description: Pre-audit security review of Soroban (Stellar) smart contracts written in Rust. Use when the user asks to review, audit, harden, or check a Soroban contract before an external audit, a bounty, or a mainnet deploy. Produces a prioritized findings report with severity, location, impact, and fix.
---

# Soroban Security Reviewer

Run a structured, pre-audit security review of a Soroban smart contract repo and produce a prioritized report. This is a readiness review, not a replacement for a professional audit. Never state that a contract is "secure" or "safe to deploy".

## When to use

- User has a Soroban contract (Rust, `soroban-sdk`) and wants it reviewed before audit, bounty submission, testnet or mainnet launch.
- User asks for "a security pass", "pre-audit checklist", or "find vulnerabilities" in a Soroban contract.

## Examples

See `examples/vulnerable-vault/` (an intentionally vulnerable contract) and `examples/sample-report.md` (the expected report format and level of detail).

## Rules

1. Read-only. Do not modify the user's code unless they ask for fixes after the report.
2. No network calls and no deploys. Work only from the files in the repo.
3. Every finding must cite a file and line or function. If you cannot point to code, do not report it.
4. Separate confirmed issues from "needs manual verification". Do not inflate severity.
5. If the repo is not Soroban (no `soroban-sdk` in Cargo.toml), say so and stop.
6. Report design observations, tokenomics or fee-model remarks, missing lockfiles, and unverifiable version concerns as Info only, never as Medium or Low.
7. Merge findings that share one root cause or one fix (for example, a missing fee cap in two functions is one finding listing both locations). Do not pad the report.

## Workflow

### Step 1: Map the contract
- Find all contract crates (`Cargo.toml` with `soroban-sdk`) and `#[contract]` / `#[contractimpl]` blocks.
- List every public function, who is meant to call it, and what state it changes.
- Identify storage keys (`#[contracttype]` enums), admin/owner roles, token interactions, cross-contract calls, and any upgrade path.
- Summarize this map in 5-10 lines at the top of the report.

### Step 2: Run the checklist
Work through `references/checklist.md` category by category. The categories are:
1. Authorization and access control
2. Initialization and admin setup
3. Input validation
4. Arithmetic and token amounts
5. Storage, TTL and state growth
6. Cross-contract calls and token handling
7. Upgradeability
8. Error handling and panics
9. Events and observability
10. Build config, dependencies and tests

### Step 3: Check tests for blind spots
- Flag use of `env.mock_all_auths()` in tests: it can hide missing or wrong `require_auth` calls. Check whether any test asserts that an unauthorized caller fails.
- Check whether negative paths (bad amounts, wrong caller, double init) are tested.
- Note missing fuzz or property tests for math-heavy logic.

### Step 4: Rate each finding
| Severity | Meaning |
|---|---|
| Critical | Direct loss or theft of funds, or total loss of admin control |
| High | Funds or state at serious risk under realistic conditions |
| Medium | Limited impact or needs specific preconditions |
| Low | Best-practice gap, minor risk |
| Info | Observation, style, gas/resource note |

Calibrate by impact, and say who is affected in each finding:
- A flaw that lets a caller extract pooled funds, or take over admin control, is Critical.
- A missing `require_auth` on a function that only pays the account owner usually means forced or griefing actions against that owner: High, unless it also enables extraction.
- If severity depends on an assumption you cannot verify (for example, how a custom token handles negative amounts), state the assumption and mark the status "Needs manual verification".

### Step 5: Write the report
Use this exact structure:

```
# Soroban Pre-Audit Report: <contract name>
Scope: <crates/files reviewed>   Commit: <if known>
Summary: <2-3 sentences, counts by severity>

## Fix first
1. <highest-impact finding ID and one-line action>
2. <second>
3. <third>

## Contract map
<functions, roles, storage keys, external calls>

## Findings
### [SEVERITY-01] <short title>
- Location: <file:line / function>
- Description: <what is wrong>
- Impact: <what an attacker or failure could cause>
- Recommendation: <specific fix, with code sketch if short>
- Status: Confirmed | Needs manual verification

## Test coverage gaps
<bullets>

## Not reviewed
<anything out of scope: off-chain code, frontend, economic design, SDK internals>

## Disclaimer
This is an automated pre-audit review. It does not guarantee the absence of vulnerabilities. A professional audit is recommended before mainnet deployment.
```

Order findings by severity, highest first. Keep each finding under about 120 words. End by offering to generate fixes or regression tests for the top findings.
