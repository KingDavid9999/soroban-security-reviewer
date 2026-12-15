# Soroban Pre-Audit Report: VulnerableVault
Scope: `examples/vulnerable-vault/` (`src/lib.rs`, `Cargo.toml`)   Commit: n/a (training example)
Summary: 9 findings: 2 Critical, 3 High, 2 Medium, 1 Low, 1 Info. Anyone can take over admin control, and any caller can drain pooled funds. Not ready for an audit, a bounty, or mainnet.

## Fix first
1. CRITICAL-01: guard `initialize` so it can run only once, with auth.
2. CRITICAL-02: validate amounts and enforce `amount <= balance` in `withdraw`.
3. HIGH-01 and HIGH-02: add `require_auth` to `withdraw` and `set_fee`.

## Contract map
- Functions: `initialize`, `deposit`, `withdraw`, `set_fee`, `upgrade`, `balance`
- Roles: admin (stored in instance storage, intended to control `set_fee` and `upgrade`)
- Storage: instance = Admin, Token, FeeBps, Depositors; temporary = Balance(Address)
- External calls: token `transfer` on a single configured token address
- Upgrade path: `upgrade` calls `update_current_contract_wasm`, gated by `admin.require_auth()`

## Findings

### [CRITICAL-01] `initialize` can be called repeatedly by anyone
- Location: `src/lib.rs`, `initialize`
- Description: No initialized-flag check and no authorization. Every call overwrites Admin, Token and FeeBps.
- Impact: An attacker re-initializes the contract with their own address as admin, then uses `upgrade` to deploy a malicious WASM or swaps the token address. Full takeover of the contract and its funds.
- Recommendation: Revert if `DataKey::Admin` already exists, and require auth from the deployer or the intended admin. Use a typed error.
```rust
if env.storage().instance().has(&DataKey::Admin) { return Err(Error::AlreadyInitialized); }
admin.require_auth();
```
- Status: Confirmed

### [CRITICAL-02] `withdraw` has no amount or balance validation
- Location: `src/lib.rs`, `withdraw` (and `deposit` for the amount check)
- Description: `amount` is `i128` and is never required to be > 0, and `withdraw` never checks `amount <= balance`. The code writes `bal - amount` and transfers `amount - fee` regardless.
- Impact: An address with a zero balance can call `withdraw` for any amount and drain tokens pooled from other users, leaving its own balance negative. Negative amounts can also invert accounting.
- Recommendation: Reject `amount <= 0` in both functions, reject `amount > bal` in `withdraw`, and use `checked_sub`.
- Status: Confirmed (negative-amount behavior depends on the token implementation: needs manual verification)

### [HIGH-01] `withdraw` does not authenticate `user`
- Location: `src/lib.rs`, `withdraw`
- Description: `user.require_auth()` is never called, so any caller can invoke `withdraw` for any `user`.
- Impact: Anyone can force a victim's funds out at a time and amount of their choosing, and make them pay the fee. Tokens go to the victim, so the harm is forced or griefing withdrawals; combined with CRITICAL-02 it also lets an attacker use any address as the target.
- Recommendation: Call `user.require_auth()` at the top of the function.
- Status: Confirmed

### [HIGH-02] `set_fee` is unauthenticated and the fee is unbounded
- Location: `src/lib.rs`, `set_fee` (and `initialize`)
- Description: The admin is loaded but `admin.require_auth()` is never called, and `fee_bps` is not capped at 10,000 here or at init.
- Impact: Anyone can set the fee to 100% or above, so withdrawals pay nothing or fail, effectively freezing or confiscating user funds.
- Recommendation: `admin.require_auth()`; reject `fee_bps > 10_000` in both `initialize` and `set_fee`.
- Status: Confirmed

### [HIGH-03] Balances stored in temporary storage; no TTL management
- Location: `src/lib.rs`, `deposit`, `withdraw`, `balance`
- Description: User balances use `storage().temporary()`, which expires. No `extend_ttl` is called for any entry, including instance storage.
- Impact: Balance records disappear after expiry while the tokens remain in the contract, permanently locking user funds. Instance data (admin, token, fee) can also expire and break the contract.
- Recommendation: Store balances in `persistent()`; call `extend_ttl` on balance entries and `instance().extend_ttl(...)` on use.
- Status: Confirmed

### [MEDIUM-01] Unchecked arithmetic; `overflow-checks` not enabled
- Location: `src/lib.rs` (`bal + amount`, `bal - amount`, fee math); `Cargo.toml` `[profile.release]`
- Description: Raw operators are used on `i128` and the release profile does not set `overflow-checks = true`.
- Impact: Overflow or underflow can wrap silently in release builds, corrupting balances.
- Recommendation: Set `overflow-checks = true` in `[profile.release]`; use `checked_add` / `checked_sub` / `checked_mul` and return a typed error.
- Status: Confirmed

### [MEDIUM-02] Unbounded `Depositors` vector in instance storage
- Location: `src/lib.rs`, `deposit`
- Description: Every deposit appends the depositor, duplicates included, to a Vec in instance storage that is never read or pruned.
- Impact: The instance entry grows without limit, raising resource costs and eventually making `deposit` fail for all users.
- Recommendation: Drop the vector (use per-user persistent keys and events for indexing), or cap and de-duplicate it.
- Status: Confirmed (size thresholds need manual verification)

### [LOW-01] `unwrap()` on required config reads
- Location: `src/lib.rs`, `deposit`, `withdraw`, `set_fee`, `upgrade`
- Description: Missing config causes an opaque panic.
- Impact: Hard-to-debug failures if the contract is called before init or after data expiry.
- Recommendation: Use `#[contracterror]` and return `Result`, with a specific `NotInitialized` error.
- Status: Confirmed

### [INFO-01] No events emitted
- Location: all state-changing functions
- Description: Deposits, withdrawals, fee changes and upgrades emit no events.
- Impact: Off-chain monitoring and indexing are difficult; incident detection is slower.
- Recommendation: Emit events for each state change.
- Status: Confirmed

## Test coverage gaps
- The only test uses `env.mock_all_auths()`, which hides HIGH-01 and HIGH-02. No test checks that an unauthorized caller fails.
- No tests for double initialization, negative or zero amounts, withdraw above balance, fee above 100%, or TTL expiry.

## Not reviewed
- The token contract itself, off-chain code, deployment scripts and economic design.

## Disclaimer
This is an automated pre-audit review. It does not guarantee the absence of vulnerabilities. A professional audit is recommended before mainnet deployment.

I can generate fixes for the Critical and High findings, plus regression tests that use real auth (no `mock_all_auths`) to prove each one is closed.
