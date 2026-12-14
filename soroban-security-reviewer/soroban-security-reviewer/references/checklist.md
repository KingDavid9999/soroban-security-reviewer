# Soroban Security Checklist

For each item, search the code, decide pass / fail / not applicable, and report only fails and uncertain items.

## 1. Authorization and access control
- Every state-changing function that acts on behalf of an address calls `require_auth()` (or `require_auth_for_args`) on the correct address.
- The address that is authenticated is the one whose funds or permissions are affected, not a caller-supplied unrelated address.
- Admin-only functions check the stored admin and require its auth.
- No privileged function is callable by anyone because auth is checked on a parameter the caller controls.
- Role changes (transfer of admin) are protected and, ideally, two-step.

## 2. Initialization and admin setup
- `initialize` / constructor can only run once (check for existing admin or flag before writing).
- Initialization cannot be front-run to set an attacker as admin (auth required or deployer-bound).
- Critical config (admin, token address, fees) is set at init and validated.

## 3. Input validation
- Amounts are checked: greater than zero, and not negative (`i128` can be negative).
- Addresses, durations, fee rates, and basis points are range-checked.
- Vectors, maps, bytes and strings have size limits to prevent oversized inputs.
- Ledger/time parameters (deadlines, expiries) are validated against `env.ledger()`.

## 4. Arithmetic and token amounts
- `overflow-checks = true` is set in `[profile.release]` in Cargo.toml.
- Math on balances uses `checked_add` / `checked_sub` / `checked_mul` or equivalent, not raw operators in critical paths.
- Division by zero is handled; rounding direction favors the protocol, not the user.
- Token decimals are handled consistently when mixing assets or computing fees and shares.
- Casts between integer types (`as u32`, `as i128`) cannot truncate or change sign unexpectedly.

## 5. Storage, TTL and state growth
- Correct storage type is used: `instance` for config shared by the contract, `persistent` for user data and balances, `temporary` only for data that is safe to lose.
- Critical state is never in `temporary` storage.
- TTL is extended (`extend_ttl`) for persistent and instance entries that must not expire; no path lets key data silently archive.
- Storage keys are unique per type (no collisions between key variants or user inputs).
- No unbounded `Vec` / `Map` stored in a single entry that can grow until it exceeds size or resource limits.
- Loops over user-controlled collections are bounded to avoid resource-limit denial of service.

## 6. Cross-contract calls and token handling
- External contract addresses are validated or restricted (not arbitrary caller-supplied addresses that are trusted blindly).
- Token interactions use the token client correctly; transfers check results and use the right `from` / `to`.
- State is updated before external calls where order matters (checks-effects-interactions), even though Soroban restricts direct reentrancy.
- Allowances and `transfer_from` flows handle `expiration_ledger` and amounts correctly.
- Assumptions about external contract behavior (return values, failure modes) are explicit.

## 7. Upgradeability
- `update_current_contract_wasm` (or any upgrade hook) is gated by admin auth.
- Storage layout and key types stay compatible across upgrades; migration logic exists and is guarded.
- Upgrade authority is documented and ideally behind a multisig or timelock.

## 8. Error handling and panics
- Avoid `unwrap()`, `expect()`, `panic!` and unchecked indexing on user-influenced paths; use `#[contracterror]` enums with `Result`.
- Errors are specific enough to debug and cannot leave state half-updated.

## 9. Events and observability
- Important state changes (transfers, admin changes, config updates, upgrades) emit events.
- Events do not leak sensitive data and carry enough fields for off-chain indexing.

## 10. Build config, dependencies and tests
- `soroban-sdk` is a current, pinned version; check for known advisories (`cargo audit` if available).
- Contract is `#![no_std]`; no unnecessary dependencies.
- Release profile follows Soroban recommendations (e.g. `overflow-checks`, `panic = "abort"`, `lto`, `opt-level = "z"`).
- Tests cover unauthorized callers, invalid inputs, double initialization, boundary values and upgrade paths.
- `mock_all_auths()` is not the only auth testing approach.
