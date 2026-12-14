# Examples

- `vulnerable-vault/`: an intentionally vulnerable Soroban contract with 9 tagged weaknesses. Do not deploy.
- `sample-report.md`: the report this skill produces when run on `vulnerable-vault/`.

Try it: open `examples/vulnerable-vault` in your agent and ask it to run the soroban-security-reviewer skill.

Build note: run `cargo test` from examples/vulnerable-vault using the included
Cargo.lock. If you delete the lockfile and see an ed25519-dalek / CryptoRng error,
run: cargo update -p ed25519-dalek@3.0.0 --precise 2.2.0
