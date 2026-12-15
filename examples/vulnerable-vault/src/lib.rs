//! INTENTIONALLY VULNERABLE example contract. For training and review demos only.
//! Never deploy. Each weakness is tagged with the finding ID used in sample-report.md.
#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, token, Address, BytesN, Env, Vec};

#[contracttype]
pub enum DataKey {
    Admin,
    Token,
    FeeBps,
    Depositors,
    Balance(Address),
}

#[contract]
pub struct VulnerableVault;

#[contractimpl]
impl VulnerableVault {
    // C-01: no "already initialized" check and no auth. Anyone can call this again
    // and replace the admin, token and fee.
    pub fn initialize(env: Env, admin: Address, token: Address, fee_bps: u32) {
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::Token, &token);
        env.storage().instance().set(&DataKey::FeeBps, &fee_bps);
    }

    pub fn deposit(env: Env, from: Address, amount: i128) {
        from.require_auth();

        // C-02: amount is not checked to be > 0.
        // L-01: unwrap() panics with no useful error if the contract is not initialized.
        let token_addr: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        token::Client::new(&env, &token_addr).transfer(
            &from,
            &env.current_contract_address(),
            &amount,
        );

        // H-03: balances live in temporary storage and can expire.
        // M-01: raw addition, overflow-checks not enabled in the release profile.
        let key = DataKey::Balance(from.clone());
        let bal: i128 = env.storage().temporary().get(&key).unwrap_or(0);
        env.storage().temporary().set(&key, &(bal + amount));

        // M-02: unbounded Vec in instance storage, grows with every deposit
        // (duplicates included) and is never pruned.
        let mut depositors: Vec<Address> = env
            .storage()
            .instance()
            .get(&DataKey::Depositors)
            .unwrap_or(Vec::new(&env));
        depositors.push_back(from);
        env.storage().instance().set(&DataKey::Depositors, &depositors);
    }

    // H-01: no user.require_auth(). Anyone can withdraw on behalf of any user.
    // Tokens go to `user`, so the harm is forced or griefing withdrawals
    // against that user (extraction is the C-02 issue below).
    // C-02: no check that amount > 0 and no check that amount <= balance.
    pub fn withdraw(env: Env, user: Address, amount: i128) {
        let key = DataKey::Balance(user.clone());
        let bal: i128 = env.storage().temporary().get(&key).unwrap_or(0);

        let fee_bps: u32 = env.storage().instance().get(&DataKey::FeeBps).unwrap();
        // M-01: raw arithmetic. H-02: fee_bps is unbounded, so fee can exceed amount.
        let fee = amount * (fee_bps as i128) / 10_000;
        env.storage().temporary().set(&key, &(bal - amount));

        let token_addr: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        token::Client::new(&env, &token_addr).transfer(
            &env.current_contract_address(),
            &user,
            &(amount - fee),
        );
    }

    // H-02: reads the admin but never calls admin.require_auth(), so anyone can
    // set the fee. fee_bps is also not bounded to <= 10_000.
    pub fn set_fee(env: Env, fee_bps: u32) {
        let _admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        env.storage().instance().set(&DataKey::FeeBps, &fee_bps);
    }

    // Done correctly, for contrast: the stored admin must authorize the upgrade.
    // (Still exploitable in practice because of C-01.)
    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        env.deployer().update_current_contract_wasm(new_wasm_hash);
    }

    pub fn balance(env: Env, user: Address) -> i128 {
        env.storage()
            .temporary()
            .get(&DataKey::Balance(user))
            .unwrap_or(0)
    }

    // I-01: none of the state-changing functions above emit events.
}

// T-01: the only tests use mock_all_auths(), which hides H-01 and H-02.
#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::testutils::Address as _;

    #[test]
    fn deposit_then_withdraw_happy_path() {
        let env = Env::default();
        env.mock_all_auths();

        let admin = Address::generate(&env);
        let user = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(admin.clone());
        token::StellarAssetClient::new(&env, &sac.address()).mint(&user, &1_000);

        let vault_id = env.register(VulnerableVault, ());
        let vault = VulnerableVaultClient::new(&env, &vault_id);
        vault.initialize(&admin, &sac.address(), &100);

        vault.deposit(&user, &500);
        assert_eq!(vault.balance(&user), 500);

        vault.withdraw(&user, &200);
        assert_eq!(vault.balance(&user), 300);
    }
}
