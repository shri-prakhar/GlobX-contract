// The VaultState account represents the main vault PDA that holds all user assets.
// This is the cornerstone of our security model:
// - No private key exists for this account
// - Only the program can sign transactions from this PDA
// - All token accounts are owned by this PDA
//  VAULT TYPES:
// ┌──────────────┐     ┌──────────────┐     ┌──────────────┐
// │   DEPOSIT    │────▶│     MAIN     │────▶│  WITHDRAWAL  │
// │    VAULT     │     │    VAULT     │     │    VAULT     │
// └──────────────┘     └──────────────┘     └──────────────┘
//        ▲                    │                    │
//        │                    │                    ▼
//     [USER]            [DEX SWAPS]            [USER]
//
// FUND FLOWS:
// 1. User → Deposit: User deposits funds (fiat on-ramp → USDC)
// 2. Deposit → Main: Admin consolidates deposits for trading liquidity
// 3. Main → Withdrawal: Admin stages funds for pending withdrawals
// 4. Withdrawal → User: User receives funds (USDC → fiat off-ramp)

// SECURITY MODEL:
// NO private keys exist for any vault PDA
// Each vault has independent circuit breaker (pause) capability
// All transfers emit structured audit events with total_in/total_out tracking
// Directional enforcement: funds can only flow in prescribed directions
// Intent verification: VaultKind enum ensures correct vault usage on-chain

// AUDIT TRAIL:
// - total_in: Cumulative amount received by this vault (never decreases)
// - total_out: Cumulative amount sent from this vault (never decreases)
// - Balance invariant: ATA balance = total_in - total_out (must always hold)

// The vault PDA is derived using seeds: ["vault"]
// The program signs using: invoke_signed with these seeds + bump
// This ensures NO human can ever directly move funds from the vault

// OWNERSHIP:
// - Token accounts (ATAs) are owned by the MainVault PDA
// - This creates a hierarchy: Program -> VaultState -> TokenAccounts

use std::default;

use crate::constants::*;
use crate::errors::GlobxError;
use anchor_lang::prelude::*;

// VAULT KIND ENUM
// Enforces vault intent on-chain - prevents using wrong vault type in instructions

/// VaultKind - Discriminates between the three vault types
///
/// This enum is stored on-chain in each VaultState account to enforce
/// that the correct vault is used for each operation. The program validates
/// vault kind before executing any transfer.
///
/// # Security
/// - Prevents deposit instruction from targeting withdrawal vault
/// - Enables instruction-level validation of vault intent
/// - Immutable after initialization (set once, never changes)
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum VaultKind {
    /// Deposit vault - entry point for user funds
    /// Seeds: ["vault", "deposit"]
    /// Allowed operations: Receive from users, send to Main

    #[default]
    Deposit = 0,

    /// Main vault - primary trading liquidity pool
    /// Seeds: ["vault", "main"]
    /// Allowed operations: Receive from Deposit, execute swaps, send to Withdrawal
    Main = 1,

    /// Withdrawal vault - staging area for outgoing funds
    /// Seeds: ["vault", "withdrawal"]
    /// Allowed operations: Receive from Main, send to users/off ramper
    Withdrawal = 2,
}

impl VaultKind {
    /// Returns the PDA seed suffix for this vault kind
    /// Used in conjunction with VAULT_SEED for PDA derivation
    pub fn seed(&self) -> &'static [u8] {
        match self {
            VaultKind::Deposit => DEPOSIT_VAULT_SEED,
            VaultKind::Main => MAIN_VAULT_SEED,
            VaultKind::Withdrawal => WITHDRAWAL_VAULT_SEED,
        }
    }

    /// Returns human-readable name for logging/events
    pub fn name(&self) -> &'static str {
        match self {
            VaultKind::Deposit => "Deposit",
            VaultKind::Main => "Main",
            VaultKind::Withdrawal => "Withdrawal",
        }
    }

    /// Validates if a transfer from this vault to target vault is allowed
    ///
    /// ALLOWED FLOWS:
    /// - Deposit → Main (consolidation)
    /// - Main → Withdrawal (staging)
    /// DISALLOWED:
    /// - Deposit → Withdrawal (must go through Main)
    /// - Main → Deposit (reverse flow)
    /// - Withdrawal → Deposit (reverse flow)
    /// - Same vault → Same vault (no-op)
    pub fn can_transfer_to(&self, target: &VaultKind) -> bool {
        match (self, target) {
            (VaultKind::Deposit, VaultKind::Main) => true,
            (VaultKind::Main, VaultKind::Withdrawal) => true,
            _ => false,
        }
    }

    /// Check if this vault can receive funds from external sources (users)
    pub fn can_receive_external(&self) -> bool {
        matches!(self, VaultKind::Deposit)
    }

    /// Check if this vault can send funds to external destinations (users)
    pub fn can_send_external(&self) -> bool {
        matches!(self, VaultKind::Withdrawal)
    }

    /// Check if this vault can execute DEX swaps
    pub fn can_execute_swaps(&self) -> bool {
        matches!(self, VaultKind::Main)
    }
}

// VAULT STATE ACCOUNT

/// VaultState - PDA account representing one of the three custody vaults
///
/// Each vault maintains its own state including:
/// - Circuit breaker (pause) capability
/// - Cumulative in/out tracking for audit trail
/// - Timestamp of last activity
///
/// # Account Size
/// Total: 8 (discriminator) + 1 (bump) + 8 (initialized_at) + 1 (kind) +
///        1 (paused) + 8 (total_in) + 8 (total_out) + 8 (last_transfer_at) +
///        21 (padding) = 64 bytes
///
/// # Security Considerations
/// - bump stored to save compute on subsequent transactions
/// - kind is immutable after initialization
/// - paused provides per-vault circuit breaker
/// - total_in/out form immutable audit trail (monotonically increasing)

#[account]
#[derive(Default)]
pub struct VaultState {
    /// Bump seed used to derive this PDA
    /// Stored to avoid recomputation on every transaction
    ///
    /// SECURITY: This is set once during initialization and never changes
    pub bump: u8,

    /// Unix timestamp when the vault was initialized
    /// Used for auditing and cannot be modified after initialization
    pub initialized_at: i64,

    /// Type of vault (Deposit, Main, or Withdrawal)
    ///
    /// SECURITY: Set once during initialization, never changes
    /// Used for on-chain validation of allowed operations
    pub kind: VaultKind,

    /// Circuit breaker - pauses all operations on this specific vault
    ///
    /// SECURITY: Can be set by governance for emergency response
    /// Each vault can be paused independently
    pub paused: bool,

    /// Cumulative total of all funds received by this vault
    ///
    /// AUDIT: Monotonically increasing, never decreases
    /// Used for reconciliation: balance = total_in - total_out
    pub total_in: u64,

    /// Cumulative total of all funds sent from this vault
    ///
    /// AUDIT: Monotonically increasing, never decreases
    /// Used for reconciliation: balance = total_in - total_out
    pub total_out: u64,

    /// Unix timestamp of last transfer (in or out)
    ///
    /// AUDIT: Used for activity monitoring and anomaly detection
    pub last_transfer_at: i64,
}

impl VaultState {
    /// Size in bytes for rent calculation
    pub const SIZE: usize = VAULT_STATE_SPACE; // 32 bytes with padding

    // PDA DERIVATION HELPERS

    /// Seeds for deriving a specific vault type's PDA

    /// Pattern: ["vault", "<kind_seed>"]
    /// - Deposit: ["vault", "deposit"]
    /// - Main: ["vault", "main"]
    /// - Withdrawal: ["vault", "withdrawal"]
    pub fn seeds_for_kind(kind: VaultKind) -> [&'static [u8]; 2] {
        [VAULT_SEED, kind.seed()]
    }

    /// Seeds with bump for signing (used in invoke_signed)
    ///
    /// # Usage
    /// Seeds with bump for signing
    /// Usage: invoke_signed with these seeds
    pub fn signer_seeds(&self) -> [&[u8]; 3] {
        [
            VAULT_SEED,
            self.kind.seed(),
            std::slice::from_ref(&self.bump),
        ]
    }

    /// Derive the PDA address for a specific vault kind
    ///
    /// # Arguments
    /// * `kind` - Which vault type to derive
    /// * `program_id` - The GlobX program ID
    ///
    /// # Returns
    /// Tuple of (Pubkey, bump)
    pub fn derive_address(kind: VaultKind, program_id: &Pubkey) -> (Pubkey, u8) {
        Pubkey::find_program_address(&Self::seeds_for_kind(kind), program_id)
    }

    /// Derive deposit vault address
    pub fn derive_deposit_address(program_id: &Pubkey) -> (Pubkey, u8) {
        Self::derive_address(VaultKind::Deposit, program_id)
    }

    /// Derive main vault address
    pub fn derive_main_address(program_id: &Pubkey) -> (Pubkey, u8) {
        Self::derive_address(VaultKind::Main, program_id)
    }

    /// Derive withdrawal vault address
    pub fn derive_withdrawal_address(program_id: &Pubkey) -> (Pubkey, u8) {
        Self::derive_address(VaultKind::Withdrawal, program_id)
    }

    /// Verify a pubkey matches the expected vault PDA for a given kind
    ///
    /// # Arguments
    /// * `address` - The address to verify
    /// * `kind` - Expected vault kind
    /// * `program_id` - The GlobX program ID
    ///
    /// # Returns
    /// true if the address matches the derived PDA
    pub fn verify_address(address: &Pubkey, kind: VaultKind, program_id: &Pubkey) -> bool {
        let (expected, _) = Self::derive_address(kind, program_id);
        address == &expected
    }

    // INITIALIZATION

    /// Initialize the vault state
    ///
    /// # Arguments
    /// * `bump` - The bump seed from PDA derivation
    /// * `kind` - The type of vault (Deposit, Main, Withdrawal)
    /// * `timestamp` - Current Unix timestamp
    ///
    /// # Security
    /// - Called once per vault during program initialization
    /// - kind is immutable after this call
    pub fn initialize(&mut self, bump: u8, kind: VaultKind, timestamp: i64) {
        self.bump = bump;
        self.kind = kind;
        self.initialized_at = timestamp;
        self.paused = false;
        self.total_in = 0;
        self.total_out = 0;
        self.last_transfer_at = timestamp;
    }

    /// Check if the vault has been initialized
    ///
    /// A vault is considered initialized if it has a non-zero timestamp
    pub fn is_initialized(&self) -> bool {
        self.initialized_at > 0
    }

    // CIRCUIT BREAKER

    /// Pause this vault (circuit breaker)
    ///
    /// # Security
    /// - Only callable by governance
    /// - Takes effect immediately
    /// - Blocks all transfers to/from this vault
    pub fn pause(&mut self) {
        self.paused = true;
    }

    /// Unpause this vault
    ///
    /// # Security
    /// - Only callable by governance after timelock
    /// - Resumes normal operations
    pub fn unpause(&mut self) {
        self.paused = false;
    }

    /// Check if this vault is operational (not paused)
    pub fn is_operational(&self) -> bool {
        !self.paused
    }

    /// Require the vault to be operational, return error if paused
    pub fn require_operational(&self) -> Result<()> {
        require!(!self.paused, GlobxError::VaultPaused);
        Ok(())
    }

    // AUDIT TRAIL - TRANSFER TRACKING

    /// Record an incoming transfer to this vault
    ///
    /// # Arguments
    /// * `amount` - Amount received
    /// * `timestamp` - Current Unix timestamp
    ///
    /// # Panics
    /// Panics on overflow (should never happen with reasonable amounts)
    pub fn record_incoming(&mut self, amount: u64, timestamp: i64) {
        self.total_in = self
            .total_in
            .checked_add(amount)
            .expect("total_in overflow - critical accounting error");
        self.last_transfer_at = timestamp;
    }

    /// Record an outgoing transfer from this vault
    ///
    /// # Arguments
    /// * `amount` - Amount sent
    /// * `timestamp` - Current Unix timestamp
    ///
    /// # Panics
    /// Panics on overflow (should never happen with reasonable amounts)
    pub fn record_outgoing(&mut self, amount: u64, timestamp: i64) {
        self.total_out = self
            .total_out
            .checked_add(amount)
            .expect("total_out overflow - critical accounting error");
        self.last_transfer_at = timestamp;
    }

    /// Get the expected balance based on audit trail
    ///
    /// # Returns
    /// total_in - total_out (expected token account balance)
    ///
    /// # Panics
    /// Panics if total_out > total_in (should never happen)
    pub fn expected_balance(&self) -> u64 {
        self.total_in
            .checked_sub(self.total_out)
            .expect("negative balance - critical accounting error")
    }

    /// Verify actual balance matches expected
    ///
    /// # Arguments
    /// * `actual_balance` - Current token account balance
    ///
    /// # Returns
    /// Ok(()) if balanced, Err with discrepancy otherwise
    pub fn verify_balance(&self, actual_balance: u64) -> Result<()> {
        let expected = self.expected_balance();
        require!(actual_balance == expected, GlobxError::BalanceMismatch);
        Ok(())
    }

    // TRANSFER VALIDATION

    /// Validate that a transfer from this vault to another is allowed
    ///
    /// # Arguments
    /// * `target_kind` - The destination vault type
    ///
    /// # Returns
    /// Ok(()) if transfer is allowed, Err otherwise
    pub fn validate_transfer_to(&self, target_kind: VaultKind) -> Result<()> {
        require!(
            self.kind.can_transfer_to(&target_kind),
            GlobxError::InvalidTransferDirection
        );
        Ok(())
    }

    /// Validate this vault can receive external deposits
    pub fn validate_can_receive_external(&self) -> Result<()> {
        require!(
            self.kind.can_receive_external(),
            GlobxError::InvalidVaultForDeposit
        );
        Ok(())
    }

    /// Validate this vault can send to external destinations
    pub fn validate_can_send_external(&self) -> Result<()> {
        require!(
            self.kind.can_send_external(),
            GlobxError::InvalidVaultForWithdrawal
        );
        Ok(())
    }

    /// Validate this vault can execute DEX swaps
    pub fn validate_can_swap(&self) -> Result<()> {
        require!(
            self.kind.can_execute_swaps(),
            GlobxError::InvalidVaultForSwap
        );
        Ok(())
    }
}

/// Helper functions for working with vault token accounts

impl VaultState {
    ///  Get the associated token account address for a given mint
    ///  
    /// Each token the vault holds has an ATA derived from:
    /// - Vault PDA (owner)
    /// - Token mint
    /// - Token program ID
    ///
    /// # Arguments
    /// * `vault_pda` - The vault PDA address
    /// * `mint` - The token mint address
    ///
    /// # Returns
    /// The ATA address for this vault + mint combination
    pub fn get_token_account(vault_pda: &Pubkey, mint: &Pubkey) -> Pubkey {
        anchor_spl::associated_token::get_associated_token_address(vault_pda, mint)
    }

    /// Verify a token account belongs to this vault
    ///
    /// # Arguments
    /// * `token_account` - The token account to verify
    /// * `vault_pda` - The vault PDA address
    /// * 'mint' - The mint of the token account to verify
    ///
    /// # Returns
    /// true if the token account belongs the vault_pda and the given mint
    pub fn verify_token_account(token_account: &Pubkey, vault_pda: &Pubkey, mint: &Pubkey) -> bool {
        let expected = Self::get_token_account(vault_pda, mint);
        token_account == &expected
    }
}

// HELPER TRAIT FOR BATCH OPERATIONS

/// Represents all three vaults for initialization and reconciliation
pub struct ThreeVaultSystem {
    pub deposit: Pubkey,
    pub main: Pubkey,
    pub withdrawal: Pubkey,
}

impl ThreeVaultSystem {
    /// Derive all three vault addresses
    pub fn derive_all(program_id: &Pubkey) -> Self {
        let (deposit, _) = VaultState::derive_deposit_address(program_id);
        let (main, _) = VaultState::derive_main_address(program_id);
        let (withdrawal, _) = VaultState::derive_withdrawal_address(program_id);

        Self {
            deposit,
            main,
            withdrawal,
        }
    }

    /// Get all vault addresses as a vector
    pub fn all_addresses(&self) -> Vec<Pubkey> {
        vec![self.deposit, self.main, self.withdrawal]
    }
}

// UNIT TESTS

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn test_vault_state_size() {
        // Verify our size constant is adequate
        // Note: Anchor adds 8-byte discriminator automatically
        let expected_min = 8 + 1 + 8 + 1 + 1 + 8 + 8 + 8; // discriminator + fields = 43
        assert!(VaultState::SIZE >= expected_min);
        assert_eq!(VaultState::SIZE, 64); // Our constant
    }

    #[test]
    fn test_vault_kind_transfer_rules() {
        // Allowed flows
        assert!(VaultKind::Deposit.can_transfer_to(&VaultKind::Main));
        assert!(VaultKind::Main.can_transfer_to(&VaultKind::Withdrawal));

        // Disallowed flows
        assert!(!VaultKind::Deposit.can_transfer_to(&VaultKind::Withdrawal));
        assert!(!VaultKind::Deposit.can_transfer_to(&VaultKind::Deposit));
        assert!(!VaultKind::Main.can_transfer_to(&VaultKind::Deposit));
        assert!(!VaultKind::Main.can_transfer_to(&VaultKind::Main));
        assert!(!VaultKind::Withdrawal.can_transfer_to(&VaultKind::Main));
        assert!(!VaultKind::Withdrawal.can_transfer_to(&VaultKind::Deposit));
        assert!(!VaultKind::Withdrawal.can_transfer_to(&VaultKind::Withdrawal));
    }

    #[test]
    fn test_vault_kind_external_flows() {
        // Only Deposit can receive external
        assert!(VaultKind::Deposit.can_receive_external());
        assert!(!VaultKind::Main.can_receive_external());
        assert!(!VaultKind::Withdrawal.can_receive_external());

        // Only Withdrawal can send external
        assert!(!VaultKind::Deposit.can_send_external());
        assert!(!VaultKind::Main.can_send_external());
        assert!(VaultKind::Withdrawal.can_send_external());
    }

    #[test]
    fn test_vault_kind_swap_capability() {
        assert!(!VaultKind::Deposit.can_execute_swaps());
        assert!(VaultKind::Main.can_execute_swaps());
        assert!(!VaultKind::Withdrawal.can_execute_swaps());
    }

    #[test]
    fn test_vault_initialization() {
        let mut vault = VaultState::default();
        assert!(!vault.is_initialized());

        vault.initialize(255, VaultKind::Deposit, 1704067200);
        assert!(vault.is_initialized());
        assert_eq!(vault.bump, 255);
        assert_eq!(vault.kind, VaultKind::Deposit);
        assert_eq!(vault.initialized_at, 1704067200);
        assert!(!vault.paused);
        assert_eq!(vault.total_in, 0);
        assert_eq!(vault.total_out, 0);
    }

    #[test]
    fn test_circuit_breaker() {
        let mut vault = VaultState::default();
        vault.initialize(255, VaultKind::Main, 1704067200);

        assert!(vault.is_operational());
        assert!(vault.require_operational().is_ok());

        vault.pause();
        assert!(!vault.is_operational());
        assert!(vault.require_operational().is_err());

        vault.unpause();
        assert!(vault.is_operational());
        assert!(vault.require_operational().is_ok());
    }

    #[test]
    fn test_vault_kind_seeds() {
        assert_eq!(VaultKind::Deposit.seed(), b"deposit");
        assert_eq!(VaultKind::Main.seed(), b"main");
        assert_eq!(VaultKind::Withdrawal.seed(), b"withdrawal");
    }

    #[test]
    fn test_audit_trail() {
        let mut vault = VaultState::default();
        vault.initialize(255, VaultKind::Main, 1704067200);

        // Record incoming
        vault.record_incoming(1_000_000, 1704067300);
        assert_eq!(vault.total_in, 1_000_000);
        assert_eq!(vault.expected_balance(), 1_000_000);

        // Record more incoming
        vault.record_incoming(500_000, 1704067400);
        assert_eq!(vault.total_in, 1_500_000);
        assert_eq!(vault.expected_balance(), 1_500_000);

        // Record outgoing
        vault.record_outgoing(400_000, 1704067500);
        assert_eq!(vault.total_out, 400_000);
        assert_eq!(vault.expected_balance(), 1_100_000);
    }

    #[test]
    fn test_signer_seeds() {
        let vault = VaultState {
            bump: 254,
            initialized_at: 1704067200,
            kind: VaultKind::Main,
            paused: false,
            total_in: 0,
            total_out: 0,
            last_transfer_at: 1704067200,
        };

        let seeds = vault.signer_seeds();
        assert_eq!(seeds[0], VAULT_SEED);
        assert_eq!(seeds[1], b"main");
        assert_eq!(seeds[2], &[254u8]);
    }

    #[test]
    fn test_derive_address_deterministic() {
        let program_id = Pubkey::new_unique();

        // Each vault kind should have different address
        let (deposit_addr, _) = VaultState::derive_deposit_address(&program_id);
        let (main_addr, _) = VaultState::derive_main_address(&program_id);
        let (withdrawal_addr, _) = VaultState::derive_withdrawal_address(&program_id);

        assert_ne!(deposit_addr, main_addr);
        assert_ne!(main_addr, withdrawal_addr);
        assert_ne!(deposit_addr, withdrawal_addr);

        // Same kind should always derive same address
        let (deposit_addr2, _) = VaultState::derive_deposit_address(&program_id);
        assert_eq!(deposit_addr, deposit_addr2);
    }

    #[test]
    fn test_verify_address() {
        let program_id = Pubkey::new_unique();

        let (deposit_addr, _) = VaultState::derive_deposit_address(&program_id);

        assert!(VaultState::verify_address(
            &deposit_addr,
            VaultKind::Deposit,
            &program_id
        ));
        assert!(!VaultState::verify_address(
            &deposit_addr,
            VaultKind::Main,
            &program_id
        ));
    }

    #[test]
    fn test_three_vault_system() {
        let program_id = Pubkey::new_unique();
        let system = ThreeVaultSystem::derive_all(&program_id);

        let addresses = system.all_addresses();
        assert_eq!(addresses.len(), 3);

        // All addresses should be unique
        assert_ne!(addresses[0], addresses[1]);
        assert_ne!(addresses[1], addresses[2]);
        assert_ne!(addresses[0], addresses[2]);
    }
}

// THREE-VAULT ARCHITECTURE - OPERATIONAL GUIDE

// INITIALIZATION:
// 1. Deploy program
// 2. Initialize all three vaults via initialize_three_vaults instruction
// 3. Create ATAs for each vault for supported tokens
// 4. Add tokens to whitelist via governance

// DAILY OPERATIONS:

// User Deposits:
// 1. User completes Stripe payment
// 2. Backend calls user_to_deposit instruction
// 3. Deposit vault receives USDC
// 4. Event emitted for reconciliation

// Liquidity Consolidation (Admin):
// 1. Admin reviews deposit vault balance
// 2. Admin calls deposit_to_main instruction
// 3. Funds move to main vault for trading
// 4. Event emitted for reconciliation

// Trading:
// 1. User requests swap via Web2 interface
// 2. Backend validates user balance in DB
// 3. Backend calls execute_swap on MAIN vault only
// 4. Swap executes via Jupiter/Kamino
// 5. Event emitted for reconciliation

// Withdrawal Staging (Admin):
// 1. Admin reviews pending withdrawal queue
// 2. Admin calls main_to_withdrawal instruction
// 3. Funds staged in withdrawal vault
// 4. Event emitted for reconciliation

// User Withdrawals:
// 1. User requests withdrawal
// 2. Backend validates sufficient staged funds
// 3. Backend calls withdrawal_to_user instruction
// 4. Funds sent to user's off-ramp wallet
// 5. Event emitted for reconciliation

// EMERGENCY PROCEDURES:

// Pause Single Vault:
// - Governance can pause any vault independently
// - Example: Pause deposit vault if on-ramp compromised

// Pause All Vaults:
// - Governance can pause all three vaults
// - Used for critical security incidents

// Reconciliation:
// - Every 15 minutes, compare:
//   - vault.total_in - vault.total_out == ATA balance
//   - Sum of user balances in DB == total vault balances
// - Auto-pause if discrepancy > 1%

// MONITORING QUERIES:

// Get vault health:
// ```
// for vault in [deposit, main, withdrawal]:
//     expected = vault.total_in - vault.total_out
//     actual = get_token_balance(vault.ata)
//     health = expected == actual
// ```

// Track fund flow:
// - All VaultTransfer events indexed by backend
// - Real-time dashboard shows funds in each vault
// - Alerts if funds in deposit vault exceed threshold
//
