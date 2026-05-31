use anchor_lang::prelude::*;

// Module declarations
pub mod constants;
pub mod cpi;
pub mod errors;
pub mod events;
pub mod instructions;
pub mod states;
pub mod types;
pub mod utils;

// Re-exports for cleaner external access
// pub use cpi::{DexRoute, JupiterRouteInfo, KaminoRouteInfo};
pub use events::{UserToVaultDeposit, VaultToUserWithdrawal, VaultTransfer};
pub use instructions::*;
pub use states::{ThreeVaultSystem, VaultKind};
pub use types::GovernanceActionType;
pub use types::VaultKindEvent;

pub const PROGRAM_VERSION: &str = "0.1.0";

pub const GIT_COMMIT: &str = env!("CARGO_PKG_VERSION");
declare_id!("MYCYuW3qGtkaG9pFq1WKfgWr69pWpGf846erKHCq4dz");

#[program]
pub mod globx {
    use super::*;

    /// Initialize the GlobX protocol
    /// Creates all required PDAs: Vault, Config, Treasury, ProposalCounter.
    /// Can only be called once by the deployer.
    ///
    ///     /// # Arguments
    /// * `governance_authority` - Address of the governance multisig
    ///
    /// # Accounts
    /// * `deployer` - Transaction fee payer and initial caller
    /// * `vault` - VaultState PDA to create
    /// * `config` - ConfigState PDA to create
    /// * `treasury` - TreasuryState PDA to create
    /// * `proposal_counter` - ProposalCounter PDA to create
    /// * `system_program` - Solana system program
    ///
    /// # Security
    /// - Called once during deployment
    /// - Sets governance authority (cannot be Pubkey::default)
    /// - Initializes all risk parameters to V0 defaults
    pub fn initialize(ctx: Context<Initialize>, governance_authority: Pubkey) -> Result<()> {
        msg!("Greetings from: {:?}", ctx.program_id);
        instructions::initialize::initialize_handler(ctx, governance_authority)
    }

    /// Initialize a token account for the vault
    ///
    /// Creates an Associated Token Account for the vault to hold a specific token.
    /// Called after initialize() for each supported token.
    ///
    /// # Accounts
    /// * `payer` - Transaction fee payer
    /// * `vault` - VaultState PDA (owner of the ATA)
    /// * `mint` - Token mint to create ATA for
    /// * `vault_token_account` - ATA to create
    ///
    /// # Security
    /// - Anyone can call (just creates ATA)
    /// - Token must be added to whitelist via governance to be tradeable
    pub fn initialize_token_account(ctx: Context<InitializeTokenAccount>) -> Result<()> {
        instructions::initialize::initialize_token_account_handler(ctx)
    }

    /// Initialize the three-vault custody architecture
    ///
    /// Creates Deposit, Main, and Withdrawal vault PDAs for enhanced security.
    /// This implements the segregated custody model where funds flow:
    /// User → Deposit → Main → Withdrawal → User
    ///
    /// # Accounts
    /// * `payer` - Transaction fee payer
    /// * `authority` - Governance authority (for reference in event)
    /// * `deposit_vault` - Deposit VaultState PDA to create
    /// * `main_vault` - Main VaultState PDA to create
    /// * `withdrawal_vault` - Withdrawal VaultState PDA to create
    ///
    /// # Security
    /// - Can only be called once
    /// - Creates three separate vault PDAs
    /// - Each vault has specific directional permissions
    pub fn initialize_three_vaults(ctx: Context<InitializeThreeVaults>) -> Result<()> {
        instructions::initialize::initialize_three_vaults_handler(ctx)
    }

    /// Initialize a token account for one of the three vaults
    ///
    /// Creates an ATA for a specific vault and token mint combination.
    /// Must be called for each token on each vault before transfers.
    ///
    /// # Arguments
    /// * `vault_kind` - Which vault to create the token account for
    ///
    /// # Accounts
    /// * `payer` - Transaction fee payer
    /// * `vault` - The vault PDA (validated by kind)
    /// * `mint` - Token mint to create ATA for
    pub fn initialize_vault_token_account(
        ctx: Context<InitializeVaultTokenAccount>,
        vault_kind: VaultKind,
    ) -> Result<()> {
        instructions::initialize::initialize_vault_token_account_handler(ctx , vault_kind)
    }

    // TRADING INSTRUCTIONS

    /// Execute a token swap via Jupiter or Kamino
    ///
    /// The core trading function. Swaps tokens through whitelisted DEX routes
    /// after validating all on-chain invariants.
    ///
    /// # Arguments
    /// * `params` - Swap parameters (amount, slippage, route data)
    ///
    /// # Flow
    /// 1. Validate all invariants (pause, size, daily cap, whitelist)
    /// 2. Deduct platform fee to treasury
    /// 3. Execute CPI to Jupiter/Kamino
    /// 4. Verify output meets minimum requirements
    /// 5. Update daily volume tracking
    /// 6. Emit events for off-chain indexing
    ///
    /// # Security
    /// - ALL invariant checks MUST pass
    /// - PDA signs the transfer (no human keys)
    /// - Slippage protection enforced
    /// - Daily volume cap limits exposure
    ///
    /// # Errors
    /// - `ProtocolPaused` - Protocol is paused
    /// - `TradeExceedsMaxSize` - Trade too large
    /// - `DailyVolumeLimitExceeded` - Daily cap reached
    /// - `TokenNotAllowed` - Token not whitelisted
    /// - `RouteNotAllowed` - DEX not whitelisted
    /// - `SlippageExceedsMax` - Slippage too high
    /// - `InsufficientOutput` - Output below minimum
    pub fn execute_swap(ctx: Context<ExecuteSwap>, params: SwapParams) -> Result<()> {
        instructions::execute_swap::execute_swap_handler(ctx, params)
    }

    // GOVERNANCE INSTRUCTIONS

    /// Emergency pause the protocol
    ///
    /// Instantly halts all trading. This is the ONLY governance action
    /// without a timelock, designed for emergency response.
    ///
    /// # Security
    /// - Only governance authority can pause
    /// - No timelock (instant effect)
    /// - Unpause requires 24-hour timelock
    pub fn pause(ctx: Context<Pause>) -> Result<()> {
        instructions::governance::pause_handler(ctx)
    }

    /// Create a governance proposal
    ///
    /// All configuration changes (except pause) must go through the
    /// proposal system with appropriate timelock delays.
    ///
    /// # Arguments
    /// * `action_type` - Type of governance action
    /// * `action_data` - Encoded parameters for the action
    ///
    /// # Timelock Durations
    /// - Pause: 0 (instant, but use pause() instead)
    /// - Unpause: 24 hours
    /// - Config changes: 24 hours
    /// - Program upgrade: 72 hours
    ///
    /// # Security
    /// - Only governance authority can create proposals
    /// - Proposals cannot move funds directly
    /// - All proposals are public and monitored
    pub fn create_proposal(
        ctx: Context<CreateProposal>,
        action_type: GovernanceActionType,
        action_data: Vec<u8>,
    ) -> Result<()> {
        instructions::governance::create_proposal_handler(ctx, action_type, action_data)
    }

    /// Execute a governance proposal
    ///
    /// Applies the configuration change after timelock expires.
    ///
    /// # Security
    /// - Proposal must be past timelock
    /// - Proposal must not be expired (7 days after executable)
    /// - Only governance authority can execute
    pub fn execute_proposal(ctx: Context<ExecuteProposal>) -> Result<()> {
        instructions::governance::execute_proposal_handler(ctx)
    }

    /// Cancel a governance proposal
    ///
    /// Cancels a pending proposal before execution.
    ///
    /// # Security
    /// - Only governance authority can cancel
    /// - Cannot cancel executed proposals
    pub fn cancel_proposal(ctx: Context<CancelProposal>) -> Result<()> {
        instructions::governance::cancel_proposal_handler(ctx)
    }

    /// Withdraw collected platform fees
    ///
    /// Transfers accumulated fees from treasury to a destination wallet.
    ///
    /// # Arguments
    /// * `amount` - Amount to withdraw
    ///
    /// # Security
    /// - Only governance authority can withdraw fees
    /// - Fees are separate from user funds (treasury vs vault)
    /// - Full audit trail via events
    pub fn withdraw_fees(ctx: Context<WithdrawFees>, amount: u64) -> Result<()> {
        instructions::governance::withdraw_fees_handler(ctx, amount)
    }

    // THREE-VAULT ARCHITECTURE INSTRUCTIONS

    // Fund Flow Diagram:
    // ┌─────────┐    ┌─────────────┐    ┌──────────┐    ┌───────────────┐    ┌─────────┐
    // │  USER   │───▶│   DEPOSIT   │───▶│   MAIN   │───▶│  WITHDRAWAL   │───▶│  USER   │
    // │(on-ramp)│    │    VAULT    │    │  VAULT   │    │    VAULT      │    │(off-ramp)│
    // └─────────┘    └─────────────┘    └──────────┘    └───────────────┘    └─────────┘

    /// Deposit tokens from user to Deposit vault
    ///
    /// Entry point for all user funds into the system.
    /// Called after user completes fiat payment.
    ///
    /// # Arguments
    /// * `params` - Deposit parameters (amount, deposit_id)
    ///
    /// # Flow
    /// 1. Validate deposit vault is operational
    /// 2. Verify token is whitelisted
    /// 3. Transfer from source to Deposit vault
    /// 4. Update audit trail (total_in)
    /// 5. Emit UserToVaultDeposit event
    ///
    /// # Security
    /// - Source authority must sign
    /// - Only Deposit vault can receive external funds
    pub fn user_to_deposit(ctx: Context<UserToDeposit>, params: UserToDepositParams) -> Result<()> {
        instructions::vault_transfers::user_to_deposit_handler(ctx, params)
    }

    /// Transfer tokens from Deposit vault to Main vault
    ///
    /// Admin operation to consolidate deposits into trading liquidity.
    ///
    /// # Arguments
    /// * `params` - Transfer parameters (amount, transfer_id)
    ///
    /// # Flow
    /// 1. Validate both vaults are operational
    /// 2. Verify transfer direction (Deposit → Main)
    /// 3. Execute PDA-signed transfer
    /// 4. Update audit trails on both vaults
    /// 5. Emit VaultTransfer event
    ///
    /// # Security
    /// - Only governance authority can execute
    /// - Directional enforcement
    pub fn deposit_to_main(ctx: Context<DepositToMain>, params: DepositToMainParams) -> Result<()> {
        instructions::vault_transfers::deposit_to_main_handler(ctx, params)
    }

    /// Transfer tokens from Main vault to Withdrawal vault
    ///
    /// Admin operation to stage funds for pending withdrawals.
    ///
    /// # Arguments
    /// * `params` - Transfer parameters (amount, transfer_id)
    ///
    /// # Flow
    /// 1. Validate both vaults are operational
    /// 2. Verify transfer direction (Main → Withdrawal)
    /// 3. Execute PDA-signed transfer
    /// 4. Update audit trails on both vaults
    /// 5. Emit VaultTransfer event
    ///
    /// # Security
    /// - Only governance authority can execute
    /// - Directional enforcement
    pub fn main_to_withdrawal(
        ctx: Context<MainToWithdrawal>,
        params: MainToWithdrawalParams,
    ) -> Result<()> {
        instructions::vault_transfers::main_to_withdrawal_handler(ctx, params)
    }

    /// Withdraw tokens from Withdrawal vault to user
    ///
    /// Exit point for all user funds leaving the system.
    /// Admin-initiated for compliance and batch processing.
    ///
    /// # Arguments
    /// * `params` - Withdrawal parameters (amount, withdrawal_id)
    ///
    /// # Flow
    /// 1. Validate Withdrawal vault is operational
    /// 2. Verify withdrawal limits
    /// 3. Execute PDA-signed transfer to destination
    /// 4. Update audit trail (total_out)
    /// 5. Emit VaultToUserWithdrawal event
    ///
    /// # Security
    /// - Only governance authority can execute
    /// - Only Withdrawal vault can send external funds
    pub fn withdrawal_to_user(
        ctx: Context<WithdrawalToUser>,
        params: WithdrawalToUserParams,
    ) -> Result<()> {
        instructions::vault_transfers::withdrawal_to_user_handler(ctx, params)
    }

    // PER-VAULT GOVERNANCE INSTRUCTIONS

    /// Pause a specific vault (per-vault circuit breaker)
    ///
    /// Allows pausing individual vaults for targeted emergency response.
    /// - Pause Deposit: Block new incoming funds
    /// - Pause Main: Block trading operations
    /// - Pause Withdrawal: Block outgoing funds
    ///
    /// # Arguments
    /// * `params` - Contains vault_kind and reason
    ///
    /// # Security
    /// - Only governance authority can execute
    /// - Takes effect immediately (no timelock for emergencies)
    pub fn pause_vault(ctx: Context<PauseVault>, params: PauseVaultParams) -> Result<()> {
        instructions::vault_governance::pause_vault_handler(ctx, params)
    }

    /// Unpause a specific vault
    ///
    /// Resumes operations for a previously paused vault.
    ///
    /// # Arguments
    /// * `vault_kind` - Which vault to unpause
    ///
    /// # Security
    /// - Only governance authority can execute
    /// - Should only be called after incident resolution
    pub fn unpause_vault(ctx: Context<UnpauseVault>, vault_kind: VaultKind) -> Result<()> {
        instructions::vault_governance::unpause_vault_handler(ctx, vault_kind)
    }

    /// Pause all three vaults at once (emergency full stop)
    ///
    /// Use for critical security incidents requiring immediate halt
    /// of all fund movements.
    ///
    /// # Arguments
    /// * `reason` - 32-byte reason for audit trail
    ///
    /// # Security
    /// - Only governance authority can execute
    /// - Takes effect immediately
    pub fn pause_all_vaults(ctx: Context<PauseAllVaults>, reason: [u8; 32]) -> Result<()> {
        instructions::vault_governance::pause_all_vaults_handler(ctx, reason)
    }
}
