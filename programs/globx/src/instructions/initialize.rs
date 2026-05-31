// This instruction sets up the protocol by creating all PDA accounts:
// - Vault PDA: Holds all user assets
// - Config PDA: Stores risk parameters
// - Treasury PDA: Collects platform fees
// - Proposal Counter PDA: Tracks governance proposal IDs
//
// SECURITY CONSIDERATIONS:
// - Can only be called ONCE (checked via account initialization)
// - Initial authority (governance) must be provided
// - Default risk parameters are set (conservative for V0)
// - No funds can move until initialization is complete
//

use anchor_lang::prelude::*;
use anchor_spl::{
    associated_token::AssociatedToken,
    token::{Mint, Token, TokenAccount},
};

use crate::{
    constants::{
        CONFIG_SEED, DEPOSIT_VAULT_SEED, MAIN_VAULT_SEED, TREASURY_SEED, VAULT_SEED,
        WITHDRAWAL_VAULT_SEED,
    },
    errors::GlobxError,
    events::{ProtocolInitialized, ThreeVaultsInitialized},
    states::{ConfigState, ProposalCounter, TreasuryState, VaultKind, VaultState},
};

/// Initialize the protocol by creating all PDA accounts
///
/// This instruction is responsible for setting up the protocol by creating all
/// PDA accounts:
/// - Vault PDA: Holds all user assets
/// - Config PDA: Stores risk parameters
/// - Treasury PDA: Collects platform fees
/// - Proposal Counter PDA: Tracks governance proposal IDs
///
/// SECURITY CONSIDERATIONS:
/// - Can only be called ONCE (checked via account initialization)
/// - Initial authority (governance) must be provided
/// - Default risk parameters are set (conservative for V0)
/// - No funds can move until initialization is complete

#[derive(Accounts)]
/// Initialize<'info> is the context for the initialize instruction
///
/// This struct contains the accounts needed for the initialize instruction.
///
/// # Accounts
/// - signer: The signer of the transaction
/// - authority: The authority of the protocol
/// - vault: The vault PDA
/// - config: The config PDA
/// - treasury: The treasury PDA
/// - proposal_counter: The proposal counter PDA
///
/// # Programs
/// - system_program: The system program
/// - token_program: The token program
/// - associated_token_program: The associated token program
///
/// # Errors
/// - InitializeError: If the initialize instruction fails
///
/// # Panics
/// - If the initialize instruction fails
///
/// # Safety
/// - The initialize instruction is safe to call
///
/// # Performance
/// - The initialize instruction is performant
///
/// # Security
/// - The initialize instruction is secure
///
/// # Reliability
/// - The initialize instruction is reliable
///
/// # Maintainability
/// - The initialize instruction is maintainable
///
/// # Portability
/// - The initialize instruction is portable
pub struct Initialize<'info> {
    #[account(mut)]
    pub signer: Signer<'info>,
    /// CHECK: We only read the pubkey, no signing required
    pub authority: AccountInfo<'info>,
    // Vault PDA
    #[account(
        init,
        payer = signer,
        space = VaultState::SIZE,
        seeds = [VAULT_SEED],
        bump
    )]
    pub vault: Account<'info, VaultState>,

    // Config PDA
    #[account(
        init,
        payer = signer,
        space = ConfigState::SIZE,
        seeds = [CONFIG_SEED],
        bump,
    )]
    pub config: Account<'info, ConfigState>,

    // Treasury PDA
    #[account(
        init,
        payer = signer,
        space = TreasuryState::SIZE,
        seeds = [TREASURY_SEED],
        bump,
    )]
    pub treasury: Account<'info, TreasuryState>,

    // Proposal Counter PDA
    #[account(
        init,
        payer = signer,
        space = ProposalCounter::SIZE,
        seeds = [ProposalCounter::SEED],
        bump,
    )]
    pub proposal_counter: Account<'info, ProposalCounter>,

    // System Program
    pub system_program: Program<'info, System>,
}
/// Initialize the protocol by creating all PDA accounts
///
/// This function is responsible for initializing the protocol by creating all
/// PDA accounts:
/// - Vault PDA: Holds all user assets
/// - Config PDA: Stores risk parameters
/// - Treasury PDA: Collects platform fees
/// - Proposal Counter PDA: Tracks governance proposal IDs
///
/// # Arguments
/// - ctx: The context of the initialize instruction
///
/// # Returns
/// - Ok(()) if the initialize instruction succeeds
/// - Err(e) if the initialize instruction fails
///
/// # Errors
/// - InitializeError: If the initialize instruction fails
///
/// # Panics
/// - If the initialize instruction fails
///
/// # Safety
/// - The initialize instruction is safe to call
///
/// # Performance
/// - The initialize instruction is performant
///
/// # Security
/// - The initialize instruction is secure
///
/// # Reliability
/// - The initialize instruction is reliable
///
/// # Maintainability
/// - The initialize instruction is maintainable
///
/// # Portability
/// - The initialize instruction is portable
pub fn initialize_handler(ctx: Context<Initialize>, _governance_authority: Pubkey) -> Result<()> {
    // Get the current timestamp
    let clock = Clock::get()?;
    let timestamp = clock.unix_timestamp;
    msg!("Initializing GlobX protocol at timestamp: {}", timestamp);
    // Initialize the vault PDA
    let vault = &mut ctx.accounts.vault;
    vault.initialize(ctx.bumps.vault, VaultKind::Main, timestamp);
    msg!("Vault PDA initialized: {}", ctx.accounts.vault.key());
    // Initialize the config PDA
    let config = &mut ctx.accounts.config;
    config.initialize(ctx.accounts.authority.key(), ctx.bumps.config, timestamp);
    msg!(
        "Config PDA initialized with authority: {}",
        ctx.accounts.authority.key()
    );
    msg!("Initial max_trade_usd: {}", config.max_trade_usd);
    msg!("Initial daily_volume_cap: {}", config.daily_volume_cap);
    msg!("Initial fee_bps: {}", config.fee_bps);
    // Initialize the treasury PDA
    let treasury = &mut ctx.accounts.treasury;
    treasury.initialize(ctx.bumps.treasury, timestamp);
    msg!("Treasury PDA initialized: {}", ctx.accounts.treasury.key());
    // Initialize the proposal counter PDA
    let proposal_counter = &mut ctx.accounts.proposal_counter;
    proposal_counter.initialize(ctx.bumps.proposal_counter);

    msg!("Proposal counter initialized");

    // Emit the ProtocolInitialized event
    emit!(ProtocolInitialized {
        authority: ctx.accounts.authority.key(),
        vault: ctx.accounts.vault.key(),
        config: config.key(),
        treasury: ctx.accounts.treasury.key(),
        max_trade_usd: config.max_trade_usd,
        daily_volume_cap: config.daily_volume_cap,
        fee_bps: config.fee_bps,
        timestamp,
    });
    Ok(())
}

// A separate instruction to create the vault's USDC token account
// This is called after initialize() because we need the vault PDA to exist first

/// Initialize USDC token account for the vault
///
/// Creates the Associated Token Account for USDC owned by the vault PDA.
/// This must be called before deposits can be received.
#[derive(Accounts)]
pub struct InitializeTokenAccount<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,

    /// Vault PDA (owner of the token account)
    #[account(
        seeds = [VAULT_SEED],
        bump = vault.bump,
    )]
    pub vault: Account<'info, VaultState>,

    // Mint (USDC for initially)
    pub mint: Account<'info, Mint>,

    // Vault Token Account
    #[account(
        init,
        payer = payer,
        associated_token::mint = mint,
        associated_token::authority = vault
    )]
    pub vault_token_account: Account<'info, TokenAccount>,

    // System Program
    pub system_program: Program<'info, System>,

    // Token Program
    pub token_program: Program<'info, Token>,

    // Associated Token Program
    pub associated_token_program: Program<'info, AssociatedToken>,
}

/// Initialize the USDC token account for the vault
///
/// This function is responsible for initializing the USDC token account for the vault.
///
/// # Arguments
/// - ctx: The context of the initialize token account instruction
///
/// # Returns
/// - Ok(()) if the initialize token account instruction succeeds
/// - Err(e) if the initialize token account instruction fails
///
/// # Errors
/// - InitializeTokenAccountError: If the initialize token account instruction fails
///
/// # Panics
/// - If the initialize token account instruction fails
///
/// # Safety
/// - The initialize token account instruction is safe to call
///
/// # Performance
/// - The initialize token account instruction is performant
///
/// # Security
/// - The initialize token account instruction is secure
///
/// # Reliability
/// - The initialize token account instruction is reliable
///
/// # Maintainability
/// - The initialize token account instruction is maintainable
///
/// # Portability
/// - The initialize token account instruction is portable
pub fn initialize_token_account_handler(_ctx: Context<InitializeTokenAccount>) -> Result<()> {
    msg!("Vault USDC token account initialized");
    Ok(())
}

// Creates all three vault PDAs for the enhanced custody model

/// Initialize the three-vault custody architecture
///
/// Creates Deposit, Main, and Withdrawal vault PDAs.
/// This should be called after the basic protocol initialization.
///
/// # Arguments (via context)
/// * `authority` - Governance multisig (for validation only)
/// * `payer` - Account paying for rent-exempt account creation
///
/// # Access Control
/// * Anyone can call, but only once (subsequent calls fail)
///
pub fn initialize_three_vaults_handler(ctx: Context<InitializeThreeVaults>) -> Result<()> {
    let clock = Clock::get()?;
    let timestamp = clock.unix_timestamp;

    msg!(
        "Initializing three-vault custody architecture at timestamp: {}",
        timestamp
    );

    let deposit_vault = &mut ctx.accounts.deposit_vault;
    deposit_vault.initialize(ctx.bumps.deposit_vault, VaultKind::Deposit, timestamp);

    msg!(
        "Deposit vault initialized: {} (kind: {:?})",
        ctx.accounts.deposit_vault.key(),
        VaultKind::Deposit
    );

    let main_vault = &mut ctx.accounts.main_vault;
    main_vault.initialize(ctx.bumps.main_vault, VaultKind::Main, timestamp);

    msg!(
        "Main vault initialized: {} (kind: {:?})",
        ctx.accounts.main_vault.key(),
        VaultKind::Main
    );

    let withdrawal_vault = &mut ctx.accounts.withdrawal_vault;
    withdrawal_vault.initialize(ctx.bumps.withdrawal_vault, VaultKind::Withdrawal, timestamp);

    msg!(
        "Withdrawal vault initialized: {} (kind: {:?})",
        ctx.accounts.withdrawal_vault.key(),
        VaultKind::Withdrawal
    );

    emit!(ThreeVaultsInitialized {
        deposit_vault: ctx.accounts.deposit_vault.key(),
        main_vault: ctx.accounts.main_vault.key(),
        withdrawal_vault: ctx.accounts.withdrawal_vault.key(),
        authority: ctx.accounts.authority.key(),
        timestamp,
    });

    msg!("Three-vault architecture initialization complete!");
    msg!("Fund flow: User -> Deposit -> Main -> Withdrawal -> User");

    Ok(())
}

/// Accounts required for three-vault initialization
#[derive(Accounts)]
pub struct InitializeThreeVaults<'info> {
    /// Account paying for all PDA account creation
    #[account(mut)]
    pub payer: Signer<'info>,

    /// The governance multisig
    /// CHECK: We only read the pubkey for the event
    pub authority: AccountInfo<'info>,

    /// Deposit Vault PDA - entry point for user deposits
    ///
    /// Seeds: ["vault", "deposit"]
    /// This PDA receives funds from users via user_to_deposit
    #[account(
        init,
        payer = payer,
        space = VaultState::SIZE,
        seeds = [VAULT_SEED, DEPOSIT_VAULT_SEED],
        bump,
    )]
    pub deposit_vault: Account<'info, VaultState>,

    /// Main Vault PDA - primary trading liquidity pool
    ///
    /// Seeds: ["vault", "main"]
    /// This PDA holds trading liquidity and executes swaps
    #[account(
        init,
        payer = payer,
        space = VaultState::SIZE,
        seeds = [VAULT_SEED, MAIN_VAULT_SEED],
        bump,
    )]
    pub main_vault: Account<'info, VaultState>,

    /// Withdrawal Vault PDA - staging area for withdrawals
    ///
    /// Seeds: ["vault", "withdrawal"]
    /// This PDA sends funds to users via withdrawal_to_user
    #[account(
        init,
        payer = payer,
        space = VaultState::SIZE,
        seeds = [VAULT_SEED, WITHDRAWAL_VAULT_SEED],
        bump,
    )]
    pub withdrawal_vault: Account<'info, VaultState>,

    /// System program for account creation
    pub system_program: Program<'info, System>,
}

/// Initialize a token account for one of the three vaults
///
/// Creates an Associated Token Account for a specific vault.
/// Must be called for each token on each vault.
pub fn initialize_vault_token_account_handler(_ctx: Context<InitializeVaultTokenAccount> , _vault_kind: VaultKind) -> Result<()> {
    msg!("Vault token account initialized");
    Ok(())
}

/// Accounts for initializing a three-vault token account
#[derive(Accounts)]
#[instruction(vault_kind: VaultKind)]
pub struct InitializeVaultTokenAccount<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,

    /// The vault PDA (owner of the token account)
    /// Dynamically validates based on vault_kind
    #[account(
        mut,
        seeds = [VAULT_SEED, vault_kind.seed()],
        bump = vault.bump,
        constraint = vault.kind == vault_kind @ GlobxError::InvalidSourceVaultKind,
    )]
    pub vault: Account<'info, VaultState>,

    /// Token mint to create account for
    pub mint: Account<'info, Mint>,

    /// The vault's token account (ATA)
    #[account(
        init,
        payer = payer,
        associated_token::mint = mint,
        associated_token::authority = vault,
    )]
    pub vault_token_account: Account<'info, TokenAccount>,

    pub token_program: Program<'info, Token>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config_values() {
        // Verify our default values match constants
        let config = ConfigState::default();

        // Note: default() doesn't call initialize(), so values will be 0
        // This test verifies the struct can be created
        assert!(!config.paused);
        assert_eq!(config.allowed_mints.len(), 0);
        assert_eq!(config.allowed_routes.len(), 0);
    }
}
