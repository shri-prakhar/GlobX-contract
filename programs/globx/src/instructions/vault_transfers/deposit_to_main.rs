//
// This instruction consolidates funds from the Deposit vault to the Main vault.
// It is an admin-only operation that moves deposited funds into the trading pool.
//
// FLOW:
// Deposit Vault ATA → Main Vault ATA
//
// SECURITY:
// - Only governance authority can execute
// - Both vaults must be operational (not paused)
// - Directional enforcement: Deposit → Main only
// - PDA signs the transfer (no private keys)
// - Updates audit trail on both vaults
//
// TYPICAL USAGE:
// 1. Deposits accumulate in Deposit vault throughout the day
// 2. Admin reviews pending deposits and trading liquidity needs
// 3. Admin calls deposit_to_main to consolidate
// 4. Main vault receives funds for trading operations
//
// RATIONALE:
// Separating Deposit and Main vaults provides:
// - Clear audit trail of user deposits vs trading activity
// - Ability to pause deposits without affecting trading
// - Staged reconciliation checkpoints
// - Defense in depth against compromised components
//

use anchor_lang::prelude::*;
use anchor_spl::token::{transfer, Mint, Token, TokenAccount, Transfer};

use crate::{
    constants::{CONFIG_SEED, DEPOSIT_VAULT_SEED, MAIN_VAULT_SEED, VAULT_SEED},
    errors::GlobxError,
    events::VaultTransfer,
    states::{ConfigState, VaultKind, VaultState},
    types::VaultKindEvent,
};

/// Accounts for deposit_to_main instruction    /// # Arguments
/// * `authority` - The authority that can execute the instruction
/// * `config` - The configuration account
/// * `deposit_vault` - The deposit vault account
/// * `main_vault` - The main vault account
/// * `deposit_vault_token_account` - The deposit vault token account
/// * `main_vault_token_account` - The main vault token account
/// * `token_mint` - The mint for the token
/// * `token_program` - The token program
#[derive(Accounts)]
pub struct DepositToMain<'info> {
    #[account(
        constraint = authority.key() == config.authority @GlobxError::UnauthorizedGovernance,
    )]
    pub authority: Signer<'info>,

    #[account(
        mut,
        seeds = [VAULT_SEED, DEPOSIT_VAULT_SEED],
        bump = deposit_vault.bump,
        constraint = deposit_vault.kind == VaultKind::Deposit @ GlobxError::InvalidSourceVaultKind,
    )]
    pub deposit_vault: Account<'info, VaultState>,

    #[account(
        mut,
        seeds = [VAULT_SEED, MAIN_VAULT_SEED],
        bump = main_vault.bump,
        constraint = main_vault.kind == VaultKind::Main @ GlobxError::InvalidDestinationVaultKind,
    )]
    pub main_vault: Account<'info, VaultState>,

    #[account(
        mut,
        associated_token::mint = token_mint,
        associated_token::authority = deposit_vault,
    )]
    pub deposit_vault_token_account: Account<'info, TokenAccount>,

    #[account(
        mut,
        associated_token::mint = token_mint,
        associated_token::authority = main_vault,
    )]
    pub main_vault_token_account: Account<'info, TokenAccount>,

    pub token_mint: Account<'info, Mint>,

    #[account(
        mut,
        seeds = [CONFIG_SEED],
        bump = config.bump
    )]
    pub config: Account<'info, ConfigState>,
    pub token_program: Program<'info, Token>,
}

/// Parameters for deposit_to_main instruction
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug)]
pub struct DepositToMainParams {
    /// Amount to transfer (in token's native decimals)
    pub amount: u64,

    /// Unique transfer identifier for tracking
    pub transfer_id: [u8; 32],
}

///
/// # Arguments
/// * `ctx` - The instruction context containing all accounts
/// * `params` - Transfer parameters (amount, transfer_id)
///
/// # Returns
/// * `Result<()>` - Success or error
///
/// # Errors
/// * `UnauthorizedGovernance` - Caller is not governance authority
/// * `VaultPaused` - Either vault is paused
/// * `InsufficientVaultBalance` - Deposit vault has insufficient funds
/// * `TokenNotAllowed` - Token not whitelisted
///
/// # Events
/// Emits `VaultTransfer` event on success

pub fn deposit_to_main_handler(ctx: Context<DepositToMain>, params: DepositToMainParams) -> Result<()> {
    // Require the deposit vault to be operational
    ctx.accounts.deposit_vault.require_operational()?;
    // Require the main vault to be operational
    ctx.accounts.main_vault.require_operational()?;
    // Require the protocol to be paused
    require!(!ctx.accounts.config.paused, GlobxError::ProtocolPaused);
    // Validate the transfer to the main vault
    ctx.accounts
        .deposit_vault
        .validate_transfer_to(VaultKind::Main)?;
    // Get the mint key
    let mint_key = ctx.accounts.token_mint.key();
    // Require the mint to be allowed
    require!(
        ctx.accounts.config.is_mint_allowed(&mint_key),
        GlobxError::TokenNotAllowed
    );
    // Require the amount to be greater than 0
    require!(params.amount > 0, GlobxError::InvalidAmount);
    // Require the deposit vault token account to have enough balance
    require!(
        ctx.accounts.deposit_vault_token_account.amount >= params.amount,
        GlobxError::InsufficientVaultBalance
    );
    // Get the deposit vault
    let deposit_vault = &ctx.accounts.deposit_vault;
    // Get the deposit vault signer seeds
    let signer_seeds = deposit_vault.signer_seeds();
    // Get the signer seeds references
    let signer_seeds_refs: &[&[&[u8]]] = &[&signer_seeds];
    // Create the transfer context
    let transfer_ctx = CpiContext::new_with_signer(
        ctx.accounts.token_program.to_account_info(),
        Transfer {
            from: ctx.accounts.deposit_vault_token_account.to_account_info(),
            to: ctx.accounts.main_vault_token_account.to_account_info(),
            authority: ctx.accounts.deposit_vault.to_account_info(),
        },
        signer_seeds_refs,
    );

    // Transfer the tokens from the deposit vault to the main vault
    transfer(transfer_ctx, params.amount)?;
    // Get the clock

    let clock = Clock::get()?;
    let timestamp = clock.unix_timestamp;
    // Get the deposit vault
    let deposit_vault = &mut ctx.accounts.deposit_vault;
    // Record the outgoing transfer
    deposit_vault.record_outgoing(params.amount, timestamp);
    let source_total_out = deposit_vault.total_out;
    // Get the main vault
    let main_vault = &mut ctx.accounts.main_vault;
    // Record the incoming transfer
    main_vault.record_incoming(params.amount, timestamp);
    let dest_total_in = main_vault.total_in;
    // Emit the vault transfer event
    emit!(VaultTransfer {
        transfer_id: params.transfer_id,
        from_vault: VaultKindEvent::Deposit,
        to_vault: VaultKindEvent::Main,
        // Get the token mint key
        token_mint: mint_key,
        // Get the amount
        amount: params.amount,
        source_total_out,
        dest_total_in,
        // Get the initiator
        initiator: ctx.accounts.authority.key(),
        // Get the timestamp
        timestamp,
        // Get the slot
        slot: clock.slot,
    });

    // Log the vault transfer message
    msg!(
        "Vault transfer: {} tokens from Deposit to Main (Deposit out: {}, Main in: {})",
        params.amount,
        source_total_out,
        dest_total_in
    );

    // Return success
    Ok(())
}

/// Tests for deposit_to_main instruction
#[cfg(test)]
mod tests {
    use super::*;

    /// Test the serialization of the deposit_to_main parameters
    #[test]
    fn test_deposit_to_main_params_serialization() {
        // Create the parameters
        let params = DepositToMainParams {
            amount: 50_000_000_000, // $50,000 USDC
            transfer_id: [2u8; 32],
        };

        // Serialize the parameters
        let serialized = params.try_to_vec().unwrap();
        assert!(!serialized.is_empty());

        // Deserialize the parameters
        let deserialized = DepositToMainParams::try_from_slice(&serialized).unwrap();
        // Assert the amount is equal
        assert_eq!(deserialized.amount, params.amount);
        // Assert the transfer id is equal
        assert_eq!(deserialized.transfer_id, params.transfer_id);
    }
}
