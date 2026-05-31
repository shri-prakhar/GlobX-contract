//
// This instruction stages funds from the Main vault to the Withdrawal vault.
// It is an admin-only operation that pre-stages funds for pending withdrawals.
//
// FLOW:
// Main Vault ATA → Withdrawal Vault ATA
//
// SECURITY:
// - Only governance authority can execute
// - Both vaults must be operational (not paused)
// - Directional enforcement: Main → Withdrawal only
// - PDA signs the transfer (no private keys)
// - Updates audit trail on both vaults
//
// TYPICAL USAGE:
// 1. Users request withdrawals throughout the day
// 2. Backend tracks pending withdrawal queue in database
// 3. Admin calculates total pending withdrawals
// 4. Admin calls main_to_withdrawal to stage funds
// 5. Withdrawal vault now has funds to fulfill requests
//
// RATIONALE:
// Separating Main and Withdrawal vaults provides:
// - Trading liquidity is not directly accessible for withdrawals
// - Clear audit trail of trading activity vs withdrawals
// - Ability to pause withdrawals without affecting trading
// - Batching efficiency for withdrawal processing
//

use anchor_lang::prelude::*;
use anchor_spl::token::{transfer, Mint, Token, TokenAccount, Transfer};

use crate::{
    constants::{CONFIG_SEED, MAIN_VAULT_SEED, VAULT_SEED, WITHDRAWAL_VAULT_SEED},
    errors::GlobxError,
    events::VaultTransfer,
    states::{ConfigState, VaultKind, VaultState},
    types::VaultKindEvent,
};
/// Accounts required for main_to_withdrawal instruction
#[derive(Accounts)]
pub struct MainToWithdrawal<'info> {
    #[account(
        constraint = authority.key() == config.authority @ GlobxError::UnauthorizedGovernance,
    )]
    pub authority: Signer<'info>,
    #[account(
        mut,
        seeds = [CONFIG_SEED],
        bump = config.bump,
    )]
    pub config: Account<'info, ConfigState>,
    #[account(
        mut,
        seeds = [VAULT_SEED , MAIN_VAULT_SEED],
        bump = main_vault.bump,
        constraint = main_vault.kind == VaultKind::Main @GlobxError::InvalidSourceVaultKind,
    )]
    pub main_vault: Account<'info, VaultState>,
    #[account(
        mut,
        seeds = [VAULT_SEED , WITHDRAWAL_VAULT_SEED],
        bump = withdrawal_vault.bump,
        constraint = withdrawal_vault.kind == VaultKind::Withdrawal @GlobxError::InvalidSourceVaultKind,
    )]
    pub withdrawal_vault: Account<'info, VaultState>,
    #[account(
        mut,
        associated_token::mint = token_mint,
        associated_token::authority = main_vault,
    )]
    pub main_vault_token_account: Account<'info, TokenAccount>,
    #[account(
        mut,
        associated_token::mint = token_mint,
        associated_token::authority = withdrawal_vault,
    )]
    pub withdrawal_vault_token_account: Account<'info, TokenAccount>,
    pub token_mint: Account<'info, Mint>,
    pub token_program: Program<'info, Token>,
}

/// Parameters for main_to_withdrawal instruction
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug)]
pub struct MainToWithdrawalParams {
    /// Amount to transfer (in token's native decimals)
    pub amount: u64,

    /// Unique transfer identifier for tracking
    pub transfer_id: [u8; 32],
}

/// Stages funds from the Main vault to the Withdrawal vault
///
/// # Arguments
/// * `ctx` - The instruction context
/// * `params` - The parameters for the main_to_withdrawal instruction
///
/// # Security
/// - Only governance authority can execute
/// - Both vaults must be operational (not paused)
pub fn main_to_withdrawal_handler(
    ctx: Context<MainToWithdrawal>,
    params: MainToWithdrawalParams,
) -> Result<()> {
    // Require the main vault to be operational
    ctx.accounts.main_vault.require_operational()?;
    // Require the withdrawal vault to be operational
    ctx.accounts.withdrawal_vault.require_operational()?;
    // Require the protocol to be paused
    require!(!ctx.accounts.config.paused, GlobxError::ProtocolPaused);
    // Validate the transfer to the withdrawal vault
    ctx.accounts
        .main_vault
        .validate_transfer_to(VaultKind::Withdrawal)?;
    // Get the mint
    let mint = ctx.accounts.token_mint.key();
    // Require the mint to be allowed
    require!(
        ctx.accounts.config.is_mint_allowed(&mint),
        GlobxError::TokenNotAllowed
    );
    // Require the amount to be greater than 0
    require!(params.amount > 0, GlobxError::InvalidAmount);
    // Require the main vault token account to have enough balance
    require!(
        ctx.accounts.main_vault_token_account.amount >= params.amount,
        GlobxError::InsufficientVaultBalance
    );
    // Get the main vault
    let main_vault = &ctx.accounts.main_vault;
    // Get the signer seeds
    let signer_seeds = main_vault.signer_seeds();
    // Get the signer seeds references
    let signer_seeds_refs: &[&[u8]] = &signer_seeds;
    // Get the signer seeds slice
    let signer_seeds_slice: &[&[&[u8]]] = &[signer_seeds_refs];

    // Transfer tokens from main vault to withdrawal vault using the signer seeds
    let transfer_ctx = CpiContext::new_with_signer(
        ctx.accounts.token_program.to_account_info(),
        Transfer {
            from: ctx.accounts.main_vault_token_account.to_account_info(),
            to: ctx
                .accounts
                .withdrawal_vault_token_account
                .to_account_info(),
            authority: ctx.accounts.main_vault.to_account_info(),
        },
        signer_seeds_slice,
    );
    transfer(transfer_ctx, params.amount)?;
    // Get the clock
    let clock = Clock::get()?;
    // Get the timestamp
    let timestamp = clock.unix_timestamp;

    // Record outgoing on main vault
    let main_vault = &mut ctx.accounts.main_vault;
    // Record the outgoing amount
    main_vault.record_outgoing(params.amount, timestamp);
    // Get the source total out
    let source_total_out = main_vault.total_out;

    // Record incoming on withdrawal vault
    let withdrawal_vault = &mut ctx.accounts.withdrawal_vault;
    // Record the incoming amount
    withdrawal_vault.record_incoming(params.amount, timestamp);
    // Get the destination total in
    let dest_total_in = withdrawal_vault.total_in;
    // Emit the vault transfer event

    // Log the vault transfer
    emit!(VaultTransfer {
        transfer_id: params.transfer_id,
        from_vault: VaultKindEvent::Main,
        to_vault: VaultKindEvent::Withdrawal,
        token_mint: mint,
        amount: params.amount,
        source_total_out,
        dest_total_in,
        initiator: ctx.accounts.authority.key(),
        timestamp,
        slot: clock.slot,
    });
    // Log the vault transfer message
    msg!(
        "Vault transfer: {} tokens from Main to Withdrawal (Main out: {}, Withdrawal in: {})",
        params.amount,
        source_total_out,
        dest_total_in
    );
    // Return success
    Ok(())
}
/// Tests for main_to_withdrawal instruction
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// Test the serialization of the main_to_withdrawal parameters
    ///
    /// # Arguments
    /// * `ctx` - The instruction context
    /// * `params` - The parameters for the main_to_withdrawal instruction
    fn test_main_to_withdrawal_params_serialization() {
        let params = MainToWithdrawalParams {
            amount: 25_000_000_000, // $25,000 USDC
            transfer_id: [3u8; 32],
        };

        let serialized = params.try_to_vec().unwrap();
        assert!(!serialized.is_empty());

        let deserialized = MainToWithdrawalParams::try_from_slice(&serialized).unwrap();
        assert_eq!(deserialized.amount, params.amount);
        assert_eq!(deserialized.transfer_id, params.transfer_id);
    }
}
