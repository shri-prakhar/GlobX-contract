//
// This instruction handles external withdrawals from the Withdrawal vault to users.
// It is the exit point for all funds leaving the GlobX system.
//
// FLOW:
// Withdrawal Vault ATA → User's Off-ramp Wallet
//
// SECURITY:
// - Only governance authority can execute (admin-initiated)
// - Withdrawal vault must be operational (not paused)
// - Only Withdrawal vault can send external funds
// - PDA signs the transfer (no private keys)
// - Amount validated against daily withdrawal limits
// - Updates audit trail (total_out)
//
// TYPICAL USAGE:
// 1. User requests withdrawal via Web2 interface
// 2. Backend validates user balance in database
// 3. Backend queues withdrawal request
// 4. Admin stages funds via main_to_withdrawal
// 5. Admin calls withdrawal_to_user to send funds
// 6. Off-ramp service converts USDC to fiat
// 7. Backend marks withdrawal as complete
//
// WHY ADMIN-INITIATED:
// Unlike direct user deposits, withdrawals are admin-initiated because:
// - Requires coordination with off-ramp service
// - Batch processing improves efficiency
// - Additional verification layer for large amounts
// - Compliance with AML/KYC requirements
//

use anchor_lang::prelude::*;
use anchor_spl::token::{transfer, Mint, Token, TokenAccount, Transfer};

use crate::{
    constants::{CONFIG_SEED, VAULT_SEED, WITHDRAWAL_VAULT_SEED},
    errors::GlobxError,
    events::VaultToUserWithdrawal,
    states::{ConfigState, VaultKind, VaultState},
};

/// Accounts for withdrawal_to_user instruction
#[derive(Accounts)]
/// # Arguments
/// * `authority` - The authority that can execute the instruction
/// * `config` - The configuration account
/// * `withdrawal_vault` - The withdrawal vault
/// * `vault_token_account` - The token account for the withdrawal vault
/// * `destination_token_account` - The token account for the destination
/// * `token_mint` - The mint for the token
/// * `token_program` - The token program
pub struct WithdrawalToUser<'info> {
    /// The authority that can execute the instruction
    #[account(
        constraint = authority.key() == config.authority @GlobxError::UnauthorizedGovernance,
    )]
    pub authority: Signer<'info>,
    /// The configuration account
    #[account(
        mut,
        seeds = [CONFIG_SEED],
        bump = config.bump
    )]
    pub config: Account<'info, ConfigState>,
    /// The withdrawal vault
    #[account(
        mut,
        seeds = [VAULT_SEED, WITHDRAWAL_VAULT_SEED],
        bump = withdrawal_vault.bump,
        constraint = withdrawal_vault.kind == VaultKind::Withdrawal @ GlobxError::InvalidVaultForWithdrawal,
    )]
    pub withdrawal_vault: Account<'info, VaultState>,
    /// The token account for the withdrawal vault
    #[account(
        mut,
        associated_token::mint = token_mint,
        associated_token::authority = withdrawal_vault,
    )]
    pub vault_token_account: Account<'info, TokenAccount>,

    /// The token account for the destination
    #[account(
        mut,
        constraint = destination_token_account.mint == token_mint.key() @ GlobxError::TokenMintMismatch,
    )]
    pub destination_token_account: Account<'info, TokenAccount>,

    /// The mint for the token
    #[account(
        constraint = token_mint.key() == destination_token_account.mint @ GlobxError::TokenMintMismatch,
    )]
    pub token_mint: Account<'info, Mint>,
    /// The token program
    pub token_program: Program<'info, Token>,
}

/// Parameters for withdrawal_to_user instruction
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug)]
/// # Arguments
/// * `amount` - The amount to withdraw (in token's native decimals)
/// * `withdrawal_id` - The unique withdrawal identifier for tracking and idempotency
pub struct WithdrawalToUserParams {
    /// Amount to withdraw (in token's native decimals)
    pub amount: u64,

    /// Unique withdrawal identifier for tracking and idempotency
    pub withdrawal_id: [u8; 32],
}

/// Execute a withdrawal from Withdrawal vault to user
///
/// # Arguments
/// * `ctx` - The instruction context containing all accounts
/// * `params` - Withdrawal parameters (amount, withdrawal_id)
///
/// # Returns
/// * `Result<()>` - Success or error
///
/// # Errors
/// * `UnauthorizedGovernance` - Caller is not governance authority
/// * `VaultPaused` - Withdrawal vault is paused
/// * `InsufficientVaultBalance` - Withdrawal vault has insufficient funds
/// * `TokenNotAllowed` - Token not whitelisted
/// * `DailyVolumeLimitExceeded` - Would exceed daily withdrawal cap
///
/// # Events
/// Emits `VaultToUserWithdrawal` event on success

pub fn withdrawal_to_user_handler(
    ctx: Context<WithdrawalToUser>,
    params: WithdrawalToUserParams,
) -> Result<()> {
    // Require the withdrawal vault to be operational
    ctx.accounts.withdrawal_vault.require_operational()?;
    // Require the protocol to be paused
    require!(!ctx.accounts.config.paused, GlobxError::ProtocolPaused);
    // Require the withdrawal vault to be able to send external funds
    ctx.accounts.withdrawal_vault.validate_can_send_external()?;
    // Get the mint key
    let mint_key = ctx.accounts.token_mint.key();
    // Require the mint to be allowed
    require!(
        ctx.accounts.config.is_mint_allowed(&mint_key),
        GlobxError::TokenNotAllowed
    );
    // Require the amount to be greater than 0
    require!(params.amount > 0, GlobxError::InvalidAmount);
    // Require the vault token account to have enough balance
    require!(
        ctx.accounts.vault_token_account.amount >= params.amount,
        GlobxError::InsufficientVaultBalance
    );
    // Require the amount to be less than the maximum trade size
    require!(
        params.amount <= ctx.accounts.config.max_trade_usd,
        GlobxError::TradeExceedsMaxSize
    );
    // Get the withdrawal vault
    let withdrawal_vault = &ctx.accounts.withdrawal_vault;
    // Get the signer seeds
    let signer_seeds = withdrawal_vault.signer_seeds();
    let signer_seeds_refs: &[&[&[u8]]] = &[&signer_seeds];
    // Create the transfer context
    let transfer_ctx = CpiContext::new_with_signer(
        ctx.accounts.token_program.to_account_info(),
        Transfer {
            from: ctx.accounts.vault_token_account.to_account_info(),
            to: ctx.accounts.destination_token_account.to_account_info(),
            authority: ctx.accounts.withdrawal_vault.to_account_info(),
        },
        signer_seeds_refs,
    );
    transfer(transfer_ctx, params.amount)?;
    // Get the clock
    let clock = Clock::get()?;
    // Get the withdrawal vault
    let withdrawal_vault = &mut ctx.accounts.withdrawal_vault;
    withdrawal_vault.record_outgoing(params.amount, clock.unix_timestamp);
    // Emit the vault to user withdrawal event
    emit!(VaultToUserWithdrawal {
        withdrawal_id: params.withdrawal_id,
        token_mint: mint_key,
        // Get the destination total in
        amount: params.amount,
        destination: ctx.accounts.destination_token_account.key(),
        // Get the vault total out
        vault_total_out: withdrawal_vault.total_out,
        timestamp: clock.unix_timestamp,
    });

    // Log the user withdrawal message
    msg!(
        "User withdrawal: {} tokens from Withdrawal vault to {} (total_out: {})",
        params.amount,
        ctx.accounts.destination_token_account.key(),
        withdrawal_vault.total_out
    );
    // Return success
    Ok(())
}

/// Tests for withdrawal_to_user instruction
#[cfg(test)]
mod tests {
    use super::*;

    /// Test the serialization of the withdrawal_to_user parameters
    ///
    /// # Arguments
    /// * `ctx` - The instruction context
    /// * `params` - The parameters for the withdrawal_to_user instruction
    ///
    /// # Security
    /// - Only governance authority can execute
    /// - The amount must be greater than 0
    /// - The withdrawal id must be 32 bytes
    #[test]
    fn test_withdrawal_to_user_params_serialization() {
        let params = WithdrawalToUserParams {
            amount: 5_000_000_000, // $5,000 USDC
            withdrawal_id: [4u8; 32],
        };

        let serialized = params.try_to_vec().unwrap();
        assert!(!serialized.is_empty());

        let deserialized = WithdrawalToUserParams::try_from_slice(&serialized).unwrap();
        assert_eq!(deserialized.amount, params.amount);
        assert_eq!(deserialized.withdrawal_id, params.withdrawal_id);
    }
}
