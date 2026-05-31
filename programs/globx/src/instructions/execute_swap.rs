// This is the CORE instruction for trade execution. It handles:
// 1. All invariant checks (the security layer)
// 2. Fee calculation and collection
// 3. CPI to Jupiter/Kamino for actual swap
// 4. State updates (daily volume, treasury stats)
// 5. Event emission for off-chain indexing
//
// SECURITY MODEL:
// - Backend calls this with trade parameters
// - ALL parameters are validated against on-chain config
// - If ANY check fails, transaction REVERTS (no funds move)
// - Vault PDA signs the swap CPI (no human key involved)
//
// INVARIANT CHECKS (in order):
// 1. Protocol not paused
// 2. Trade size within limits
// 3. Daily volume within cap
// 4. Input token whitelisted
// 5. Output token whitelisted
// 6. Input != Output (no self-swap)
// 7. Route program whitelisted
// 8. Slippage within limits
//
// POST-SWAP CHECKS:
// 1. Actual output >= min_amount_out
// 2. Output within expected bounds (price impact check)

use anchor_lang::prelude::*;
use anchor_spl::token::{transfer, Mint, Token, TokenAccount, Transfer};

use crate::{
    constants::{
        BPS_PRECISION, CIRCUIT_BREAKER_WARNING_THRESHOLD_BPS, CONFIG_SEED, MAIN_VAULT_SEED,
        TREASURY_SEED, VAULT_SEED,
    },
    cpi::{execute_jupiter_swap, validate_jupiter_route, JupiterRouteInfo},
    errors::GlobxError,
    events::{SwapExecuted, VolumeWarning},
    states::{ConfigState, TreasuryState, VaultState},
    types::RouteType,
    utils::{OutputValidator, SwapInvariantChecker},
    VaultKind,
};

/// Execute a swap (trade) operation
///
/// This is the main trading function. It validates all parameters,
/// executes the swap via CPI to Jupiter or Kamino, and updates state.
///
/// # Arguments
/// * `ctx` - Execution context with all required accounts
/// * `params` - Swap parameters (amounts, slippage, route data)
///
/// # Security
/// - All limits enforced on-chain (cannot be bypassed)
/// - PDA signs the CPI (no human keys)
/// - Reverts on ANY validation failure
///
/// # Returns
/// Ok(()) on successful swap, Error otherwise

pub fn execute_swap_handler(ctx: Context<ExecuteSwap>, params: SwapParams) -> Result<()> {
    let clock = Clock::get()?;
    let timestamp = clock.unix_timestamp;
    let slot = clock.slot;
    msg!("ExecuteSwap: Starting swap execution");
    msg!("  Amount In: {}", params.amount_in);
    msg!("  Amount USD: {}", params.amount_usd);
    msg!("  Min Out: {}", params.min_amount_out);
    msg!("  Slippage BPS: {}", params.slippage_bps);
    msg!("  Route Type: {:?}", params.route_type);
    let config = &mut ctx.accounts.config;
    let validation = SwapInvariantChecker::validate_swap(
        params.amount_in,
        params.amount_usd,
        params.min_amount_out,
        &ctx.accounts.input_mint.key(),
        &ctx.accounts.output_mint.key(),
        &ctx.accounts.swap_program.key(),
        params.slippage_bps,
        config.paused,
        config.max_trade_usd,
        config.daily_volume_cap,
        config.daily_volume_used,
        config.last_reset_timestamp,
        config.max_slippage_bps,
        config.fee_bps,
        &config.allowed_mints,
        &config.allowed_routes,
        timestamp,
    )?;

    msg!("All invariants passed!");
    msg!("  Fee amount: {}", validation.fee_amount);
    msg!("  Amount after fee: {}", validation.amount_after_fee);
    msg!("  New daily volume: {}", validation.new_daily_volume);

    if validation.fee_amount > 0 {
        msg!("Transferring fee {} to treasury", validation.fee_amount);
        let vault_bump = ctx.accounts.vault.bump;
        let vault_seeds: &[&[&[u8]]] = &[&[VAULT_SEED, MAIN_VAULT_SEED , &[vault_bump]]];
        let fee_cpi_accounts = Transfer {
            from: ctx.accounts.vault_input_token.to_account_info(),
            to: ctx.accounts.treasury_input_token.to_account_info(),
            authority: ctx.accounts.vault.to_account_info(),
        };
        let cpi_ctx = CpiContext::new_with_signer(
            ctx.accounts.token_program.to_account_info(),
            fee_cpi_accounts,
            vault_seeds,
        );
        transfer(cpi_ctx, validation.fee_amount)?;
        msg!("Fee transferred successfully");
    }
    let pre_swap_output_balance = ctx.accounts.vault_output_token.amount;
    msg!("Executing swap CPI to {}", ctx.accounts.swap_program.key());
    msg!("  Pre-swap output balance: {}", pre_swap_output_balance);
    let route_type = params.route_type;
    let vault_bump = ctx.accounts.vault.bump;
    let bump_slice = &[vault_bump];
    let vault_seed_array =  [VAULT_SEED, MAIN_VAULT_SEED, bump_slice];
    let vault_seeds: &[&[&[u8]]] = &[&vault_seed_array];

    let dex_route = parse_route_data(&params.data, route_type)?;

    match &dex_route {
        DexRoute::Jupiter(jupiter_info) => {
            validate_jupiter_route(jupiter_info)?;
            execute_jupiter_swap(
                &ctx.accounts.swap_program,
                jupiter_info,
                vault_seeds,
                ctx.remaining_accounts,
            )?;
        }
    }

    ctx.accounts.vault_output_token.reload()?;
    let post_swap_output_balance = ctx.accounts.vault_output_token.amount;
    let actual_output = post_swap_output_balance
        .checked_sub(pre_swap_output_balance)
        .ok_or(GlobxError::ArithmeticUnderflow)?;

    msg!("Swap completed!");
    msg!("  Post-swap output balance: {}", post_swap_output_balance);
    msg!("  Actual output received: {}", actual_output);

    OutputValidator::validate_output(actual_output, params.min_amount_out, params.expected_output)?;
    let config = &mut ctx.accounts.config;
    if validation.volume_was_reset {
        config.last_reset_timestamp = timestamp;
    }
    let treasury = &mut ctx.accounts.treasury;
    treasury.record_fee_collection(validation.fee_amount, params.amount_usd as u128, timestamp)?;
    config.daily_volume_used = validation.new_daily_volume;

    if validation.volume_utilization_bps >= CIRCUIT_BREAKER_WARNING_THRESHOLD_BPS {
        emit!(VolumeWarning {
            current_volume: validation.new_daily_volume,
            daily_cap: config.daily_volume_cap,
            utilization_bps: validation.volume_utilization_bps,
            timestamp,
        });
    }

    let effective_price = if params.amount_in > 0 {
        (actual_output as u128)
            .saturating_mul(BPS_PRECISION as u128)
            .saturating_div(params.amount_in as u128) as u64
    } else {
        0
    };
    let event_route_type = match route_type {
        SwapRouteType::Jupiter => RouteType::Jupiter,
    };

    emit!(SwapExecuted {
        user_id: params.user_id,
        input_mint: ctx.accounts.input_mint.key(),
        output_mint: ctx.accounts.output_mint.key(),
        input_amount: params.amount_in,
        output_amount: actual_output,
        min_output: params.min_amount_out,
        fee_amount: validation.fee_amount,
        route_used: event_route_type,
        effective_price,
        timestamp,
        slot,
    });

    msg!("ExecuteSwap: Completed successfully");
    Ok(())
}

#[derive(AnchorDeserialize, AnchorSerialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum SwapRouteType {
    Jupiter,
}

impl Default for SwapRouteType {
    fn default() -> Self {
        SwapRouteType::Jupiter
    }
}
#[derive(AnchorDeserialize, AnchorSerialize, Clone)]
pub struct SwapParams {
    pub amount_in: u64,
    pub amount_usd: u64,
    pub min_amount_out: u64,
    pub expected_output: Option<u64>,
    pub slippage_bps: u16,
    /// User ID hash (for event correlation, not a Solana address)
    pub user_id: [u8; 32],
    pub route_type: SwapRouteType,
    /// Serialized route data for the DEX
    /// This contains the Jupiter/Kamino-specific instruction data
    /// Format depends on route_type:
    /// - Jupiter: JupiterRouteInfo serialized
    /// - Kamino: KaminoRouteInfo serialized
    pub data: Vec<u8>,
}

#[derive(Debug)]
pub enum DexRoute {
    Jupiter(JupiterRouteInfo),
}

fn parse_route_data(route_data: &[u8], route_type: SwapRouteType) -> Result<DexRoute> {
    match route_type {
        SwapRouteType::Jupiter => {
            // Deserialize Jupiter route info
            let jupiter_info: JupiterRouteInfo =
                AnchorDeserialize::deserialize(&mut &route_data[..])
                    .map_err(|_| GlobxError::InvalidRouteData)?;

            msg!(
                "Parsed Jupiter route: {:?}, {} hops",
                jupiter_info.route_type,
                jupiter_info.num_hops
            );

            Ok(DexRoute::Jupiter(jupiter_info))
        }
    }
}

#[derive(Accounts)]
pub struct ExecuteSwap<'info> {
    #[
        account(
            seeds = [VAULT_SEED],
            bump = vault.bump,
            constraint = vault.kind == VaultKind::Main @GlobxError::InvalidVaultForSwap,
        )
    ]
    pub vault: Account<'info, VaultState>,
    #[account(
        mut,
        associated_token::mint = input_mint,
        associated_token::authority = vault,
    )]
    vault_input_token: Account<'info, TokenAccount>,

    #[account(
        mut,
        associated_token::mint = output_mint,
        associated_token::authority = vault,
    )]
    vault_output_token: Account<'info, TokenAccount>,

    pub input_mint: Account<'info, Mint>,
    pub output_mint: Account<'info, Mint>,
    #[
        account(
            mut,
            seeds = [CONFIG_SEED],
            bump = config.bump
        )
    ]
    pub config: Account<'info, ConfigState>,

    #[account(
        mut,
        seeds = [TREASURY_SEED],
        bump = treasury.bump,
    )]
    pub treasury: Account<'info, TreasuryState>,

    #[account(
        mut,
        associated_token::mint = input_mint,
        associated_token::authority = treasury,
    )]
    pub treasury_input_token: Account<'info, TokenAccount>,

    /// The DEX program to call (Jupiter or Kamino)
    /// Must be on the allowed_routes whitelist
    /// CHECK: Validated against whitelist in invariant checks
    pub swap_program: AccountInfo<'info>,
    pub token_program: Program<'info, Token>,
}
