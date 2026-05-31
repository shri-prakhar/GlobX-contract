use anchor_lang::prelude::*;
use anchor_spl::token::{transfer, Token, TokenAccount, Transfer};

use crate::{
    constants::{
        CONFIG_SEED, GOVERNANCE_TIMELOCK, MAX_DAILY_VOLUME_LIMIT, MAX_FEE_BPS,
        MAX_SINGLE_TRADE_LIMIT, MAX_SLIPPAGE_BPS, MIN_SLIPPAGE_BPS, MIN_TRADE_AMOUNT,
        PROPOSAL_ACCOUNT_SPACE, PROPOSAL_COUNTER_SEED, PROPOSAL_EXPIRY_WINDOW, PROPOSAL_SEED,
        TREASURY_SEED, UPGRADE_TIMELOCK,
    },
    errors::GlobxError,
    events::{
        ConfigUpdated, EventBuilder, FeesWithdrawn, MintDelisted, MintWhitelisted,
        ProposalCancelled, ProposalCreated, ProposalExecuted, ProtocolPaused, ProtocolUnpaused,
        RouteDelisted, RouteWhitelisted,
    },
    states::{ConfigState, GovernanceProposal, ProposalCounter, TreasuryState},
    types::{ConfigParameter, GovernanceActionType, RouteType},
};

/// Emergency pause the protocol
///
/// Instantly halts all trading. This is the ONLY governance action
/// without a timelock, designed for emergency response.
///
/// # Security
/// - Only governance authority can pause
/// - No timelock (instant effect)
/// - Unpause requires 24-hour timelock (via proposal)

#[derive(Accounts)]
pub struct Pause<'info> {
    /// Protocol configuration
    #[account(
        mut,
        seeds = [CONFIG_SEED],
        bump = config.bump
    )]
    pub config: Account<'info, ConfigState>,

    /// Governance authority
    #[account(
        constraint = authority.key() == config.authority @GlobxError::UnauthorizedGovernance
    )]
    pub authority: Signer<'info>,
}

/// Pause the protocol
///
/// Halts all trading immediately without a timelock.
///
/// # Arguments
/// * `ctx` - Context containing the accounts
///
/// # Returns
/// * `Result<()>` - Result of the operation    
pub fn pause_handler(ctx: Context<Pause>) -> Result<()> {
    let clock = Clock::get()?;
    let config = &mut ctx.accounts.config;
    msg!("Pause: Emergency stopping protocol");
    msg!("  Authority: {}", ctx.accounts.authority.key());
    require!(!config.paused, GlobxError::AlreadyPaused);
    config.paused = true;
    config.last_updated = clock.unix_timestamp;
    emit!(ProtocolPaused {
        authority: ctx.accounts.authority.key(),
        timestamp: clock.unix_timestamp,
        reason: EventBuilder::encode_reason("Emergency pause"),
    });

    msg!("Protocol PAUSED");

    Ok(())
}

/// Create a governance proposal with timelock
///
/// All configuration changes (except emergency pause) must go through
/// the proposal system with appropriate timelock delays.
///
/// # Arguments
/// * `action_type` - Type of governance action
/// * `action_data` - Encoded parameters for the action

#[derive(Accounts)]
#[instruction(action_type: GovernanceActionType, action_data: Vec<u8>)]
pub struct CreateProposal<'info> {
    #[account(
        mut,
        constraint = authority.key() == config.authority @ GlobxError::UnauthorizedGovernance
    )]
    pub authority: Signer<'info>,
    /// Protocol configuration
    #[account(
        seeds = [CONFIG_SEED],
        bump = config.bump
    )]
    pub config: Account<'info, ConfigState>,

    /// Proposal counter
    #[account(
        mut,
        seeds = [PROPOSAL_COUNTER_SEED],
        bump = proposal_counter.bump
    )]
    pub proposal_counter: Account<'info, ProposalCounter>,

    /// Proposal
    #[account(
        init,
        payer = authority,
        space = PROPOSAL_ACCOUNT_SPACE,
        seeds = [PROPOSAL_SEED, &proposal_counter.next_id.to_le_bytes()],
        bump,
    )]
    pub proposal: Account<'info, GovernanceProposal>,

    /// System program
    pub system_program: Program<'info, System>,
}

/// Create a governance proposal with timelock
///
/// All configuration changes (except emergency pause) must go through
/// the proposal system with appropriate timelock delays.
///
/// # Arguments
/// * `ctx` - Context containing the accounts
/// * `action_type` - Type of governance action
/// * `action_data` - Encoded parameters for the action
///
/// # Returns
/// * `Result<()>` - Result of the operation        
pub fn create_proposal_handler(
    ctx: Context<CreateProposal>,
    action_type: GovernanceActionType,
    action_data: Vec<u8>,
) -> Result<()> {
    let clock = Clock::get()?;
    let timestamp = clock.unix_timestamp;
    msg!("CreateProposal: Creating governance proposal");
    msg!("  Action type: {:?}", action_type);
    msg!("  Proposer: {}", ctx.accounts.authority.key());

    require!(action_data.len() <= 64, GlobxError::InvalidActionData);

    let counter = &mut ctx.accounts.proposal_counter;
    let proposal_id = counter.next_id; // Get the next proposal ID
    counter.next_id = counter
        .next_id
        .checked_add(1)
        .ok_or(GlobxError::ArithmeticOverflow)?;
    // Determine the timelock duration based on the action type
    let timelock_duration = match action_type {
        GovernanceActionType::Pause => 0, // No timelock for pause
        GovernanceActionType::Unpause => GOVERNANCE_TIMELOCK,
        GovernanceActionType::UpdateMaxTrade => GOVERNANCE_TIMELOCK,
        GovernanceActionType::UpdateDailyCap => GOVERNANCE_TIMELOCK,
        GovernanceActionType::UpdateMaxSlippage => GOVERNANCE_TIMELOCK,
        GovernanceActionType::UpdateFee => GOVERNANCE_TIMELOCK,
        GovernanceActionType::AddMint => GOVERNANCE_TIMELOCK,
        GovernanceActionType::RemoveMint => GOVERNANCE_TIMELOCK,
        GovernanceActionType::AddRoute => GOVERNANCE_TIMELOCK,
        GovernanceActionType::RemoveRoute => GOVERNANCE_TIMELOCK,
        GovernanceActionType::TransferAuthority => GOVERNANCE_TIMELOCK,
        GovernanceActionType::UpgradeProgram => UPGRADE_TIMELOCK,
    };

    let proposal = &mut ctx.accounts.proposal; // Get the proposal account
    proposal.proposal_id = proposal_id;
    proposal.action_type = action_type.clone();
    proposal.proposer = ctx.accounts.authority.key();
    proposal.created_at = timestamp; // Set the creation timestamp
    proposal.execute_after = timestamp + timelock_duration;
    proposal.expires_at = timestamp + timelock_duration + PROPOSAL_EXPIRY_WINDOW;
    proposal.executed = false; // Set the executed flag to false
    proposal.cancelled = false; // Set the cancelled flag to false
    proposal.bump = ctx.bumps.proposal;

    proposal.data_len = action_data.len() as u8; // Set the data length
    proposal.action_data[..action_data.len()].copy_from_slice(&action_data); // Set the action data

    emit!(ProposalCreated {
        proposal_id, // Emit the proposal created event
        action_type,
        proposer: ctx.accounts.authority.key(), // Set the proposer
        execute_after: proposal.execute_after,  // Set the execute after timestamp
        created_at: timestamp                   // Set the created at timestamp
    });

    msg!(
        "Proposal {} created, executable after {}",
        proposal_id,
        proposal.execute_after
    ); // Log the proposal created event

    Ok(())
}

/// Execute a governance proposal
///
/// Executes a governance proposal if it is executable and not cancelled.
///
/// # Arguments
/// * `ctx` - Context containing the accounts
///
/// # Returns
/// * `Result<()>` - Result of the operation        
#[derive(Accounts)]
pub struct ExecuteProposal<'info> {
    /// Governance authority
    #[account(
        constraint = authority.key() == config.authority
    )]
    pub authority: Signer<'info>,

    /// Protocol configuration
    #[account(
        mut,
        seeds = [CONFIG_SEED],
        bump = config.bump
    )]
    pub config: Account<'info, ConfigState>,

    /// Proposal
    #[account(
        mut,
        seeds = [PROPOSAL_SEED],
        bump = proposal.bump,
        constraint = !proposal.executed @GlobxError::ProposalAlreadyExecuted,
        constraint = !proposal.cancelled @GlobxError::ProposalCancelled,
    )]
    pub proposal: Account<'info, GovernanceProposal>,
}

/// Execute a governance proposal
///
/// Executes a governance proposal if it is executable and not cancelled.
///
/// # Arguments
/// * `ctx` - Context containing the accounts
///
/// # Returns
/// * `Result<()>` - Result of the operation        
pub fn execute_proposal_handler(ctx: Context<ExecuteProposal>) -> Result<()> {
    let clock = Clock::get()?;
    let timestamp = clock.unix_timestamp;
    let proposal = &ctx.accounts.proposal; // Get the proposal account
    msg!(
        "ExecuteProposal: Executing proposal {}",
        proposal.proposal_id
    );
    msg!("  Action type: {:?}", proposal.action_type);
    proposal.can_execute(timestamp)?; // Check if the proposal can be executed
    let config = &mut ctx.accounts.config;
    match proposal.action_type {
        GovernanceActionType::Pause => {
            require!(!config.paused, GlobxError::AlreadyPaused); // Check if the protocol is paused
            config.paused = true; // Set the protocol to paused
            emit!(ProtocolPaused {
                authority: ctx.accounts.authority.key(), // Set the authority
                timestamp,
                reason: EventBuilder::encode_reason("Governance proposal"), // Set the reason for the pause
            });
        }
        GovernanceActionType::Unpause => {
            require!(config.paused, GlobxError::NotPaused); // Check if the protocol is paused
            config.paused = false; // Set the protocol to unpaused
            emit!(ProtocolUnpaused {
                authority: ctx.accounts.authority.key(), // Set the authority
                timestamp,                               // Set the timestamp
            });
        }

        GovernanceActionType::UpdateMaxTrade => {
            let new_value = proposal.get_u64_value()?; // Get the new value
            require!(new_value >= MIN_TRADE_AMOUNT, GlobxError::InvalidAmount);
            require!(
                new_value <= MAX_SINGLE_TRADE_LIMIT,
                GlobxError::TradeExceedsMaxSize
            ); // Check if the new value is within the max trade limit
            let old_value = config.max_trade_usd; // Get the old value
            config.max_trade_usd = new_value; // Set the new value
            emit!(ConfigUpdated {
                parameter: ConfigParameter::MaxTradeUsd,
                old_value: old_value, // Set the old value
                new_value: new_value, // Set the new value
                authority: ctx.accounts.authority.key(),
                timestamp, // Set the timestamp
            });
        }

        GovernanceActionType::UpdateDailyCap => {
            let new_value = proposal.get_u64_value()?; // Get the new value
            require!(new_value >= config.max_trade_usd, GlobxError::InvalidAmount);
            require!(
                new_value <= MAX_DAILY_VOLUME_LIMIT,
                GlobxError::DailyVolumeLimitExceeded
            ); // Check if the new value is within the daily volume limit
            let old_value = config.daily_volume_cap; // Get the old value
            config.daily_volume_cap = new_value; // Set the new value
            emit!(ConfigUpdated {
                parameter: ConfigParameter::DailyVolumeCap,
                old_value: old_value, // Set the old value
                new_value: new_value, // Set the new value
                authority: ctx.accounts.authority.key(),
                timestamp, // Set the timestamp
            });
        }
        GovernanceActionType::UpdateMaxSlippage => {
            let new_value = proposal.get_u16_value()?; // Get the new value
            require!(new_value >= MIN_SLIPPAGE_BPS, GlobxError::SlippageTooLow); // Check if the new value is within the min slippage limit
            require!(
                new_value <= MAX_SLIPPAGE_BPS,
                GlobxError::SlippageExceedsMax
            ); // Check if the new value is within the max slippage limit
            let old_value = config.max_slippage_bps; // Get the old value
            config.max_slippage_bps = new_value; // Set the new value
            emit!(ConfigUpdated {
                parameter: ConfigParameter::MaxSlippageBps,
                old_value: old_value as u64, // Set the old value
                new_value: new_value as u64, // Set the new value
                authority: ctx.accounts.authority.key(), // Set the authority
                timestamp,                   // Set the timestamp
            });
        }

        GovernanceActionType::UpdateFee => {
            let new_value = proposal.get_u16_value()?; // Get the new value
            require!(new_value <= MAX_FEE_BPS, GlobxError::FeeTooHigh); // Check if the new value is within the max fee limit
            let old_value = config.fee_bps; // Get the old value
            config.fee_bps = new_value; // Set the new value
            emit!(ConfigUpdated {
                parameter: ConfigParameter::FeeBps,
                old_value: old_value as u64, // Set the old value
                new_value: new_value as u64, // Set the new value
                authority: ctx.accounts.authority.key(), // Set the authority
                timestamp,                   // Set the timestamp
            });
        }
        GovernanceActionType::AddMint => {
            let mint = proposal.get_pubkey_value()?; // Get the mint
            config.add_allowed_mint(mint)?;
            emit!(MintWhitelisted {
                mint,                                    // Set the mint
                authority: ctx.accounts.authority.key(), // Set the authority
                timestamp,                               // Set the timestamp
            });
        }
        GovernanceActionType::RemoveMint => {
            let mint = proposal.get_pubkey_value()?;
            config.remove_allowed_mint(&mint)?; // Remove the mint from the allowed mints
            emit!(MintDelisted {
                mint,                                    // Set the mint
                authority: ctx.accounts.authority.key(), // Set the authority
                timestamp,                               // Set the timestamp
            });
        }
        GovernanceActionType::AddRoute => {
            let route = proposal.get_pubkey_value()?; // Get the route
            config.add_allowed_route(route)?;
            emit!(RouteWhitelisted {
                route_program: route,                    // Set the route program
                route_type: RouteType::Jupiter,          // Set the route type
                authority: ctx.accounts.authority.key(), // Set the authority
                timestamp,                               // Set the timestamp
            });
        }
        GovernanceActionType::RemoveRoute => {
            let route = proposal.get_pubkey_value()?;
            config.remove_allowed_route(&route)?; // Remove the route from the allowed routes
            emit!(RouteDelisted {
                route_program: route,                    // Set the route program
                authority: ctx.accounts.authority.key(), // Set the authority
                timestamp,                               // Set the timestamp
            });
        }
        GovernanceActionType::TransferAuthority => {
            let new_authority = proposal.get_pubkey_value()?; // Get the new authority
            require!(
                new_authority != Pubkey::default(),
                GlobxError::InvalidAuthority
            );
            config.authority = new_authority; // Set the new authority
            emit!(ConfigUpdated {
                parameter: ConfigParameter::Authority,
                old_value: 1,                            // Set the old value
                new_value: 2,                            // Set the new value
                authority: ctx.accounts.authority.key(), // Set the authority
                timestamp,                               // Set the timestamp
            });
        }
        GovernanceActionType::UpgradeProgram => {
            // Program upgrades are handled by Solana's upgrade authority
            // This proposal type is for tracking/coordination only
            msg!("Program upgrade approved - execute via Solana CLI");
        }
    }
    config.last_updated = timestamp;

    let proposal = &mut ctx.accounts.proposal;
    proposal.mark_executed(timestamp)?; // Mark the proposal as executed
    emit!(ProposalExecuted {
        proposal_id: proposal.proposal_id,      // Set the proposal id
        action_type: proposal.action_type,      // Set the action type
        executor: ctx.accounts.authority.key(), // Set the executor
        timestamp,                              // Set the timestamp
    });

    msg!("Proposal {} executed successfully", proposal.proposal_id); // Log the proposal executed event
    Ok(())
}

// Cancel a pending governance proposal
///
/// Proposals can be cancelled before execution by the governance authority.
///
/// # Arguments
/// * `ctx` - Context containing the accounts
///
/// # Returns
/// * `Result<()>` - Result of the operation        
pub fn cancel_proposal_handler(ctx: Context<CancelProposal>) -> Result<()> {
    let clock = Clock::get()?;
    let timestamp = clock.unix_timestamp;

    let proposal = &mut ctx.accounts.proposal; // Get the proposal account

    msg!(
        "CancelProposal: Cancelling proposal {}",
        proposal.proposal_id
    );

    // Validate proposal can be cancelled
    require!(!proposal.executed, GlobxError::ProposalAlreadyExecuted); // Check if the proposal is executed
    require!(!proposal.cancelled, GlobxError::ProposalCancelled); // Check if the proposal is cancelled

    // Cancel the proposal
    proposal.cancel()?; // Cancel the proposal

    // Emit event
    emit!(ProposalCancelled {
        proposal_id: proposal.proposal_id,       // Set the proposal id
        canceller: ctx.accounts.authority.key(), // Set the canceller
        timestamp,                               // Set the timestamp
    });

    msg!("Proposal {} cancelled", proposal.proposal_id); // Log the proposal cancelled event

    Ok(())
}

/// Cancel a pending governance proposal
///
/// Proposals can be cancelled before execution by the governance authority.
///
/// # Arguments
/// * `ctx` - Context containing the accounts
///
/// # Returns
/// * `Result<()>` - Result of the operation        
/// Cancel a pending governance proposal

#[derive(Accounts)]
pub struct CancelProposal<'info> {
    /// Governance authority
    #[account(
        constraint = authority.key() == config.authority @ GlobxError::UnauthorizedGovernance
    )]
    pub authority: Signer<'info>,

    /// Protocol configuration
    #[account(
        seeds = [CONFIG_SEED],
        bump = config.bump,
    )]
    pub config: Account<'info, ConfigState>,

    /// Proposal to cancel
    #[account(
        mut,
        seeds = [PROPOSAL_SEED, &proposal.proposal_id.to_le_bytes()],
        bump = proposal.bump,
    )]
    pub proposal: Account<'info, GovernanceProposal>,
}

/// Withdraw collected fees to an external wallet
///
/// Transfers accumulated fees from the treasury to a destination wallet.
/// Only governance can initiate fee withdrawals.
///
/// # Security
/// - Requires governance authority
/// - Separate from vault funds (fees vs user assets)
/// - Full audit trail via events
pub fn withdraw_fees_handler(ctx: Context<WithdrawFees>, amount: u64) -> Result<()> {
    let clock = Clock::get()?;
    let timestamp = clock.unix_timestamp;

    msg!("WithdrawFees: Processing fee withdrawal");
    msg!("  Amount: {}", amount);

    // Validate amount
    require!(amount > 0, GlobxError::InvalidAmount);

    // Verify treasury has sufficient balance
    require!(
        ctx.accounts.treasury_token_account.amount >= amount,
        GlobxError::InsufficientBalance
    );

    // Execute transfer from treasury
    let treasury_bump = ctx.accounts.treasury.bump;
    let treasury_seeds: &[&[&[u8]]] = &[&[TREASURY_SEED, &[treasury_bump]]];

    let cpi_accounts = Transfer {
        // Set the CPI accounts
        from: ctx.accounts.treasury_token_account.to_account_info(), // Set the treasury token account
        to: ctx.accounts.destination_token_account.to_account_info(), // Set the destination token account
        authority: ctx.accounts.treasury.to_account_info(),           // Set the treasury account
    };

    let cpi_ctx = CpiContext::new_with_signer(
        // Set the CPI context
        ctx.accounts.token_program.to_account_info(),
        cpi_accounts,
        treasury_seeds,
    );

    transfer(cpi_ctx, amount)?;

    // Emit event
    emit!(FeesWithdrawn {
        token_mint: ctx.accounts.mint.key(),
        amount,
        destination: ctx.accounts.destination_token_account.key(),
        authority: ctx.accounts.authority.key(),
        timestamp,
    });

    msg!("Fee withdrawal complete");

    Ok(())
}

/// Withdraw collected fees to an external wallet
///
/// Transfers accumulated fees from the treasury to a destination wallet.
/// Only governance can initiate fee withdrawals.
///
/// # Security
/// - Requires governance authority
/// - Separate from vault funds (fees vs user assets)
/// - Full audit trail via events
#[derive(Accounts)]
pub struct WithdrawFees<'info> {
    /// Governance authority
    #[account(
        constraint = authority.key() == config.authority @ GlobxError::UnauthorizedGovernance
    )]
    pub authority: Signer<'info>,

    /// Protocol configuration
    #[account(
        seeds = [CONFIG_SEED],
        bump = config.bump,
    )]
    pub config: Account<'info, ConfigState>,

    /// Treasury PDA
    #[account(
        seeds = [TREASURY_SEED],
        bump = treasury.bump,
    )]
    pub treasury: Account<'info, TreasuryState>,

    /// Treasury's token account
    #[account(
        mut,
        associated_token::mint = mint,
        associated_token::authority = treasury,
    )]
    pub treasury_token_account: Account<'info, TokenAccount>,

    /// Destination for withdrawn fees
    #[account(
        mut,
        constraint = destination_token_account.mint == mint.key() @ GlobxError::TokenMintMismatch,
    )]
    pub destination_token_account: Account<'info, TokenAccount>,

    /// Token mint
    pub mint: Account<'info, anchor_spl::token::Mint>,

    pub token_program: Program<'info, Token>,
}

/// Tests for the governance instructions
///
/// Tests for the timelock durations and proposal expiry window
///
/// # Arguments
/// * `test_timelock_durations` - Tests for the timelock durations
/// * `test_proposal_expiry` - Tests for the proposal expiry window
mod tests {
    use super::*;
    #[test]
    fn test_timelock_durations() {
        // Verify timelock durations
        assert_eq!(GOVERNANCE_TIMELOCK, 86400); // 24 hours
        assert_eq!(UPGRADE_TIMELOCK, 259200); // 72 hours
        assert!(UPGRADE_TIMELOCK > GOVERNANCE_TIMELOCK);
    }

    #[test]
    fn test_proposal_expiry() {
        // Proposals should expire after 7 days
        assert_eq!(PROPOSAL_EXPIRY_WINDOW, 604800); // 7 days
    }
}
