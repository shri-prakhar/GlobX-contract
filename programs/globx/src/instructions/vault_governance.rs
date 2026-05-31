// This module implements per-vault governance operations for the three-vault
// architecture, including individual vault pause/unpause (circuit breaker).
//
// PER-VAULT CIRCUIT BREAKER:
// Each vault can be paused independently, allowing granular emergency response:
// - Pause Deposit: Block new deposits (on-ramp issue)
// - Pause Main: Block trading (DEX issue or suspicious activity)
// - Pause Withdrawal: Block withdrawals (off-ramp issue or compliance)
//
// SECURITY:
// - Pause: Immediate effect, no timelock (emergency action)
// - Unpause: Requires governance authority
// - All actions emit audit events
//
use anchor_lang::prelude::*;

use crate::{
    constants::{
        CONFIG_SEED, DEPOSIT_VAULT_SEED, MAIN_VAULT_SEED, VAULT_SEED, WITHDRAWAL_VAULT_SEED,
    },
    errors::GlobxError,
    events::{VaultPaused, VaultUnpaused},
    states::{ConfigState, VaultKind, VaultState},
    types::VaultKindEvent,
};
/// Accounts required for pause_vault instruction
#[derive(Accounts)]
#[instruction(vault_kind : VaultKind)]
pub struct PauseVault<'info> {
    #[account(
        constraint = authority.key() == config.authority @GlobxError::UnauthorizedGovernance
    )]
    pub authority: Signer<'info>,
    #[account(
        mut,
        seeds = [CONFIG_SEED],
        bump = config.bump
    )]
    pub config: Account<'info, ConfigState>,

    #[account(
        mut,
        seeds = [VAULT_SEED, vault_kind.seed()],
        bump = vault.bump,
        constraint = vault.kind == vault_kind @GlobxError::InvalidSourceVaultKind
    )]
    pub vault: Account<'info, VaultState>,
}

/// Parameters for pause_vault instruction
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug)]
pub struct PauseVaultParams {
    /// Which vault to pause
    pub vault_kind: VaultKind,

    /// Reason for pause (for audit trail)
    pub reason: [u8; 32],
}

/// Pause a specific vault
///
/// # Arguments
/// * `ctx` - The instruction context
/// * `params` - The parameters for the pause instruction
///
/// # Security
/// - Only governance authority can pause
/// - Emits VaultPaused event for audit trail
pub fn pause_vault_handler(ctx: Context<PauseVault>, params: PauseVaultParams) -> Result<()> {
    require!(
        ctx.accounts.vault.is_operational(),
        GlobxError::AlreadyPaused
    );
    ctx.accounts.vault.pause();
    let clock = Clock::get()?;
    let vault_kind_event = match params.vault_kind {
        VaultKind::Deposit => VaultKindEvent::Deposit,
        VaultKind::Main => VaultKindEvent::Main,
        VaultKind::Withdrawal => VaultKindEvent::Withdrawal,
    };
    emit!(VaultPaused {
        vault_kind: vault_kind_event,
        authority: ctx.accounts.authority.key(),
        reason: params.reason,
        timestamp: clock.unix_timestamp,
    });

    msg!(
        "Vault {} paused by {} at {}",
        params.vault_kind.name(),
        ctx.accounts.authority.key(),
        clock.unix_timestamp
    );

    Ok(())
}

/// Accounts required for unpause_vault instruction
#[derive(Accounts)]
#[instruction(vault_kind: VaultKind)]
pub struct UnpauseVault<'info> {
    /// Governance authority - only admin can unpause
    #[account(
        constraint = authority.key() == config.authority @ GlobxError::UnauthorizedGovernance,
    )]
    pub authority: Signer<'info>,

    /// The vault to unpause (dynamically selected by vault_kind)
    #[account(
        mut,
        seeds = [VAULT_SEED, vault_kind.seed()],
        bump = vault.bump,
        constraint = vault.kind == vault_kind @ GlobxError::InvalidSourceVaultKind,
    )]
    pub vault: Account<'info, VaultState>,

    /// Protocol configuration (for authority validation)
    #[account(
        seeds = [CONFIG_SEED],
        bump = config.bump,
    )]
    pub config: Account<'info, ConfigState>,
}

/// Unpause a specific vault
///
/// # Arguments
/// * `ctx` - The instruction context
/// * `vault_kind` - Which vault to unpause
///
/// # Security
/// - Only governance authority can unpause
/// - Note: For production, consider adding timelock for unpause
/// - Emits VaultUnpaused event for audit trail
pub fn unpause_vault_handler(ctx: Context<UnpauseVault>, vault_kind: VaultKind) -> Result<()> {
    // Validate vault is currently paused
    require!(!ctx.accounts.vault.is_operational(), GlobxError::NotPaused);

    // Unpause the vault
    ctx.accounts.vault.unpause();

    // Get timestamp for event
    let clock = Clock::get()?;

    // Convert VaultKind to VaultKindEvent
    let vault_kind_event = match vault_kind {
        VaultKind::Deposit => VaultKindEvent::Deposit,
        VaultKind::Main => VaultKindEvent::Main,
        VaultKind::Withdrawal => VaultKindEvent::Withdrawal,
    };

    // Emit event
    emit!(VaultUnpaused {
        vault_kind: vault_kind_event,
        authority: ctx.accounts.authority.key(),
        timestamp: clock.unix_timestamp,
    });

    msg!(
        "Vault {} unpaused by {} at {}",
        vault_kind.name(),
        ctx.accounts.authority.key(),
        clock.unix_timestamp
    );

    Ok(())
}

/// Accounts required for pause_all_kind instruction
#[derive(Accounts)]
/// Pause all vaults of a specific kind
///
/// # Arguments
/// * `ctx` - The instruction context
/// * `reason` - The reason for pausing the vaults
///
/// # Security
/// - Only governance authority can pause all vaults
pub struct PauseAllVaults<'info> {
    /// Governance authority - only admin can pause all vaults
    #[account(
        constraint = authority.key() == config.authority @GlobxError::UnauthorizedGovernance
    )]
    pub authority: Signer<'info>,
    /// Protocol configuration (for authority validation)
    #[account(
        mut,
        seeds = [CONFIG_SEED],
        bump = config.bump
    )]
    pub config: Account<'info, ConfigState>,
    /// Deposit vault - the vault to pause
    #[account(
        mut,
        seeds = [VAULT_SEED, DEPOSIT_VAULT_SEED],
        bump = deposit_vault.bump,
    )]
    pub deposit_vault: Account<'info, VaultState>,

    /// Main vault - the vault to pause
    #[account(
        mut,
        seeds = [VAULT_SEED, MAIN_VAULT_SEED],
        bump = main_vault.bump,
    )]
    pub main_vault: Account<'info, VaultState>,

    /// Withdrawal vault - the vault to pause
    #[account(
        mut,
        seeds = [VAULT_SEED, WITHDRAWAL_VAULT_SEED],
        bump = withdrawal_vault.bump,
    )]
    pub withdrawal_vault: Account<'info, VaultState>,
}

/// Pause all vaults of a specific kind
///
/// # Arguments
/// * `ctx` - The instruction context
/// * `reason` - The reason for pausing the vaults
///
/// # Security
/// - Only governance authority can pause all vaults
pub fn pause_all_vaults_handler(ctx: Context<PauseAllVaults>, reason: [u8; 32]) -> Result<()> {
    // Get the current timestamp
    let clock = Clock::get()?;
    let timestamp = clock.unix_timestamp;
    let authority = ctx.accounts.authority.key();
    // Pause the deposit vault if it is operational

    if ctx.accounts.deposit_vault.is_operational() {
        ctx.accounts.deposit_vault.pause();
        emit!(VaultPaused {
            vault_kind: VaultKindEvent::Deposit,
            authority,
            reason,
            timestamp,
        });
    }
    // Pause the main vault if it is operational
    if ctx.accounts.main_vault.is_operational() {
        ctx.accounts.main_vault.pause();
        emit!(VaultPaused {
            vault_kind: VaultKindEvent::Main,
            authority,
            reason,
            timestamp,
        });
    }
    // Pause the withdrawal vault if it is operational
    if ctx.accounts.withdrawal_vault.is_operational() {
        ctx.accounts.withdrawal_vault.pause();
        emit!(VaultPaused {
            vault_kind: VaultKindEvent::Withdrawal,
            authority,
            reason,
            timestamp,
        });
    }

    // Log the pause of all vaults
    msg!("All vaults paused by {} at {}", authority, timestamp);
    // Return success
    Ok(())
}

/// Tests for vault_governance module
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pause_vault_params_serialization() {
        let params = PauseVaultParams {
            vault_kind: VaultKind::Deposit,
            reason: [0u8; 32],
        };

        let serialized = params.try_to_vec().unwrap();
        assert!(!serialized.is_empty());

        let deserialized = PauseVaultParams::try_from_slice(&serialized).unwrap();
        assert_eq!(deserialized.vault_kind, VaultKind::Deposit);
    }
}
