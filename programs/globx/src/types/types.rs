// This module contains the types used throughout the program.

use anchor_lang::prelude::*;

/// Type of DEX route used for swaps
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum RouteType {
    /// Jupiter Aggregator
    Jupiter,
    /// Kamino Finance
    Kamino,
    /// Direct pool swap (future use for direct pool swaps)
    Direct,
}

/// Vault kind for use in events (mirrors state::VaultKind)
/// Separate enum to avoid circular dependency with state module
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum VaultKindEvent {
    /// Deposit vault - entry point for user funds
    Deposit,
    /// Main vault - primary trading liquidity pool
    Main,
    /// Withdrawal vault - staging area for outgoing funds
    Withdrawal,
}

impl VaultKindEvent {
    /// Returns human-readable name for logging
    pub fn name(&self) -> &'static str {
        match self {
            VaultKindEvent::Deposit => "Deposit",
            VaultKindEvent::Main => "Main",
            VaultKindEvent::Withdrawal => "Withdrawal",
        }
    }
}

/// Types of governance actions
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum GovernanceActionType {
    /// Update max trade size
    UpdateMaxTrade,
    /// Update daily volume cap
    UpdateDailyCap,
    /// Update max slippage limit
    UpdateMaxSlippage,
    /// Update platform fee
    UpdateFee,
    /// Add mint to whitelist
    AddMint,
    /// Remove mint from whitelist
    RemoveMint,
    /// Add route to whitelist
    AddRoute,
    /// Remove route from whitelist
    RemoveRoute,
    /// Pause protocol
    Pause,
    /// Unpause protocol
    Unpause,
    /// Transfer governance authority
    TransferAuthority,
    /// Upgrade program
    UpgradeProgram,
}

/// Circuit breaker trigger reasons
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq)]
pub enum CircuitBreakerTrigger {
    /// Daily volume cap exceeded
    VolumeExceeded,
    /// Reconciliation mismatch detected
    ReconciliationMismatch,
    /// Unusual trading pattern detected
    AnomalyDetected,
    /// Manual emergency pause
    ManualPause,
}

/// Configuration parameters that can be updated
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq)]
pub enum ConfigParameter {
    /// Update max trade size
    MaxTradeUsd,
    /// Update daily volume cap
    DailyVolumeCap,
    /// Update max slippage limit in basis points
    MaxSlippageBps,
    /// Update platform fee
    FeeBps,
    /// Update governance authority
    Authority,
}
