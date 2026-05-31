// Events are emitted during program execution for off-chain indexing and
// monitoring. They form the audit trail that enables:
// 1. Reconciliation between database and on-chain state
// 2. Real-time monitoring dashboards
// 3. Compliance reporting and audit trails
// 4. Alerting systems for anomaly detection
//
// EVENT DESIGN PRINCIPLES:
// - Include all data needed to reconstruct state changes
// - Use indexed fields for efficient querying
// - Include timestamps for temporal ordering
// - Never include sensitive user data (only hashes/IDs)

use crate::types::*;
use anchor_lang::{prelude::*};

// TRADING EVENTS

/// Emitted when a swap is successfully executed
/// This is the primary event for trade tracking and reconciliation
#[event]
pub struct SwapExecuted {
    /// Unique identifier linking to off-chain user record
    /// This is NOT a Solana address.
    pub user_id: [u8; 32],

    /// Input token mint address
    pub input_mint: Pubkey,

    /// Output token mint address
    pub output_mint: Pubkey,

    /// Amount of input tokens (in token's native decimals)
    pub input_amount: u64,

    /// Amount of output tokens received (in token's native decimals)
    pub output_amount: u64,

    /// Minimum output that was specified (slippage protection)
    pub min_output: u64,

    /// Platform fee collected (in input token decimals)
    pub fee_amount: u64,

    /// Which DEX route was used (jupiter/kamino)
    pub route_used: RouteType,

    /// Effective price (output/input scaled to common decimals)
    pub effective_price: u64,

    /// Unix timestamp of execution
    pub timestamp: i64,

    /// Solana slot number for ordering
    pub slot: u64,
}

/// Emitted when a swap fails after initial validation
/// Used for debugging and monitoring failure rates
#[event]
pub struct SwapFailed {
    pub user_id: [u8; 32],
    pub input_mint: Pubkey,
    pub output_mint: Pubkey,
    pub input_amount: u64,
    pub error_code: u32,
    pub timestamp: i64,
}

// DEPOSIT/WITHDRAWAL EVENTS

/// Emitted when funds are deposited into the vault
#[event]
pub struct DepositReceived {
    /// Unique identifier for this deposit
    pub deposit_id: [u8; 32],

    /// Token mint that was deposited
    pub token_mint: Pubkey,

    /// Amount deposited (in token's native decimals)
    pub amount: u64,

    /// Source account (on-ramp wallet) (Majorly can be the wallet address of circle or other stablecoin provider)
    pub source: Pubkey,

    /// Unix timestamp
    pub timestamp: i64,
}

/// Emitted when funds are withdrawn from the vault
#[event]
pub struct WithdrawalProcessed {
    /// Unique identifier for this withdrawal
    pub withdrawal_id: [u8; 32],

    /// Token mint that was withdrawn
    pub token_mint: Pubkey,

    /// Amount withdrawn (in token's native decimals)
    pub amount: u64,

    /// Destination account (off-ramp wallet) (Majorly can be the wallet address of circle or other stablecoin provider)
    pub destination: Pubkey,

    /// Unix timestamp
    pub timestamp: i64,
}

// GOVERNANCE EVENTS

/// Emitted when a governance proposal is created
#[event]
pub struct ProposalCreated {
    /// Unique proposal identifier
    pub proposal_id: u64,

    /// Type of action being proposed
    pub action_type: GovernanceActionType,

    /// Who created the proposal
    pub proposer: Pubkey,

    /// When the proposal can be executed (timelock)
    pub execute_after: i64,

    /// Creation timestamp
    pub created_at: i64,
}

/// Emitted when a governance proposal is executed
#[event]
pub struct ProposalExecuted {
    pub proposal_id: u64,
    pub action_type: GovernanceActionType,
    pub executor: Pubkey,
    pub timestamp: i64,
}

/// Emitted when a governance proposal is cancelled
#[event]
pub struct ProposalCancelled {
    pub proposal_id: u64,
    pub canceller: Pubkey,
    pub timestamp: i64,
}

/// Emitted when configuration is updated
#[event]
pub struct ConfigUpdated {
    /// Which parameter was changed
    pub parameter: ConfigParameter,

    /// Previous value (encoded as bytes for flexibility)
    pub old_value: u64,

    /// New value
    pub new_value: u64,

    /// Who authorized the change
    pub authority: Pubkey,

    /// Timestamp
    pub timestamp: i64,
}

/// Emitted when a token mint is added to whitelist
#[event]
pub struct MintWhitelisted {
    pub mint: Pubkey,
    pub authority: Pubkey,
    pub timestamp: i64,
}

/// Emitted when a token mint is removed from whitelist
#[event]
pub struct MintDelisted {
    pub mint: Pubkey,
    pub authority: Pubkey,
    pub timestamp: i64,
}

/// Emitted when a DEX route is added to whitelist
#[event]
pub struct RouteWhitelisted {
    pub route_program: Pubkey,
    pub route_type: RouteType,
    pub authority: Pubkey,
    pub timestamp: i64,
}

/// Emitted when a DEX route is removed from whitelist
#[event]
pub struct RouteDelisted {
    pub route_program: Pubkey,
    pub authority: Pubkey,
    pub timestamp: i64,
}

// OPERATIONAL EVENTS

/// Emitted when the protocol is paused
#[event]
pub struct ProtocolPaused {
    /// Who initiated the pause
    pub authority: Pubkey,

    /// Reason for pause (optional, capped length)
    pub reason: [u8; 32],

    /// Timestamp
    pub timestamp: i64,
}

/// Emitted when the protocol is unpaused
#[event]
pub struct ProtocolUnpaused {
    pub authority: Pubkey,
    pub timestamp: i64,
}

/// Emitted when daily volume is reset
#[event]
pub struct DailyVolumeReset {
    /// Previous day's total volume
    pub previous_volume: u64,

    /// Token mint this applies to (or zero for global)
    pub token_mint: Pubkey,

    /// Timestamp of reset
    pub timestamp: i64,
}

/// Emitted when daily volume approaches cap (warning)
#[event]
pub struct VolumeWarning {
    /// Current volume
    pub current_volume: u64,

    /// Daily cap
    pub daily_cap: u64,

    /// Percentage used (basis points, e.g., 8000 = 80%)
    pub utilization_bps: u16,

    /// Timestamp
    pub timestamp: i64,
}

/// Emitted when circuit breaker is triggered
#[event]
pub struct CircuitBreakerTriggered {
    /// What triggered the circuit breaker
    pub trigger: CircuitBreakerTrigger,

    /// Relevant threshold that was exceeded
    pub threshold: u64,

    /// Actual value that triggered it
    pub actual_value: u64,

    /// Timestamp
    pub timestamp: i64,
}

// FEE EVENTS

/// Emitted when fees are collected to treasury
#[event]
pub struct FeesCollected {
    /// Token mint of fees collected
    pub token_mint: Pubkey,

    /// Amount collected
    pub amount: u64,

    /// Running total in treasury
    pub treasury_total: u64,

    /// Timestamp
    pub timestamp: i64,
}

/// Emitted when fees are withdrawn from treasury
#[event]
pub struct FeesWithdrawn {
    pub token_mint: Pubkey,
    pub amount: u64,
    pub destination: Pubkey,
    pub authority: Pubkey,
    pub timestamp: i64,
}

// INITIALIZATION EVENTS

/// Emitted when the protocol is initialized
#[event]
pub struct ProtocolInitialized {
    /// Governance authority address
    pub authority: Pubkey,

    /// Vault PDA address
    pub vault: Pubkey,

    /// Config PDA address
    pub config: Pubkey,

    /// Treasury PDA address
    pub treasury: Pubkey,

    /// Initial max trade limit
    pub max_trade_usd: u64,

    /// Initial daily volume cap
    pub daily_volume_cap: u64,

    /// Initial fee in basis points
    pub fee_bps: u16,

    /// Timestamp
    pub timestamp: i64,
}

// THREE-VAULT ARCHITECTURE EVENTS

/// Emitted when funds transfer between vaults (inter-vault transfer)
/// This is the core audit event for the three-vault architecture
#[event]

pub struct VaultTransfer {
    /// Unique identifier for this transfer (for idempotency and tracking)
    pub transfer_id: [u8; 32],

    /// Source vault type
    pub from_vault: VaultKindEvent,

    /// Destination vault type
    pub to_vault: VaultKindEvent,

    /// Token mint that was transferred
    pub token_mint: Pubkey,

    /// Amount transferred (in token's native decimals)
    pub amount: u64,

    /// Source vault total_out after this transfer
    pub source_total_out: u64,

    /// Destination vault total_in after this transfer
    pub dest_total_in: u64,

    /// Who initiated the transfer (governance/backend authority)
    pub initiator: Pubkey,

    /// Unix timestamp
    pub timestamp: i64,

    /// Solana slot for ordering
    pub slot: u64,
}

/// Emitted when funds flow from user to deposit vault (external inbound)
#[event]
pub struct UserToVaultDeposit {
    /// Unique deposit identifier
    pub deposit_id: [u8; 32],

    /// Token mint deposited
    pub token_mint: Pubkey,

    /// Amount deposited
    pub amount: u64,

    /// Source address (user's on-ramp wallet)
    pub source: Pubkey,

    /// Deposit vault's total_in after this deposit
    pub vault_total_in: u64,

    /// Unix timestamp
    pub timestamp: i64,
}

/// Emitted when funds flow from withdrawal vault to user (external outbound)
#[event]
pub struct VaultToUserWithdrawal {
    /// Unique withdrawal identifier
    pub withdrawal_id: [u8; 32],

    /// Token mint withdrawn
    pub token_mint: Pubkey,

    /// Amount withdrawn
    pub amount: u64,

    /// Destination address (user's off-ramp wallet)
    pub destination: Pubkey,

    /// Withdrawal vault's total_out after this withdrawal
    pub vault_total_out: u64,

    /// Unix timestamp
    pub timestamp: i64,
}

/// Emitted when a specific vault is paused (per-vault circuit breaker)
#[event]
pub struct VaultPaused {
    /// Which vault was paused
    pub vault_kind: VaultKindEvent,

    /// Who initiated the pause
    pub authority: Pubkey,

    /// Reason for pause (optional, capped length)
    pub reason: [u8; 32],

    /// Unix timestamp
    pub timestamp: i64,
}

/// Emitted when a specific vault is unpaused
#[event]
pub struct VaultUnpaused {
    /// Which vault was unpaused
    pub vault_kind: VaultKindEvent,

    /// Who initiated the unpause
    pub authority: Pubkey,

    /// Unix timestamp
    pub timestamp: i64,
}

/// Emitted when all three vaults are initialized
#[event]
pub struct ThreeVaultsInitialized {
    /// Deposit vault PDA address
    pub deposit_vault: Pubkey,

    /// Main vault PDA address
    pub main_vault: Pubkey,

    /// Withdrawal vault PDA address
    pub withdrawal_vault: Pubkey,

    /// Governance authority address
    pub authority: Pubkey,

    /// Unix timestamp
    pub timestamp: i64,
}

/// Emitted during reconciliation to report vault state
#[event]
pub struct VaultReconciliation {
    /// Which vault was reconciled
    pub vault_kind: VaultKindEvent,

    /// Token mint reconciled
    pub token_mint: Pubkey,

    /// Expected balance (total_in - total_out)
    pub expected_balance: u64,

    /// Actual ATA balance
    pub actual_balance: u64,

    /// Whether balances match
    pub is_balanced: bool,

    /// Unix timestamp
    pub timestamp: i64,
}

// ENUMS FOR EVENT DATA

/// Helper struct for building event data
pub struct EventBuilder;

impl EventBuilder {
    /// Create a 32-byte user ID from a string (hashed for privacy)
    pub fn hash_user_id(user_id: &str) -> [u8; 32] {
        use solana_program::hash::hash;
        hash(user_id.as_bytes()).to_bytes()
    }

    /// Create a 32-byte reason field from a string
    pub fn encode_reason(reason: &str) -> [u8; 32] {
        let mut result = [0u8; 32];
        let bytes = reason.as_bytes();
        let len = bytes.len().min(32);
        result[..len].copy_from_slice(&bytes[..len]);
        result
    }
}

// TESTS

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_event_builder_hash() {
        let id1 = EventBuilder::hash_user_id("user123");
        let id2 = EventBuilder::hash_user_id("user123");
        let id3 = EventBuilder::hash_user_id("user456");

        // Same input should produce same hash
        assert_eq!(id1, id2);
        // Different input should produce different hash
        assert_ne!(id1, id3);
    }

    #[test]
    fn test_event_builder_reason() {
        let reason = EventBuilder::encode_reason("Emergency shutdown");
        assert_eq!(&reason[..18], b"Emergency shutdown");

        // Long reason should be truncated
        let long_reason =
            EventBuilder::encode_reason("This is a very long reason that exceeds 32 bytes");
        assert_eq!(long_reason.len(), 32);
    }

    #[test]
    fn test_route_type_serialization() {
        let route = RouteType::Jupiter;
        assert_eq!(route, RouteType::Jupiter);
        assert_ne!(route, RouteType::Kamino);
    }
}
