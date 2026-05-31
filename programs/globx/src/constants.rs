// This module defines all immutable constants used throughout the smart contract.
// Centralizing constants improves maintainability, auditability, and prevents
// magic numbers scattered throughout the codebase.
//
// SECURITY NOTES:
// - Seeds are used for deterministic PDA derivation
// - Limits are enforced on-chain and cannot be bypassed
// - All numeric constants use explicit types to prevent overflow issues
//
// REFERENCES:
// - Anchor PDA Best Practices: https://www.anchor-lang.com/docs/pdas
// - Solana Security Guidelines: https://docs.solana.com/developing/programming-model/security
// =============================================================================

use anchor_lang::prelude::*;

// =============================================================================
// PDA SEEDS - Deterministic Address Derivation
// =============================================================================
// These seeds are used to derive Program Derived Addresses (PDAs).
// PDAs have no private key and can only be signed by the program itself.
// This is the foundation of our trustless security model.

/// Seed for the main vault PDA that holds all user assets
/// The vault PDA owns all token accounts and is the ONLY entity that can move funds
pub const VAULT_SEED: &[u8] = b"vault";

// =============================================================================
// THREE-VAULT ARCHITECTURE SEEDS
// =============================================================================
// The three-vault model separates concerns for enhanced security and auditability:
// - Deposit Vault: Receives incoming user funds (User → Deposit)
// - Main Vault: Holds operational funds for trading (Deposit → Main)
// - Withdrawal Vault: Stages outgoing user funds (Main → Withdrawal → User)
//
// FLOW DIAGRAM:
// ┌──────────┐     ┌──────────────┐     ┌──────────────┐     ┌──────────────┐
// │   USER   │ ──▶ │   DEPOSIT    │ ──▶ │     MAIN     │ ──▶ │  WITHDRAWAL  │ ──▶ USER
// │          │     │    VAULT     │     │    VAULT     │     │    VAULT     │
// └──────────┘     └──────────────┘     └──────────────┘     └──────────────┘
//                   (receives only)      (trades here)       (sends only)
//
// SECURITY BENEFITS:
// 1. Clear separation of responsibilities
// 2. Each vault has specific directional permissions
// 3. Independent circuit breakers per vault
// 4. Enhanced audit trail with per-vault metrics

/// Seed for the deposit vault PDA - receives incoming user funds
/// Combined with VAULT_SEED for full derivation: ["vault", "deposit"]
pub const DEPOSIT_VAULT_SEED: &[u8] = b"deposit";

/// Seed for the main vault PDA - holds operational trading funds
/// Combined with VAULT_SEED for full derivation: ["vault", "main"]
pub const MAIN_VAULT_SEED: &[u8] = b"main";

/// Seed for the withdrawal vault PDA - stages outgoing user funds
/// Combined with VAULT_SEED for full derivation: ["vault", "withdrawal"]
pub const WITHDRAWAL_VAULT_SEED: &[u8] = b"withdrawal";

// The three-vault model separates concerns for enhanced security and auditing:
// - Deposit Vault: Receives incoming funds from users/on-ramps
// - Main Vault: Primary liquidity pool for trading operations
// - Withdrawal Vault: Holds funds pending withdrawal to users
//
// FLOW: User -> Deposit -> Main -> Withdrawal -> User
// Each transition requires explicit authorization and is fully audited

/// Seed for the deposit vault PDA - entry point for all user deposits
/// Funds flow: External -> Deposit Vault -> Main Vault
/// SECURITY: Isolates incoming funds from trading liquidity
/// pub const DEPOSIT_VAULT_SEED:  = b"deposit";

/// Seed for the main vault PDA - primary trading liquidity pool
/// Funds flow: Deposit Vault -> Main Vault -> Withdrawal Vault
/// SECURITY: All DEX swaps execute from this vault only
///pub const MAIN_VAULT_SEED:  = b"main";

/// Seed for the withdrawal vault PDA - staging area for outgoing funds
/// Funds flow: Main Vault -> Withdrawal Vault -> External
/// SECURITY: Pre-stages withdrawals for batch processing and reconciliation
///pub const WITHDRAWAL_VAULT_SEED:  = b"withdrawal";

/// Seed for the risk configuration PDA
/// Stores all adjustable parameters: limits, whitelist, pause state
pub const CONFIG_SEED: &[u8] = b"config";

/// Seed for the treasury PDA that collects platform fees
/// Separate from vault for clean accounting and potential future fee distribution
pub const TREASURY_SEED: &[u8] = b"treasury";

/// Seed for pending governance proposals (timelock mechanism)
/// Each proposal gets a unique PDA derived from this seed + proposal_id
pub const PROPOSAL_SEED: &[u8] = b"proposal";

/// Seed for the proposal counter PDA (tracks next proposal ID)
pub const PROPOSAL_COUNTER_SEED: &[u8] = b"proposal_counter";

/// Seed for daily volume tracking per token
/// Allows granular volume limits per asset type
pub const DAILY_VOLUME_SEED: &[u8] = b"daily_volume";
// These are the V0 launch parameters. They are intentionally conservative.
// All values use USDC precision (6 decimals) unless otherwise noted.
//
// DESIGN DECISION: Conservative defaults that can be loosened via governance
// rather than permissive defaults that require emergency tightening.

/// Maximum single trade size in USDC (6 decimals)
/// $10,000 = 10_000 * 10^6 = 10_000_000_000
/// Rationale: Covers 99%+ of retail trades while limiting single-trade exposure
pub const DEFAULT_MAX_TRADE_USD: u64 = 10_000_000_000; // $10,000

/// Maximum daily trading volume in USDC (6 decimals)
/// $100,000 = 100_000 * 10^6 = 100_000_000_000
/// Rationale: Even if backend is fully compromised, max daily loss is capped
pub const DEFAULT_DAILY_VOLUME_CAP: u64 = 100_000_000_000; // $100,000

/// Maximum allowed slippage in basis points
/// 100 bps = 1%
/// Rationale: Protects against sandwich attacks and price manipulation
pub const DEFAULT_MAX_SLIPPAGE_BPS: u16 = 100; // 1%

/// Platform fee in basis points
/// 50 bps = 0.5%
/// Rationale: Competitive with Robinhood, sustainable revenue model
pub const DEFAULT_FEE_BPS: u16 = 50; // 0.5%

/// Minimum output amount as percentage of expected (basis points)
/// 9900 bps = 99% of expected output minimum
/// Rationale: Additional slippage protection layer
pub const MIN_OUTPUT_THRESHOLD_BPS: u16 = 9900; // 99%

// These constants define the valid ranges for configurable parameters

/// Minimum allowed slippage in basis points
pub const MIN_SLIPPAGE_BPS: u16 = 1; // 0.01%

/// Maximum allowed slippage in basis points
pub const MAX_SLIPPAGE_BPS: u16 = 1000; // 10%

/// Maximum allowed platform fee in basis points
pub const MAX_FEE_BPS: u16 = 500; // 5% max fee

/// Maximum single trade limit (hard cap regardless of config)
/// $1,000,000 to allow for institutional trades if governance allows
pub const MAX_SINGLE_TRADE_LIMIT: u64 = 1_000_000_000_000; // $1M

/// Maximum daily volume limit (hard cap regardless of config)
/// $10,000,000 to allow for scale if governance allows
pub const MAX_DAILY_VOLUME_LIMIT: u64 = 10_000_000_000_000; // $10M

// All time values in seconds for consistency with Solana's Clock sysvar

/// Duration of one day in seconds (for daily limit resets)
pub const SECONDS_PER_DAY: i64 = 86_400;

/// Timelock duration for governance config changes
/// 24 hours provides time for community monitoring and response
#[cfg(not(feature = "short-timelock"))]
pub const CONFIG_TIMELOCK_SECONDS: i64 = 86_400; // 24 hours
#[cfg(feature = "short-timelock")]
pub const CONFIG_TIMELOCK_SECONDS: i64 = 1; // 1 second for integration tests

/// Alias for CONFIG_TIMELOCK_SECONDS used in governance module
#[cfg(not(feature = "short-timelock"))]
pub const GOVERNANCE_TIMELOCK: i64 = 86_400; // 24 hours
#[cfg(feature = "short-timelock")]
pub const GOVERNANCE_TIMELOCK: i64 = 1; // 1 second for integration tests

/// Timelock duration for program upgrades (more sensitive)
/// 72 hours allows thorough review of upgrade proposals
pub const UPGRADE_TIMELOCK_SECONDS: i64 = 259_200; // 72 hours

/// Alias for UPGRADE_TIMELOCK_SECONDS used in governance module
pub const UPGRADE_TIMELOCK: i64 = 259_200; // 72 hours

/// Proposal expiry window - how long after timelock ends the proposal can be executed
/// 7 days gives adequate time to execute after timelock
pub const PROPOSAL_EXPIRY_WINDOW: i64 = 604_800; // 7 days

/// Timelock for unpause operations
/// Prevents malicious rapid pause/unpause sequences
pub const UNPAUSE_TIMELOCK_SECONDS: i64 = 86_400; // 24 hours

/// Grace period after proposal creation before execution is allowed
/// Minimum time for governance multisig to review
pub const MIN_PROPOSAL_DELAY: i64 = 3_600; // 1 hour minimum

// Anchor requires fixed-size arrays. These limits are chosen to be
// generous while not wasting account space.

/// Maximum number of whitelisted token mints
/// Covers USDC + all anticipated tokenized stocks
pub const MAX_ALLOWED_MINTS: usize = 50;

/// Maximum number of whitelisted DEX routes (Jupiter, Kamino, etc.)
pub const MAX_ALLOWED_ROUTES: usize = 10;

/// Maximum number of pending governance proposals
pub const MAX_PENDING_PROPOSALS: usize = 5;

// Precise space calculations for rent-exempt accounts.
// Formula: 8 (discriminator) + sum of all field sizes
// Reference: https://www.anchor-lang.com/docs/space

/// Space for VaultState account (Three-vault architecture)
/// 8 (discriminator) + 1 (bump) + 8 (initialized_at) + 1 (kind) + 1 (paused) +
/// 8 (total_in) + 8 (total_out) + 8 (last_transfer_at) = 43, rounded to 64 for safety
pub const VAULT_STATE_SPACE: usize = 8 + 1 + 8 + 1 + 1 + 8 + 8 + 8 + 21; // 64 bytes with padding

/// Space for ConfigState account (complex, calculated below)
/// This is the largest account - contains whitelist vectors
pub const CONFIG_STATE_SPACE: usize = 8    // discriminator
    + 32   // authority (Pubkey)
    + 1    // paused (bool)
    + 8    // max_trade_usd (u64)
    + 8    // daily_volume_cap (u64)
    + 2    // max_slippage_bps (u16)
    + 2    // fee_bps (u16)
    + 4 + (32 * MAX_ALLOWED_MINTS)   // allowed_mints Vec (4 byte len + data)
    + 4 + (32 * MAX_ALLOWED_ROUTES)  // allowed_routes Vec (4 byte len + data)
    + 8    // last_updated (i64)
    + 1    // bump (u8)
    + 64; // padding for future fields

/// Space for TreasuryState account
pub const TREASURY_STATE_SPACE: usize = 8   // discriminator
    + 8    // total_fees_collected (u64)
    + 16   // total_volume (u128)
    + 8    // last_collection_timestamp (i64)
    + 1    // bump (u8)
    + 32; // padding

/// Space for DailyVolumeTracker account
pub const DAILY_VOLUME_SPACE: usize = 8    // discriminator
    + 8    // daily_volume_used (u64)
    + 8    // last_reset_timestamp (i64)
    + 32   // token_mint (Pubkey)
    + 1    // bump (u8)
    + 8; // padding

/// Space for GovernanceProposal account
pub const PROPOSAL_SPACE: usize = 8    // discriminator
    + 8    // proposal_id (u64)
    + 1    // proposal_type (enum, 1 byte)
    + 64   // data (serialized proposal data, max 64 bytes)
    + 8    // created_at (i64)
    + 8    // execute_after (i64)
    + 1    // executed (bool)
    + 1    // cancelled (bool)
    + 32   // proposer (Pubkey)
    + 1    // bump (u8)
    + 16; // padding

/// Alias for PROPOSAL_SPACE used in governance module
pub const PROPOSAL_ACCOUNT_SPACE: usize = PROPOSAL_SPACE;

/// Space for ProposalCounter account
pub const PROPOSAL_COUNTER_SPACE: usize = 8  // discriminator
    + 8    // next_id (u64)
    + 1    // bump (u8)
    + 16; // padding

// Standardized decimal precision for all calculations

/// USDC uses 6 decimal places
pub const USDC_DECIMALS: u8 = 6;

/// Standard precision multiplier for USDC calculations
pub const USDC_PRECISION: u64 = 1_000_000; // 10^6

/// Basis points precision (10000 = 100%)
pub const BPS_PRECISION: u64 = 10_000;

// Mainnet program IDs for DEX integrations
// SECURITY: These are hardcoded to prevent routing through malicious programs

/// Jupiter Aggregator V6 Program ID (Mainnet)
/// Source: https://station.jup.ag/docs/apis/swap-api
pub const JUPITER_PROGRAM_ID: Pubkey = pubkey!("JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4");

/// Jupiter Aggregator V6 Program ID (Devnet) - for testing
pub const JUPITER_PROGRAM_ID_DEVNET: Pubkey =
    pubkey!("JUP4Fb2cqiRUcaTHdrPC8h2gNsA2ETXiPDD33WcGuJB");

/// Kamino Finance CLMM Program ID (Mainnet)
/// Source: https://docs.kamino.finance/
pub const KAMINO_PROGRAM_ID: Pubkey = pubkey!("KLend2g3cP87ber41GEnAy8j6z6YqzFPJDABBK5xj2C");

/// Kamino Swap Program ID (Mainnet)
pub const KAMINO_SWAP_PROGRAM_ID: Pubkey = pubkey!("6LtLpnUFNByNXLyCoK9wA2MykKAmQNZKBdY8s47dehDc");

/// USDC Mint Address (Mainnet)
/// Source: https://explorer.solana.com/address/EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v
pub const USDC_MINT: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";

// Backed Finance (backed.fi) tokenized stock addresses on Solana
// These tokens represent 1:1 backed shares of real stocks
// IMPORTANT: Verify these addresses before mainnet deployment

/// Backed Finance TSLA Token (xxTSLA)
/// Represents tokenized Tesla stock
pub const BACKED_TSLA_MINT: &str = "XsDoVfqeBukxuZHWhdvWHBhgEHjGNst4MLodqsJHzoB";

/// Backed Finance AAPL Token (xxAAPL)  
/// Represents tokenized Apple stock
pub const BACKED_AAPL_MINT: &str = "XsbEhLAtcf6HdfpFZ5xEMdqW8nfAvcsP5bdudRLJzJp";

/// Backed Finance GOOGL Token (xxGOOGL)
/// Represents tokenized Alphabet stock
pub const BACKED_GOOGL_MINT: &str = "XsCPL9dNWBMvFtTmwcCA5v3xWPSMEBCszbQdiLLq6aN";

/// Backed Finance AMZN Token (xxAMZN)
/// Represents tokenized Amazon stock
pub const BACKED_AMZN_MINT: &str = "Xs3eBt7uRfJX8QUs4suhyU8p2M6DoUDrJyWBa8LLZsg";

/// Backed Finance MSFT Token (xxMSFT)
/// Represents tokenized Microsoft stock
pub const BACKED_MSFT_MINT: &str = "XspzcW1PRtgf6Wj92HCiZdjzKCyFekVD8P5Ueh3dRMX";

/// Backed Finance NVDA Token (xxNVDA)
/// Represents tokenized NVIDIA stock
pub const BACKED_NVDA_MINT: &str = "Xsc9qvGR1efVDFGLrVsmkzv3qi45LTBjeUKSPmx9qEh";

// =============================================================================
// SAMPLE GOVERNANCE MULTISIG
// =============================================================================
// Example Squads/Privy multisig configuration for development
// CRITICAL: Replace with actual production multisig before mainnet

/// Sample 3-of-5 Multisig Address (REPLACE BEFORE PRODUCTION)
/// This is a placeholder for development and testing
/// In production, this should be a Squads Protocol or Privy multisig
///
/// Example Privy Embedded Wallet Multisig Setup:
/// - 5 signers: 3 founders + 1 advisor + 1 legal/compliance
/// - Threshold: 3 of 5 signatures required
/// - Timelock: 24 hours for config changes, 72 hours for upgrades
///
/// Squads Protocol: https://squads.so/
/// Privy: https://www.privy.io/
pub const SAMPLE_GOVERNANCE_MULTISIG: &str = "GLoB1xmPSJ9qNqMTekcBgqLNcKJXxdBiFURqoMTTznWn";

/// Minimum deposit amount in USDC (prevents dust attacks)
/// $1.00 minimum = 1_000_000 (6 decimals)
pub const MIN_DEPOSIT_AMOUNT: u64 = 1_000_000; // $1.00

/// Minimum trade amount in USDC
/// $1.00 minimum to prevent spam
pub const MIN_TRADE_AMOUNT: u64 = 1_000_000; // $1.00

/// Maximum number of trades per user per day (optional rate limit)
/// Can be enforced off-chain if needed
pub const MAX_TRADES_PER_DAY: u32 = 100;

/// Circuit breaker threshold - auto-pause if hit
/// If daily volume exceeds 90% of cap, emit warning event
pub const CIRCUIT_BREAKER_WARNING_THRESHOLD_BPS: u16 = 9000; // 90%

/// Acceptable reconciliation difference (0.01% in basis points)
/// Differences below this are considered rounding errors
pub const RECONCILIATION_TOLERANCE_BPS: u16 = 1; // 0.01%

/// Critical reconciliation threshold (1% in basis points)
/// Differences above this trigger auto-pause
pub const RECONCILIATION_CRITICAL_BPS: u16 = 100; // 1%

#[cfg(test)]
mod tests {
    use super::*;

    /// Verify all time constants are reasonable
    #[test]
    fn test_time_constants() {
        assert_eq!(SECONDS_PER_DAY, 86_400);
        #[cfg(not(feature = "short-timelock"))]
        assert!(CONFIG_TIMELOCK_SECONDS >= 3_600); // At least 1 hour
        #[cfg(feature = "short-timelock")]
        assert!(CONFIG_TIMELOCK_SECONDS >= 1); // Short for tests
        assert!(UPGRADE_TIMELOCK_SECONDS > CONFIG_TIMELOCK_SECONDS); // Upgrades need more time
    }

    /// Verify monetary limits are correctly scaled
    #[test]
    fn test_monetary_limits() {
        // $10,000 in USDC should be 10_000 * 10^6
        assert_eq!(DEFAULT_MAX_TRADE_USD, 10_000 * USDC_PRECISION);
        // $100,000 daily cap
        assert_eq!(DEFAULT_DAILY_VOLUME_CAP, 100_000 * USDC_PRECISION);
    }

    /// Verify basis points are within valid range
    #[test]
    fn test_bps_ranges() {
        assert!(DEFAULT_MAX_SLIPPAGE_BPS <= 1000); // Max 10% slippage
        assert!(DEFAULT_FEE_BPS <= 500); // Max 5% fee
        assert!(MIN_OUTPUT_THRESHOLD_BPS >= 9000); // At least 90% output
    }

    /// Verify account space calculations don't overflow
    #[test]
    fn test_account_space() {
        // All account sizes should be reasonable (< 10KB)
        assert!(VAULT_STATE_SPACE < 10_000);
        assert!(CONFIG_STATE_SPACE < 10_000);
        assert!(TREASURY_STATE_SPACE < 10_000);
        assert!(DAILY_VOLUME_SPACE < 10_000);
        assert!(PROPOSAL_SPACE < 10_000);
    }
}
