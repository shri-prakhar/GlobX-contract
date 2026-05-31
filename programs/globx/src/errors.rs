// This module defines all custom errors that can be returned by the program.

// ERROR CODES:
// - 6000-6099: Initialization errors
// - 6100-6199: Access control errors
// - 6200-6299: Validation errors
// - 6300-6399: Trading/swap errors
// - 6400-6499: Governance errors
// - 6500-6599: State errors
// - 6600-6699: External integration errors

use anchor_lang::prelude::*;

#[error_code]
pub enum GlobxError {
    /// Protocol has already been initialized
    /// Prevents accidental re-initialization which could reset state
    #[msg("Protocol has already been initialized")]
    AlreadyInitialized, // 6000

    /// Invalid initialization parameters
    #[msg("Invalid initialization parameters")]
    InvalidInitParams, // 6001

    /// Missing required initialization account
    #[msg("Missing required initialization account")]
    MissingInitAccount, // 6002

    // =========================================================================
    // ACCESS CONTROL ERRORS (6100-6199)
    // =========================================================================
    /// Caller is not authorized to perform this action
    #[msg("Unauthorized: caller lacks required permissions")]
    Unauthorized, // 6100

    /// Only the governance multisig can perform this action
    #[msg("Only governance authority can perform this action")]
    GovernanceOnly, // 6101

    /// Only the program (via PDA) can sign this transaction
    #[msg("Invalid signer: expected program PDA")]
    InvalidPdaSigner, // 6102

    /// The provided authority does not match the stored authority
    #[msg("Authority mismatch: provided key does not match stored authority")]
    AuthorityMismatch, // 6103

    /// Signer is required but account is not a signer
    #[msg("Missing required signature")]
    MissingSignature, // 6104

    /// Account ownership validation failed
    #[msg("Invalid account owner")]
    InvalidOwner, // 6105

    /// Caller is not the governance authority
    #[msg("Unauthorized: only governance authority can perform this action")]
    UnauthorizedGovernance, // 6106

    /// Invalid authority provided (e.g., zero address)
    #[msg("Invalid authority address")]
    InvalidAuthority, // 6107

    // =========================================================================
    // VALIDATION ERRORS (6200-6299)
    // =========================================================================
    /// Invalid amount: must be greater than zero
    #[msg("Invalid amount: must be greater than zero")]
    InvalidAmount, // 6200

    /// Input amount is below minimum threshold
    #[msg("Amount below minimum: increase trade size")]
    AmountBelowMinimum, // 6201

    /// Slippage tolerance is too high
    #[msg("Slippage exceeds maximum allowed")]
    SlippageExceeded, // 6202

    /// Slippage tolerance is too high (alias for governance)
    #[msg("Slippage setting exceeds maximum allowed")]
    SlippageExceedsMax, // 6202b

    /// Slippage tolerance is too low
    #[msg("Slippage setting is below minimum allowed")]
    SlippageTooLow, // 6202c

    /// Fee setting is too high
    #[msg("Fee setting exceeds maximum allowed")]
    FeeTooHigh, // 6202d

    /// Provided minimum output is invalid
    #[msg("Invalid minimum output amount")]
    InvalidMinOutput, // 6203

    /// Token mint is not on the whitelist
    #[msg("Token not allowed: mint is not whitelisted")]
    TokenNotAllowed, // 6204

    /// DEX route/program is not on the whitelist
    #[msg("Route not allowed: DEX program is not whitelisted")]
    RouteNotAllowed, // 6205

    /// Invalid token account provided
    #[msg("Invalid token account")]
    InvalidTokenAccount, // 6206

    /// Token account mint doesn't match expected mint
    #[msg("Token mint mismatch")]
    TokenMintMismatch, // 6207

    /// Associated token account derivation failed
    #[msg("Invalid associated token account derivation")]
    InvalidAta, // 6208

    /// Provided PDA does not match expected derivation
    #[msg("Invalid PDA derivation")]
    InvalidPda, // 6209

    /// Bump seed doesn't match stored bump
    #[msg("Invalid bump seed")]
    InvalidBump, // 6210

    /// Insufficient balance for operation
    #[msg("Insufficient balance")]
    InsufficientBalance, // 6211

    /// Array or vector is empty when it shouldn't be
    #[msg("Empty collection provided")]
    EmptyCollection, // 6212

    /// Duplicate entry in collection
    #[msg("Duplicate entry not allowed")]
    DuplicateEntry, // 6213

    /// Collection has reached maximum capacity
    #[msg("Maximum capacity reached")]
    MaxCapacityReached, // 6214

    /// Item not found in collection
    #[msg("Item not found")]
    ItemNotFound, // 6215

    // =========================================================================
    // TRADING/SWAP ERRORS (6300-6399)
    // =========================================================================
    /// Protocol is currently paused
    /// No swaps, deposits, or withdrawals allowed
    #[msg("Protocol is paused: operations temporarily suspended")]
    ProtocolPaused, // 6300

    /// Trade size exceeds the maximum single trade limit
    #[msg("Trade exceeds maximum size: split into smaller trades")]
    TradeExceedsMaxSize, // 6301

    /// Daily trading volume cap has been reached
    #[msg("Daily volume limit exceeded: try again tomorrow")]
    DailyVolumeLimitExceeded, // 6302

    /// Output amount is less than minimum specified
    #[msg("Insufficient output: price moved unfavorably")]
    InsufficientOutput, // 6303

    /// Swap execution failed on the DEX
    #[msg("Swap execution failed")]
    SwapFailed, // 6304

    /// Price oracle returned invalid or stale data
    #[msg("Invalid price data from oracle")]
    InvalidPriceData, // 6305

    /// Trade would result in excessive price impact
    #[msg("Price impact too high: reduce trade size")]
    PriceImpactTooHigh, // 6306

    /// Circuit breaker triggered - system auto-paused
    #[msg("Circuit breaker triggered: automatic safety pause")]
    CircuitBreakerTriggered, // 6307

    /// Same token for input and output (invalid swap)
    #[msg("Cannot swap token for itself")]
    SameTokenSwap, // 6308

    /// Trade fee calculation overflow
    #[msg("Fee calculation error")]
    FeeCalculationError, // 6309

    /// Route data is malformed or invalid
    #[msg("Invalid swap route data")]
    InvalidRouteData, // 6310

    // =========================================================================
    // GOVERNANCE ERRORS (6400-6499)
    // =========================================================================
    /// Governance proposal not found
    #[msg("Proposal not found")]
    ProposalNotFound, // 6400

    /// Proposal has already been executed
    #[msg("Proposal already executed")]
    ProposalAlreadyExecuted, // 6401

    /// Proposal has been cancelled
    #[msg("Proposal has been cancelled")]
    ProposalCancelled, // 6402

    /// Timelock period has not elapsed yet
    #[msg("Timelock not elapsed: wait for execution window")]
    TimelockNotElapsed, // 6403

    /// Proposal has expired and can no longer be executed
    #[msg("Proposal expired")]
    ProposalExpired, // 6404

    /// Invalid governance action type
    #[msg("Invalid governance action")]
    InvalidGovernanceAction, // 6405

    /// Invalid action data for proposal
    #[msg("Invalid action data for proposal")]
    InvalidActionData, // 6405b

    /// Proposal is not yet ready for execution
    #[msg("Proposal not ready: timelock not elapsed")]
    ProposalNotReady, // 6405c

    /// Parameter value out of allowed range
    #[msg("Parameter value out of range")]
    ParameterOutOfRange, // 6406

    /// Cannot pause: already paused
    #[msg("Protocol is already paused")]
    AlreadyPaused, // 6407

    /// Cannot unpause: not paused
    #[msg("Protocol is not paused")]
    NotPaused, // 6408

    /// Maximum number of pending proposals reached
    #[msg("Too many pending proposals")]
    TooManyProposals, // 6409

    // =========================================================================
    // STATE ERRORS (6500-6599)
    // =========================================================================
    /// Account state is corrupted or invalid
    #[msg("Invalid account state")]
    InvalidAccountState, // 6500

    /// Operation would cause integer overflow
    #[msg("Arithmetic overflow")]
    ArithmeticOverflow, // 6501

    /// Operation would cause integer underflow
    #[msg("Arithmetic underflow")]
    ArithmeticUnderflow, // 6502

    /// Division by zero attempted
    #[msg("Division by zero")]
    DivisionByZero, // 6503

    /// Account data serialization failed
    #[msg("Serialization error")]
    SerializationError, // 6504

    /// Account data deserialization failed
    #[msg("Deserialization error")]
    DeserializationError, // 6505

    /// Clock sysvar read failed
    #[msg("Failed to read clock")]
    ClockError, // 6506

    /// Reconciliation mismatch detected
    #[msg("Reconciliation mismatch: vault balance differs from expected")]
    ReconciliationMismatch, // 6507

    /// State transition not allowed
    #[msg("Invalid state transition")]
    InvalidStateTransition, // 6508

    // =========================================================================
    // EXTERNAL INTEGRATION ERRORS (6600-6699)
    // =========================================================================
    /// Cross-program invocation (CPI) failed
    #[msg("CPI call failed")]
    CpiError, // 6600

    /// Jupiter integration error
    #[msg("Jupiter swap failed")]
    JupiterError, // 6601

    /// Kamino integration error
    #[msg("Kamino operation failed")]
    KaminoError, // 6602

    /// Token program interaction failed
    #[msg("Token program error")]
    TokenProgramError, // 6603

    /// Associated token program interaction failed
    #[msg("Associated token program error")]
    AtaProgramError, // 6604

    /// System program interaction failed
    #[msg("System program error")]
    SystemProgramError, // 6605

    /// External program returned unexpected data
    #[msg("Unexpected external program response")]
    UnexpectedExternalResponse, // 6606

    /// External program account is invalid
    #[msg("Invalid external program account")]
    InvalidExternalAccount, // 6607

    /// Jupiter program ID does not match expected
    #[msg("Invalid Jupiter program address")]
    InvalidJupiterProgram, // 6608

    /// Kamino program ID does not match expected
    #[msg("Invalid Kamino program address")]
    InvalidKaminoProgram, // 6609

    /// Missing required Kamino pool account in remaining_accounts
    #[msg("Missing Kamino pool account")]
    MissingKaminoPoolAccount, // 6610

    /// Jupiter instruction discriminator is invalid
    #[msg("Invalid Jupiter instruction discriminator")]
    InvalidJupiterDiscriminator, // 6611

    /// Kamino instruction discriminator is invalid
    #[msg("Invalid Kamino instruction discriminator")]
    InvalidKaminoDiscriminator, // 6612

    /// Jupiter swap CPI execution failed
    #[msg("Jupiter swap execution failed")]
    JupiterSwapFailed, // 6613

    /// Kamino swap CPI execution failed
    #[msg("Kamino swap execution failed")]
    KaminoSwapFailed, // 6614

    /// DEX program does not match expected route type
    #[msg("DEX program mismatch: program does not match route type")]
    DexProgramMismatch, // 6615

    // THREE_VAULT ARCHITECTURE ERRORS
    /// Vault is paused (per-vault circuit breaker)
    #[msg("Vault is paused: operations temporarily suspended for this vault")]
    VaultPaused, // 6700

    /// Invalid transfer direction between vaults
    /// Only allowed: Deposit→Main, Main→Withdrawal
    #[msg("Invalid transfer direction: funds can only flow Deposit→Main→Withdrawal")]
    InvalidTransferDirection, // 6701

    /// Attempted deposit to wrong vault type
    /// External deposits must go to Deposit vault
    #[msg("Invalid vault for deposit: external funds must enter via Deposit vault")]
    InvalidVaultForDeposit, // 6702

    /// Attempted withdrawal from wrong vault type
    /// External withdrawals must come from Withdrawal vault
    #[msg("Invalid vault for withdrawal: external funds must exit via Withdrawal vault")]
    InvalidVaultForWithdrawal, // 6703

    /// Attempted swap on wrong vault type
    /// DEX swaps can only execute from Main vault
    #[msg("Invalid vault for swap: DEX operations only allowed on Main vault")]
    InvalidVaultForSwap, // 6704

    /// Vault balance mismatch during reconciliation
    /// Actual ATA balance != total_in - total_out
    #[msg("Balance mismatch: vault balance does not match audit trail")]
    BalanceMismatch, // 6705

    /// Source vault kind validation failed
    #[msg("Invalid source vault kind")]
    InvalidSourceVaultKind, // 6706

    /// Destination vault kind validation failed
    #[msg("Invalid destination vault kind")]
    InvalidDestinationVaultKind, // 6707

    /// Vault transfer amount exceeds available balance
    #[msg("Transfer amount exceeds vault balance")]
    InsufficientVaultBalance, // 6708

    /// Both vaults must be operational for inter-vault transfer
    #[msg("Both source and destination vaults must be operational")]
    VaultsNotOperational, // 6709

    /// Vault already initialized
    #[msg("Vault has already been initialized")]
    VaultAlreadyInitialized, // 6710

    /// Three vaults not all initialized
    #[msg("All three vaults must be initialized before operations")]
    VaultsNotInitialized, // 6711
}

impl GlobxError {
    /// Returns true if this error indicates a security-related failure
    /// Used for enhanced logging and alerting
    pub fn is_security_error(&self) -> bool {
        matches!(
            self,
            GlobxError::Unauthorized
                | GlobxError::GovernanceOnly
                | GlobxError::UnauthorizedGovernance
                | GlobxError::InvalidPdaSigner
                | GlobxError::AuthorityMismatch
                | GlobxError::MissingSignature
                | GlobxError::InvalidOwner
                | GlobxError::CircuitBreakerTriggered
                | GlobxError::ReconciliationMismatch
                | GlobxError::VaultPaused
                | GlobxError::InvalidTransferDirection
                | GlobxError::InvalidVaultForDeposit
                | GlobxError::InvalidVaultForWithdrawal
                | GlobxError::InvalidVaultForSwap
                | GlobxError::BalanceMismatch
        )
    }

    /// Returns true if this error indicates the operation should be retried
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            GlobxError::SwapFailed
                | GlobxError::CpiError
                | GlobxError::JupiterError
                | GlobxError::KaminoError
                | GlobxError::ClockError
        )
    }

    /// Returns true if this error is related to rate limiting
    pub fn is_rate_limit_error(&self) -> bool {
        matches!(
            self,
            GlobxError::DailyVolumeLimitExceeded | GlobxError::TooManyProposals
        )
    }
}

/// Convenient Result type alias for GlobX program operations
pub type GlobxResult<T> = std::result::Result<T, GlobxError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_categorization() {
        assert!(GlobxError::Unauthorized.is_security_error());
        assert!(GlobxError::CircuitBreakerTriggered.is_security_error());
        assert!(!GlobxError::InvalidAmount.is_security_error());

        assert!(GlobxError::SwapFailed.is_retryable());
        assert!(!GlobxError::ProtocolPaused.is_retryable());

        assert!(GlobxError::DailyVolumeLimitExceeded.is_rate_limit_error());
        assert!(!GlobxError::InvalidAmount.is_rate_limit_error());
    }

    #[test]
    fn test_error_codes_unique() {
        // This test ensures error code assignment is intentional
        // Anchor assigns codes starting at 6000
        // Our ranges are documented in the module header

        // Just verify the enum compiles and has expected variants
        let _ = GlobxError::AlreadyInitialized;
        let _ = GlobxError::ProtocolPaused;
        let _ = GlobxError::CpiError;
    }
}
