// This module contains all security invariant checks that MUST pass before
// any fund movement is authorized. These are the on-chain enforcement layer
// that cannot be bypassed even if the backend is compromised.
//
// CRITICAL SECURITY: These checks are the last line of defense.
// If any check fails, the entire transaction REVERTS and no funds move.
//
// INVARIANT CATEGORIES:
// 1. Protocol State: Is the protocol operational (not paused)?
// 2. Trade Limits: Is the trade within size and daily caps?
// 3. Token Whitelist: Are the tokens allowed?
// 4. Route Whitelist: Is the DEX route trusted?
// 5. Slippage Protection: Is slippage within acceptable bounds?
// 6. Output Verification: Did we receive expected output?
//
// DESIGN PHILOSOPHY:
// - Fail early, fail loudly (clear error messages)
// - Use checked math everywhere (no silent overflows)
// - Validate ALL inputs, trust nothing
// - Log violations for monitoring

use anchor_lang::prelude::*;

use crate::{
    constants::{BPS_PRECISION, MIN_OUTPUT_THRESHOLD_BPS, MIN_TRADE_AMOUNT, SECONDS_PER_DAY},
    errors::GlobxError,
};
/// TradeValidation is a struct that contains the validation results of a trade.
#[derive(Debug, Clone)]
pub struct TradeValidation {
    pub new_daily_volume: u64,       // The new daily volume after the trade
    pub fee_amount: u64,             // The fee amount for the trade
    pub amount_after_fee: u64,       // The amount after the fee
    pub volume_was_reset: bool,      // Whether the daily volume was reset
    pub volume_utilization_bps: u16, // The utilization of the daily volume cap
}

pub struct SwapInvariantChecker;
// The SwapInvariantChecker struct is a namespace for swap validation logic.
// It is implemented as an empty struct since all methods are static.
// This pattern helps organize related invariant checks in one place for readability and maintainability.
impl SwapInvariantChecker {
    #[allow(clippy::too_many_arguments)]
    pub fn validate_swap(
        amount_in: u64,  // The amount of the input token
        amount_usd: u64, // The amount of the input token in USD
        min_amount_out: u64,
        input_mint: &Pubkey,
        output_mint: &Pubkey,   // The mint of the output token
        route_program: &Pubkey, // The program of the route used for the swap
        slippage_bps: u16,
        paused: bool, // Whether the protocol is paused
        max_trade_usd: u64,
        daily_volume_cap: u64,     // The daily volume cap in USD
        daily_volume_used: u64,    // The daily volume used in USD
        last_reset_timestamp: i64, // The timestamp of the last reset
        max_slippage_bps: u16,
        fee_bps: u16, // The fee percentage for the swap
        allowed_mints: &[Pubkey],
        allowed_routes: &[Pubkey], // The allowed routes for the swap
        current_timestamp: i64,    // The current timestamp
    ) -> Result<TradeValidation> {
        msg!("Checking invariant 1: Protocol state");
        // Check if the protocol is paused
        require!(!paused, GlobxError::ProtocolPaused);
        msg!("Checking invariant 2: Input validation");
        // Check if the input amount is valid
        require!(amount_in > 0, GlobxError::InvalidAmount);
        // Check if the input amount in USD is valid
        require!(amount_usd > 0, GlobxError::InvalidAmount);
        // Check if the minimum amount of the output token is valid
        require!(min_amount_out > 0, GlobxError::InvalidMinOutput);
        msg!("Checking invariant 3: Trade size limits");
        // Check if the trade size is within the limits
        require!(
            amount_usd >= MIN_TRADE_AMOUNT,
            GlobxError::AmountBelowMinimum
        );
        // Check if the trade size is within the limits
        require!(amount_usd <= max_trade_usd, GlobxError::TradeExceedsMaxSize);
        msg!("Checking invariant 4: Daily volume cap");
        // Calculate the new daily volume and whether the daily volume was reset
        let (new_daily_volume, volume_was_reset) = Self::calculate_daily_volume(
            amount_usd,
            daily_volume_used,
            daily_volume_cap,
            last_reset_timestamp,
            current_timestamp,
        )?;
        // Calculate the utilization of the daily volume cap
        let volume_utilization_bps = if daily_volume_cap > 0 {
            ((new_daily_volume as u128)
                .saturating_mul(BPS_PRECISION as u128)
                .saturating_div(daily_volume_cap as u128)) as u16
        } else {
            10000
        };
        msg!("Checking invariant 5: Token whitelist");
        // Check if the input token is allowed
        require!(
            allowed_mints.contains(input_mint),
            GlobxError::TokenNotAllowed
        );
        // Check if the output token is allowed
        require!(
            allowed_mints.contains(output_mint),
            GlobxError::TokenNotAllowed
        );
        // Check if the input and output tokens are not the same
        require!(input_mint != output_mint, GlobxError::SameTokenSwap);
        // Check if the input token is allowed
        msg!("Checking invariant 6: Route whitelist");
        // Check if the route is allowed
        require!(
            allowed_routes.contains(route_program),
            GlobxError::RouteNotAllowed
        );

        msg!("Checking invariant 7: Slippage protection");
        // Check if the slippage is within the limits
        require!(
            slippage_bps <= max_slippage_bps,
            GlobxError::SlippageExceeded
        );
        msg!("Calculating fee");
        // Calculate the fee amount and the amount after the fee
        let (fee_amount, amount_after_fee) = Self::calculate_fee(amount_in, fee_bps)?;
        // Return the trade validation
        Ok(TradeValidation {
            new_daily_volume,
            fee_amount,
            amount_after_fee,
            volume_was_reset,
            volume_utilization_bps,
        })
    }
    // Calculate the daily volume and whether the daily volume was reset
    fn calculate_daily_volume(
        trade_amount: u64,
        current_volume: u64,
        daily_cap: u64,
        last_reset: i64,
        current_timestamp: i64,
    ) -> Result<(u64, bool)> {
        let should_reset = current_timestamp >= last_reset + SECONDS_PER_DAY;
        // Calculate the effective volume
        let effective_volume = if should_reset { 0 } else { current_volume };
        let new_volume = effective_volume
            .checked_add(trade_amount)
            .ok_or(GlobxError::ArithmeticOverflow)?;
        // Check if the new volume is greater than the daily cap
        // Check if the new volume is within the daily cap
        require!(
            new_volume <= daily_cap,
            GlobxError::DailyVolumeLimitExceeded
        );

        Ok((new_volume, should_reset))
    }
    // Calculate the fee amount and the amount after the fee
    fn calculate_fee(amount: u64, fee_bps: u16) -> Result<(u64, u64)> {
        let fee = (amount as u128)
            .checked_mul(fee_bps as u128)
            .ok_or(GlobxError::ArithmeticOverflow)?
            .checked_div(BPS_PRECISION as u128)
            .ok_or(GlobxError::ArithmeticOverflow)? as u64;
        let after_fee = amount
            .checked_sub(fee)
            .ok_or(GlobxError::ArithmeticUnderflow)?;
        Ok((fee, after_fee))
    }
}

pub struct OutputValidator;

impl OutputValidator {
    // Validate the output of the swap
    pub fn validate_output(
        actual_output: u64,           // The actual output of the swap
        min_output: u64,              // The minimum output of the swap
        expected_output: Option<u64>, // The expected output of the swap
    ) -> Result<()> {
        // Check if the actual output is greater than the minimum output
        require!(actual_output >= min_output, GlobxError::InsufficientOutput);

        if let Some(expected) = expected_output {
            let min_acceptable = expected
                .checked_mul(MIN_OUTPUT_THRESHOLD_BPS as u64)
                .ok_or(GlobxError::ArithmeticOverflow)?
                .checked_div(BPS_PRECISION)
                .ok_or(GlobxError::ArithmeticOverflow)?;
            require!(
                actual_output >= min_acceptable,
                GlobxError::PriceImpactTooHigh
            );
        }

        Ok(())
    }
}

pub struct AuthorityValidator;

impl AuthorityValidator {
    pub fn require_governance(signer: &Pubkey, authority: &Pubkey) -> Result<()> {
        // Check if the signer is the authority
        require!(signer == authority, GlobxError::GovernanceOnly);
        // Return the result
        Ok(())
    }

    pub fn require_valid_pda(account: &Pubkey, seeds: &[&[u8]], program_id: &Pubkey) -> Result<u8> {
        // Find the program address
        let (expected, bump) = Pubkey::find_program_address(seeds, program_id);
        // Check if the account is the expected account
        require!(account == &expected, GlobxError::InvalidPda);
        Ok(bump)
    }
}

pub struct TokenAccountValidator;
// The TokenAccountValidator struct is a namespace for token account validation logic.
// It is implemented as an empty struct since all methods are static.
// This pattern helps organize related invariant checks in one place for readability and maintainability.
impl TokenAccountValidator {
    pub fn require_owner(token_account_owner: &Pubkey, expected_owner: &Pubkey) -> Result<()> {
        // Check if the token account owner is the expected owner
        require!(
            token_account_owner == expected_owner,
            GlobxError::InvalidOwner
        );
        // Return the result
        Ok(())
    }

    pub fn require_mint(token_account_mint: &Pubkey, expected_mint: &Pubkey) -> Result<()> {
        // Check if the token account mint is the expected mint
        require!(
            token_account_mint == expected_mint,
            GlobxError::TokenMintMismatch
        );
        // Return the result
        Ok(())
    }
    pub fn require_balance(balance: u64, required: u64) -> Result<()> {
        // Check if the balance is greater than the required balance
        require!(balance >= required, GlobxError::InsufficientBalance);
        // Return the result
        Ok(())
    }
}

// The tests for the invariants module
#[cfg(test)]
mod tests {
    use crate::constants::{
        DEFAULT_DAILY_VOLUME_CAP, DEFAULT_FEE_BPS, DEFAULT_MAX_SLIPPAGE_BPS, DEFAULT_MAX_TRADE_USD,
    };

    use super::*;

    // Setup the test parameters
    fn setup_test_params() -> (Pubkey, Pubkey, Pubkey, Vec<Pubkey>, Vec<Pubkey>) {
        let usdc = Pubkey::new_unique();
        let tsla = Pubkey::new_unique();
        let jupiter = Pubkey::new_unique();
        let allowed_mints = vec![usdc, tsla];
        let allowed_routes = vec![jupiter];
        (usdc, tsla, jupiter, allowed_mints, allowed_routes)
    }

    #[test]
    fn test_valid_swap_passes_all_invariants() {
        let (usdc, tsla, jupiter, allowed_mints, allowed_routes) = setup_test_params();
        let timestamp = 1704067200i64;

        let result = SwapInvariantChecker::validate_swap(
            1_000_000_000, // 1000 USDC
            1_000_000_000, // $1000 USD value
            100_000,       // min output
            &usdc,
            &tsla,
            &jupiter,
            50,    // 0.5% slippage
            false, // not paused
            DEFAULT_MAX_TRADE_USD,
            DEFAULT_DAILY_VOLUME_CAP,
            0, // daily volume used
            timestamp - 100,
            DEFAULT_MAX_SLIPPAGE_BPS,
            DEFAULT_FEE_BPS,
            &allowed_mints,
            &allowed_routes,
            timestamp,
        );

        assert!(result.is_ok());
        let validation = result.unwrap();
        assert_eq!(validation.new_daily_volume, 1_000_000_000);
        assert_eq!(validation.fee_amount, 5_000_000); // 0.5% of 1000 USDC
    }

    #[test]
    fn test_paused_protocol_fails() {
        let (usdc, tsla, jupiter, allowed_mints, allowed_routes) = setup_test_params();
        let timestamp = 1704067200i64;

        let result = SwapInvariantChecker::validate_swap(
            1_000_000_000,
            1_000_000_000,
            100_000,
            &usdc,
            &tsla,
            &jupiter,
            50,
            true, // PAUSED
            DEFAULT_MAX_TRADE_USD,
            DEFAULT_DAILY_VOLUME_CAP,
            0,
            timestamp - 100,
            DEFAULT_MAX_SLIPPAGE_BPS,
            DEFAULT_FEE_BPS,
            &allowed_mints,
            &allowed_routes,
            timestamp,
        );

        assert!(result.is_err());
    }

    #[test]
    fn test_trade_exceeds_max_size_fails() {
        let (usdc, tsla, jupiter, allowed_mints, allowed_routes) = setup_test_params();
        let timestamp = 1704067200i64;

        let result = SwapInvariantChecker::validate_swap(
            20_000_000_000, // $20,000 (exceeds $10K limit)
            20_000_000_000,
            100_000,
            &usdc,
            &tsla,
            &jupiter,
            50,
            false,
            DEFAULT_MAX_TRADE_USD, // $10K max
            DEFAULT_DAILY_VOLUME_CAP,
            0,
            timestamp - 100,
            DEFAULT_MAX_SLIPPAGE_BPS,
            DEFAULT_FEE_BPS,
            &allowed_mints,
            &allowed_routes,
            timestamp,
        );

        assert!(result.is_err());
    }

    #[test]
    fn test_daily_volume_cap_fails() {
        let (usdc, tsla, jupiter, allowed_mints, allowed_routes) = setup_test_params();
        let timestamp = 1704067200i64;

        let result = SwapInvariantChecker::validate_swap(
            10_000_000_000,
            10_000_000_000,
            100_000,
            &usdc,
            &tsla,
            &jupiter,
            50,
            false,
            DEFAULT_MAX_TRADE_USD,
            DEFAULT_DAILY_VOLUME_CAP,
            95_000_000_000, // Already at 95% of daily cap
            timestamp - 100,
            DEFAULT_MAX_SLIPPAGE_BPS,
            DEFAULT_FEE_BPS,
            &allowed_mints,
            &allowed_routes,
            timestamp,
        );

        assert!(result.is_err());
    }

    #[test]
    fn test_daily_volume_resets_on_new_day() {
        let (usdc, tsla, jupiter, allowed_mints, allowed_routes) = setup_test_params();
        let yesterday = 1704067200i64;
        let today = yesterday + SECONDS_PER_DAY + 1;

        let result = SwapInvariantChecker::validate_swap(
            10_000_000_000,
            10_000_000_000,
            100_000,
            &usdc,
            &tsla,
            &jupiter,
            50,
            false,
            DEFAULT_MAX_TRADE_USD,
            DEFAULT_DAILY_VOLUME_CAP,
            99_000_000_000, // Yesterday's volume (should reset)
            yesterday,      // Last reset was yesterday
            DEFAULT_MAX_SLIPPAGE_BPS,
            DEFAULT_FEE_BPS,
            &allowed_mints,
            &allowed_routes,
            today, // It's a new day!
        );

        assert!(result.is_ok());
        let validation = result.unwrap();
        assert!(validation.volume_was_reset);
        assert_eq!(validation.new_daily_volume, 10_000_000_000);
    }

    #[test]
    fn test_unwhitelisted_token_fails() {
        let (usdc, _tsla, jupiter, allowed_mints, allowed_routes) = setup_test_params();
        let unknown_token = Pubkey::new_unique(); // Not whitelisted
        let timestamp = 1704067200i64;

        let result = SwapInvariantChecker::validate_swap(
            1_000_000_000,
            1_000_000_000,
            100_000,
            &usdc,
            &unknown_token, // NOT WHITELISTED
            &jupiter,
            50,
            false,
            DEFAULT_MAX_TRADE_USD,
            DEFAULT_DAILY_VOLUME_CAP,
            0,
            timestamp - 100,
            DEFAULT_MAX_SLIPPAGE_BPS,
            DEFAULT_FEE_BPS,
            &allowed_mints,
            &allowed_routes,
            timestamp,
        );

        assert!(result.is_err());
    }

    #[test]
    fn test_unwhitelisted_route_fails() {
        let (usdc, tsla, _jupiter, allowed_mints, allowed_routes) = setup_test_params();
        let unknown_dex = Pubkey::new_unique(); // Not whitelisted
        let timestamp = 1704067200i64;

        let result = SwapInvariantChecker::validate_swap(
            1_000_000_000,
            1_000_000_000,
            100_000,
            &usdc,
            &tsla,
            &unknown_dex, // NOT WHITELISTED
            50,
            false,
            DEFAULT_MAX_TRADE_USD,
            DEFAULT_DAILY_VOLUME_CAP,
            0,
            timestamp - 100,
            DEFAULT_MAX_SLIPPAGE_BPS,
            DEFAULT_FEE_BPS,
            &allowed_mints,
            &allowed_routes,
            timestamp,
        );

        assert!(result.is_err());
    }

    #[test]
    fn test_same_token_swap_fails() {
        let (usdc, _tsla, jupiter, allowed_mints, allowed_routes) = setup_test_params();
        let timestamp = 1704067200i64;

        let result = SwapInvariantChecker::validate_swap(
            1_000_000_000,
            1_000_000_000,
            100_000,
            &usdc,
            &usdc, // SAME TOKEN
            &jupiter,
            50,
            false,
            DEFAULT_MAX_TRADE_USD,
            DEFAULT_DAILY_VOLUME_CAP,
            0,
            timestamp - 100,
            DEFAULT_MAX_SLIPPAGE_BPS,
            DEFAULT_FEE_BPS,
            &allowed_mints,
            &allowed_routes,
            timestamp,
        );

        assert!(result.is_err());
    }

    #[test]
    fn test_excessive_slippage_fails() {
        let (usdc, tsla, jupiter, allowed_mints, allowed_routes) = setup_test_params();
        let timestamp = 1704067200i64;

        let result = SwapInvariantChecker::validate_swap(
            1_000_000_000,
            1_000_000_000,
            100_000,
            &usdc,
            &tsla,
            &jupiter,
            500, // 5% slippage (exceeds 1% max)
            false,
            DEFAULT_MAX_TRADE_USD,
            DEFAULT_DAILY_VOLUME_CAP,
            0,
            timestamp - 100,
            100, // Max slippage is 1%
            DEFAULT_FEE_BPS,
            &allowed_mints,
            &allowed_routes,
            timestamp,
        );

        assert!(result.is_err());
    }

    #[test]
    fn test_output_validation() {
        // Valid output
        assert!(OutputValidator::validate_output(1000, 900, Some(1000)).is_ok());

        // Below minimum fails
        assert!(OutputValidator::validate_output(800, 900, Some(1000)).is_err());

        // Below 90% of expected fails
        assert!(OutputValidator::validate_output(850, 800, Some(1000)).is_err());
    }
}
