// The ConfigState account stores all adjustable risk parameters and whitelists.
// This is the governance-controlled configuration that determines:
// - Trading limits (per-trade max, daily caps)
// - Fee structure
// - Allowed tokens and DEX routes
// - Operational state (paused/active)
//
// SECURITY MODEL:
// - Only the governance multisig can modify these parameters
// - All changes (except emergency pause) require a timelock
// - On-chain invariant checks use these values - they cannot be bypassed
//
// SEPARATION OF CONCERNS:
// - Governance controls CONFIG (rules and limits)
// - Program execution controls FUND MOVEMENT (within those limits)
// - No single party can both change rules AND move funds

use std::slice::from_ref;

use anchor_lang::prelude::*;

use crate::constants::*;
use crate::errors::GlobxError;

/// ConfigState - Risk parameters and whitelist configuration
///
/// This account is the "brain" of the protocol's risk management.
/// Every trade, deposit, and withdrawal is validated against these parameters.
///
/// # Security Considerations
/// - Authority can only be the governance multisig
/// - All numeric limits are validated against reasonable bounds
/// - Whitelist operations are atomic (add/remove one at a time)
/// - Pause can be instant (emergency), unpause requires timelock
///
/// # Account Size
/// Variable due to Vec fields, but capped at MAX_ALLOWED_MINTS/ROUTES

#[account]
pub struct ConfigState {
    /// The authority is the governance multisig that can modify the config
    pub authority: Pubkey,
    /// Whether the protocol is paused (emergency stop)
    pub paused: bool,
    /// The maximum trade size in USD of full contract
    pub max_trade_usd: u64,
    /// The daily volume cap in USD
    pub daily_volume_cap: u64,
    /// The daily volume used in USD
    pub daily_volume_used: u64,
    /// The timestamp of the last daily volume reset
    pub last_reset_timestamp: i64,
    /// The maximum slippage in basis points
    pub max_slippage_bps: u16,
    pub fee_bps: u16,
    /// The allowed mints
    pub allowed_mints: Vec<Pubkey>,
    /// The allowed routes
    pub allowed_routes: Vec<Pubkey>,
    /// The timestamp of the last update
    pub last_updated: i64,
    /// The bump for the account
    pub bump: u8,
}

impl Default for ConfigState {
    fn default() -> Self {
        // Initialize with default values
        Self {
            authority: Pubkey::default(),
            paused: false,
            max_trade_usd: DEFAULT_MAX_TRADE_USD,
            daily_volume_cap: DEFAULT_DAILY_VOLUME_CAP,
            daily_volume_used: 0,
            last_reset_timestamp: 0,
            max_slippage_bps: DEFAULT_MAX_SLIPPAGE_BPS,
            fee_bps: DEFAULT_FEE_BPS,
            allowed_mints: Vec::new(),
            allowed_routes: Vec::new(),
            last_updated: 0,
            bump: 0,
        }
    }
}

impl ConfigState {
    /// The size of the account in bytes
    pub const SIZE: usize = CONFIG_STATE_SPACE;
    /// The seeds for the account
    pub fn seeds() -> &'static [&'static [u8]] {
        &[CONFIG_SEED]
    }
    /// The signer seeds for the account
    pub fn signer_seeds(&self) -> [&[u8]; 2] {
        [&CONFIG_SEED, from_ref(&self.bump)]
    }
    /// Initialize the account
    pub fn initialize(&mut self, authority: Pubkey, bump: u8, timestamp: i64) {
        self.authority = authority;
        self.paused = false;
        self.max_trade_usd = DEFAULT_MAX_TRADE_USD;
        self.daily_volume_cap = DEFAULT_DAILY_VOLUME_CAP;
        self.daily_volume_used = 0;
        self.last_reset_timestamp = timestamp;
        self.max_slippage_bps = DEFAULT_MAX_SLIPPAGE_BPS;
        self.fee_bps = DEFAULT_FEE_BPS;
        self.allowed_mints = Vec::new();
        self.allowed_routes = Vec::new();
        self.last_updated = timestamp;
        self.bump = bump;
    }
    /// Require the protocol to be not paused
    pub fn require_not_paused(&self) -> Result<()> {
        require!(!self.paused, GlobxError::ProtocolPaused);
        Ok(())
    }

    /// Require the trade size to be valid
    pub fn require_valid_trade_size(&self, amount_usd: u64) -> Result<()> {
        require!(amount_usd > 0, GlobxError::InvalidAmount);
        require!(
            amount_usd >= MIN_TRADE_AMOUNT,
            GlobxError::AmountBelowMinimum
        );
        require!(amount_usd <= self.max_trade_usd, GlobxError::InvalidAmount);
        Ok(())
    }

    /// Require the trade to be within the daily volume cap
    pub fn require_within_daily_cap(&self, amount_usd: u64, current_timestamp: i64) -> Result<u64> {
        let effective_volume = if self.should_reset_daily_volume(current_timestamp) {
            0
        } else {
            self.daily_volume_used
        };
        let new_volume = effective_volume
            .checked_add(amount_usd)
            .ok_or(GlobxError::ArithmeticOverflow)?;
        require!(
            new_volume <= self.daily_volume_cap,
            GlobxError::DailyVolumeLimitExceeded
        );

        Ok(new_volume)
    }

    /// Require the mint to be allowed
    pub fn require_mint_allowed(&self, mint: &Pubkey) -> Result<()> {
        require!(
            self.allowed_mints.contains(mint),
            GlobxError::TokenNotAllowed
        );
        Ok(())
    }

    /// Require the route to be allowed
    pub fn require_route_allowed(&self, route: &Pubkey) -> Result<()> {
        require!(
            self.allowed_routes.contains(route),
            GlobxError::RouteNotAllowed
        );
        Ok(())
    }

    /// Check if a token mint is whitelisted (returns bool)
    /// Use this for conditional checks; use require_mint_allowed for validation
    pub fn is_mint_allowed(&self, mint: &Pubkey) -> bool {
        self.allowed_mints.contains(mint)
    }

    /// Require the slippage to be valid
    pub fn require_valid_slippage(&self, slippage_bps: u16) -> Result<()> {
        require!(
            slippage_bps <= self.max_slippage_bps,
            GlobxError::SlippageExceeded
        );
        Ok(())
    }

    /// Validate the swap
    pub fn validate_swap(
        &self,
        amount_usd: u64,
        input_mint: &Pubkey,
        output_mint: &Pubkey,
        route_program: &Pubkey,
        slippage_bps: u16,
        current_timestamp: i64,
    ) -> Result<u64> {
        self.require_not_paused()?;
        self.require_valid_trade_size(amount_usd)?;
        let new_daily_volume = self.require_within_daily_cap(amount_usd, current_timestamp)?;
        self.require_mint_allowed(input_mint)?;
        self.require_mint_allowed(output_mint)?;
        require!(input_mint != output_mint, GlobxError::SameTokenSwap);
        self.require_route_allowed(route_program)?;
        self.require_valid_slippage(slippage_bps)?;
        Ok(new_daily_volume)
    }

    /// Maybe reset the daily volume
    pub fn maybe_reset_daily_volume(&mut self, current_timestamp: i64) -> bool {
        if self.should_reset_daily_volume(current_timestamp) {
            self.daily_volume_used = 0;
            self.last_reset_timestamp = current_timestamp;
            true
        } else {
            false
        }
    }

    /// Record the volume
    pub fn record_volume(&mut self, amount_usd: u64, current_timestamp: i64) -> Result<()> {
        self.maybe_reset_daily_volume(current_timestamp);
        self.daily_volume_used = self
            .daily_volume_used
            .checked_add(amount_usd)
            .ok_or(GlobxError::ArithmeticOverflow)?;
        Ok(())
    }

    /// Get the volume utilization in basis points
    pub fn get_volume_utilization_bps(&self) -> u16 {
        if self.daily_volume_cap == 0 {
            return 10000;
        }

        let utilization = (self.daily_volume_used as u128)
            .saturating_mul(10000)
            .saturating_div(self.daily_volume_cap as u128);
        utilization.min(10000) as u16
    }

    /// Add an allowed mint
    pub fn add_allowed_mint(&mut self, mint: Pubkey) -> Result<()> {
        require!(
            self.allowed_mints.len() < MAX_ALLOWED_MINTS,
            GlobxError::MaxCapacityReached
        );
        require!(
            !self.allowed_mints.contains(&mint),
            GlobxError::DuplicateEntry
        );

        self.allowed_mints.push(mint);
        Ok(())
    }

    /// Remove a token mint from the whitelist
    pub fn remove_allowed_mint(&mut self, mint: &Pubkey) -> Result<()> {
        let index = self
            .allowed_mints
            .iter()
            .position(|m| m == mint)
            .ok_or(GlobxError::ItemNotFound)?;

        self.allowed_mints.swap_remove(index);
        Ok(())
    }

    /// Add an allowed route
    pub fn add_allowed_route(&mut self, route: Pubkey) -> Result<()> {
        require!(
            self.allowed_routes.len() < MAX_ALLOWED_ROUTES,
            GlobxError::MaxCapacityReached
        );
        require!(
            !self.allowed_routes.contains(&route),
            GlobxError::DuplicateEntry
        );

        self.allowed_routes.push(route);
        Ok(())
    }

    /// Remove a DEX route from the whitelist
    pub fn remove_allowed_route(&mut self, route: &Pubkey) -> Result<()> {
        let index = self
            .allowed_routes
            .iter()
            .position(|r| r == route)
            .ok_or(GlobxError::ItemNotFound)?;

        self.allowed_routes.swap_remove(index);
        Ok(())
    }

    /// Update the maximum trade size
    pub fn update_max_trade(&mut self, new_max: u64, timestamp: i64) -> Result<()> {
        require!(new_max >= MIN_TRADE_AMOUNT, GlobxError::ParameterOutOfRange);
        self.max_trade_usd = new_max;
        self.last_updated = timestamp;
        Ok(())
    }

    /// Update the daily volume cap
    pub fn update_daily_cap(&mut self, new_cap: u64, timestamp: i64) -> Result<()> {
        require!(new_cap > 0, GlobxError::ParameterOutOfRange);
        self.daily_volume_cap = new_cap;
        self.last_updated = timestamp;
        Ok(())
    }
    /// Update max slippage (governance only)
    pub fn update_max_slippage(&mut self, new_slippage_bps: u16, timestamp: i64) -> Result<()> {
        // Max slippage should be reasonable (not more than 10%)
        require!(new_slippage_bps <= 1000, GlobxError::ParameterOutOfRange);
        self.max_slippage_bps = new_slippage_bps;
        self.last_updated = timestamp;
        Ok(())
    }

    /// Update fee (governance only)
    pub fn update_fee(&mut self, new_fee_bps: u16, timestamp: i64) -> Result<()> {
        // Max fee should be reasonable (not more than 5%)
        require!(new_fee_bps <= 500, GlobxError::ParameterOutOfRange);
        self.fee_bps = new_fee_bps;
        self.last_updated = timestamp;
        Ok(())
    }

    /// Pause the protocol
    pub fn pause(&mut self, timestamp: i64) -> Result<()> {
        require!(!self.paused, GlobxError::AlreadyPaused);
        self.paused = true;
        self.last_updated = timestamp;
        Ok(())
    }

    /// Unpause the protocol
    pub fn unpause(&mut self, timestamp: i64) -> Result<()> {
        require!(self.paused, GlobxError::NotPaused);
        self.paused = false;
        self.last_updated = timestamp;
        Ok(())
    }

    /// Transfer the authority
    pub fn transfer_authority(&mut self, new_authority: Pubkey, timestamp: i64) -> Result<()> {
        require!(
            new_authority != Pubkey::default(),
            GlobxError::InvalidAuthority
        );
        self.authority = new_authority;
        self.last_updated = timestamp;
        Ok(())
    }

    /// Calculate the fee
    pub fn calculate_fee(&self, amount: u64) -> Result<(u64, u64)> {
        let fee = (amount as u128)
            .checked_mul(self.fee_bps as u128)
            .ok_or(GlobxError::ArithmeticOverflow)?
            .checked_div(BPS_PRECISION as u128)
            .ok_or(GlobxError::DivisionByZero)? as u64;

        let amount_after_fee = amount
            .checked_sub(fee)
            .ok_or(GlobxError::ArithmeticUnderflow)?;
        Ok((fee, amount_after_fee))
    }

    /// Derive the address
    pub fn derive_address(program_id: &Pubkey) -> (Pubkey, u8) {
        Pubkey::find_program_address(&[CONFIG_SEED], program_id)
    }

    /// Check if the daily volume should be reset
    fn should_reset_daily_volume(&self, current_timestamp: i64) -> bool {
        current_timestamp >= self.last_reset_timestamp + SECONDS_PER_DAY
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Create a test config
    fn create_test_config() -> ConfigState {
        let mut config = ConfigState::default();
        config.initialize(Pubkey::new_unique(), 255, 1704067200);
        let usdc = Pubkey::new_unique();
        let tsla = Pubkey::new_unique();
        config.add_allowed_mint(usdc).unwrap();
        config.add_allowed_mint(tsla).unwrap();
        let jupiter = Pubkey::new_unique();
        config.add_allowed_route(jupiter).unwrap();
        config
    }
    #[test]
    fn test_config_initialization() {
        let config = create_test_config();
        assert!(!config.paused);
        assert_eq!(config.max_trade_usd, DEFAULT_MAX_TRADE_USD);
        assert_eq!(config.daily_volume_cap, DEFAULT_DAILY_VOLUME_CAP);
        assert_eq!(config.allowed_mints.len(), 2);
        assert_eq!(config.allowed_routes.len(), 1);
    }

    #[test]
    /// Test the trade size validation
    fn test_trade_size_validation() {
        let config = create_test_config();

        // Zero amount should fail
        assert!(config.require_valid_trade_size(0).is_err());

        // Below minimum should fail
        assert!(config.require_valid_trade_size(100).is_err());

        // Valid amount should pass
        assert!(config.require_valid_trade_size(5_000_000_000).is_ok()); // $5,000

        // Above max should fail
        assert!(config.require_valid_trade_size(20_000_000_000).is_err()); // $20,000
    }
    /// Test the daily volume tracking
    #[test]
    fn test_daily_volume_tracking() {
        let mut config = create_test_config();
        let timestamp = 1704067200i64;

        // First trade should succeed
        let new_volume = config
            .require_within_daily_cap(10_000_000_000, timestamp)
            .unwrap();
        config.daily_volume_used = new_volume;
        assert_eq!(config.daily_volume_used, 10_000_000_000);

        // Trade that would exceed cap should fail
        assert!(config
            .require_within_daily_cap(95_000_000_000, timestamp)
            .is_err());

        // Next day should reset
        let next_day = timestamp + SECONDS_PER_DAY;
        let new_volume = config
            .require_within_daily_cap(10_000_000_000, next_day)
            .unwrap();
        assert_eq!(new_volume, 10_000_000_000); // Reset + new trade
    }
    /// Test the whitelist management
    #[test]
    fn test_whitelist_management() {
        let mut config = ConfigState::default();
        let mint1 = Pubkey::new_unique();
        let mint2 = Pubkey::new_unique();

        // Add mints
        config.add_allowed_mint(mint1).unwrap();
        assert_eq!(config.allowed_mints.len(), 1);

        // Duplicate should fail
        assert!(config.add_allowed_mint(mint1).is_err());

        // Add second mint
        config.add_allowed_mint(mint2).unwrap();
        assert_eq!(config.allowed_mints.len(), 2);

        // Remove mint
        config.remove_allowed_mint(&mint1).unwrap();
        assert_eq!(config.allowed_mints.len(), 1);
        assert!(!config.allowed_mints.contains(&mint1));

        // Remove non-existent should fail
        assert!(config.remove_allowed_mint(&mint1).is_err());
    }

    #[test]
    /// Test the fee calculation
    fn test_fee_calculation() {
        let config = create_test_config();

        // $1000 with 0.5% fee
        let (fee, after) = config.calculate_fee(1_000_000_000).unwrap();
        assert_eq!(fee, 5_000_000); // $5 fee
        assert_eq!(after, 995_000_000); // $995 after fee
    }

    #[test]
    /// Test the pause and unpause
    fn test_pause_unpause() {
        let mut config = create_test_config();
        let timestamp = 1704067200i64;

        assert!(!config.paused);

        // Pause
        config.pause(timestamp).unwrap();
        assert!(config.paused);

        // Double pause should fail
        assert!(config.pause(timestamp).is_err());

        // Unpause
        config.unpause(timestamp).unwrap();
        assert!(!config.paused);

        // Double unpause should fail
        assert!(config.unpause(timestamp).is_err());
    }

    #[test]
    /// Test the volume utilization
    fn test_volume_utilization() {
        let mut config = create_test_config();

        // 0% utilization
        assert_eq!(config.get_volume_utilization_bps(), 0);

        // 50% utilization
        config.daily_volume_used = 50_000_000_000;
        assert_eq!(config.get_volume_utilization_bps(), 5000);

        // 100% utilization
        config.daily_volume_used = 100_000_000_000;
        assert_eq!(config.get_volume_utilization_bps(), 10000);
    }
}
