use anchor_lang::prelude::*;
use anchor_spl::associated_token::get_associated_token_address;

use crate::{
    constants::{BPS_PRECISION, TREASURY_SEED, TREASURY_STATE_SPACE},
    errors::GlobxError,
};

#[account]
#[derive(Default)]
pub struct TreasuryState {
    /// Total fees collected in lamports    
    pub total_fees_collected: u64,
    /// Total trade volume in lamports
    pub total_volume: u128,
    /// Timestamp of last fee collection
    pub last_collection_timestamp: i64,
    /// Total number of trades recorded
    pub total_trades: u64,
    /// Bump seed used to derive this PDA
    /// Stored to avoid recomputation on every transaction
    ///
    /// SECURITY: This is set once during initialization and never changes
    pub bump: u8,
}

impl TreasuryState {
    // Size of the TreasuryState account in bytes
    pub const SIZE: usize = TREASURY_STATE_SPACE;

    /// Seeds for PDA derivation
    /// Usage: Pubkey::find_program_address(&[TREASURY_SEED], program_id)
    pub fn seeds() -> &'static [&'static [u8]] {
        &[TREASURY_SEED]
    }

    /// Seeds with bump for signing
    /// Usage: invoke_signed with these seeds
    pub fn signer_seeds(&self) -> [&[u8]; 2] {
        [TREASURY_SEED, std::slice::from_ref(&self.bump)]
    }

    /// Initialize the treasury state
    ///
    /// * `bump` - The bump seed from PDA derivation
    /// * `timestamp` - The Unix timestamp when the treasury was initialized
    ///
    /// # Security
    /// This should only be called once during program initialization
    pub fn initialize(&mut self, bump: u8, timestamp: i64) {
        self.total_fees_collected = 0;
        self.total_volume = 0;
        self.last_collection_timestamp = timestamp;
        self.total_trades = 0;
        self.bump = bump;
    }

    /// Record a fee collection event
    ///
    /// * `fee_amount` - The amount of fees collected
    /// * `trade_volume` - The volume of the trade
    /// * `timestamp` - The Unix timestamp when the fee collection occurred
    ///
    /// # Returns
    /// Ok(()) if successful, error otherwise
    pub fn record_fee_collection(
        &mut self,
        fee_amount: u64,
        trade_volume: u128,
        timestamp: i64,
    ) -> Result<()> {
        self.total_fees_collected = self
            .total_fees_collected
            .checked_add(fee_amount)
            .ok_or(GlobxError::ArithmeticOverflow)?;

        self.total_trades = self
            .total_trades
            .checked_add(1)
            .ok_or(GlobxError::ArithmeticOverflow)?;

        self.total_volume = self
            .total_volume
            .checked_add(trade_volume)
            .ok_or(GlobxError::ArithmeticOverflow)?;

        self.last_collection_timestamp = timestamp;

        Ok(())
    }

    /// Calculate the effective fee rate in basis points (bps)
    ///
    /// # Returns
    /// The effective fee rate in bps
    pub fn get_effective_fee_rate_bps(&self) -> u16 {
        // If no volume, return 0% fee
        if self.total_volume == 0 {
            return 0;
        }

        // Calculate fee rate as bps (total fees / total volume) * 10000(bps precision number)

        let rate = (self.total_fees_collected as u128)
            .saturating_mul(BPS_PRECISION as u128)
            .saturating_div(self.total_volume);
        // Ensure rate doesn't exceed 100% (10000 bps)
        rate.min(10000) as u16
    }

    /// Calculate the average trade size in lamports
    pub fn avg_trade_trade_size(&self) -> u64 {
        // If no volume, return 0
        if self.total_volume == 0 {
            return 0;
        }

        // Calculate average trade size as lamports (total volume / total trades)
        (self.total_volume / self.total_trades as u128) as u64
    }

    /// Derive the treasury PDA address for a given program ID  
    ///
    /// # Arguments
    /// * `program_id` - The program ID to derive the treasury PDA address for
    ///
    /// # Returns
    /// A tuple containing the treasury PDA address and the bump seed
    ///
    pub fn derive_address(program_id: &Pubkey) -> (Pubkey, u8) {
        Pubkey::find_program_address(&[TREASURY_SEED], program_id)
    }

    /// Get the associated token address for a given mint
    ///
    /// # Arguments
    /// * `treasury_pda` - The treasury PDA address
    /// * `mint` - The mint address to get the associated token address for
    ///
    /// # Returns
    /// The associated token address for the given mint
    ///
    /// # Security
    /// This function does not verify the token account belongs to the treasury PDA
    /// and the mint. It is the responsibility of the caller to ensure these conditions are met.
    pub fn get_token_address(treasury_pda: &Pubkey, mint: &Pubkey) -> Pubkey {
        // Use anchor_spl::associated_token::get_associated_token_address to get the associated token address
        // This function does not verify the token account belongs to the treasury PDA
        // and the mint. It is the responsibility of the caller to ensure these conditions are met.
        get_associated_token_address(treasury_pda, mint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_treasury_initialization() {
        let mut treasury = TreasuryState::default();
        treasury.initialize(254, 1704067200);

        assert_eq!(treasury.total_fees_collected, 0);
        assert_eq!(treasury.total_volume, 0);
        assert_eq!(treasury.total_trades, 0);
        assert_eq!(treasury.bump, 254);
    }

    #[test]
    fn test_fee_recording() {
        let mut treasury = TreasuryState::default();
        treasury.initialize(254, 1704067200);

        treasury
            .record_fee_collection(5_000_000, 1_000_000_000, 1704067300)
            .unwrap();

        assert_eq!(treasury.total_fees_collected, 5_000_000);
        assert_eq!(treasury.total_volume, 1_000_000_000);
        assert_eq!(treasury.total_trades, 1);

        // Record second trade
        treasury
            .record_fee_collection(10_000_000, 2_000_000_000, 1704067400)
            .unwrap();

        assert_eq!(treasury.total_fees_collected, 15_000_000);
        assert_eq!(treasury.total_volume, 3_000_000_000);
        assert_eq!(treasury.total_trades, 2);
    }

    #[test]
    fn test_effective_fee_rate() {
        let mut treasury = TreasuryState::default();
        treasury.initialize(254, 1704067200);

        assert_eq!(treasury.get_effective_fee_rate_bps(), 0);

        treasury.total_fees_collected = 5_000_000;
        treasury.total_volume = 1_000_000_000;

        assert_eq!(treasury.get_effective_fee_rate_bps(), 50);
    }

    #[test]
    fn test_average_trade_size() {
        let mut treasury = TreasuryState::default();
        treasury.initialize(254, 1704067200);

        assert_eq!(treasury.avg_trade_trade_size(), 0);

        treasury.total_volume = 10_000_000_000;
        treasury.total_trades = 5;

        assert_eq!(treasury.avg_trade_trade_size(), 2_000_000_000);
    }
}
