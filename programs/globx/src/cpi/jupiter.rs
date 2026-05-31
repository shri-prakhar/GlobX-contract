//
// This module provides the Cross-Program Invocation (CPI) interface for
// interacting with Jupiter Aggregator V6 on Solana mainnet.
//
// CPI APPROACH (PASS-THROUGH):
// Jupiter's Swap API returns the complete instruction with accounts in the
// correct order. The backend MUST pass these through without modification.
// Do NOT construct accounts manually - route layouts vary by DEX/path.
//
// BACKEND FLOW:
// 1. GET /quote with inputMint, outputMint, amount
// 2. POST /swap with quote, userPublicKey = vault PDA
// 3. Extract swap instruction from returned transaction
// 4. Pass instruction.data and instruction.accounts (as remaining_accounts)
//
// PROGRAM ADDRESSES:
// - Mainnet: JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4
// - Devnet: JUP4Fb2cqiRUcaTHdrPC8h2gNsA2ETXiPDD33WcGuJB
//
// REFERENCES:
// - Jupiter Docs: https://station.jup.ag/docs
// - Jupiter Swap API: https://station.jup.ag/api-reference/swap
// - jupiter-cpi: https://github.com/jup-ag/jupiter-cpi
//

use crate::{constants::JUPITER_PROGRAM_ID, errors::GlobxError};
use anchor_lang::prelude::{instruction::Instruction, program::invoke_signed, *};

/// Jupiter V6 instruction discriminators (first 8 bytes of instruction data)
/// Derived from Anchor discriminator hash of "global:instruction_name"
pub mod discriminators {
    /// route instruction: Hash of "global:route"
    pub const ROUTE: [u8; 8] = [0xe5, 0x17, 0xcb, 0x97, 0x7a, 0xe3, 0xad, 0x2a];

    /// shared_accounts_route: Hash of "global:shared_accounts_route"
    pub const SHARED_ACCOUNTS_ROUTE: [u8; 8] = [0xc1, 0x20, 0x9b, 0x33, 0x41, 0xd6, 0x9c, 0x81];

    /// shared_accounts_exact_out_route: Hash of "global:shared_accounts_exact_out_route"
    pub const SHARED_ACCOUNTS_EXACT_OUT: [u8; 8] = [0xb0, 0xd1, 0x69, 0xa8, 0x9a, 0x7d, 0x3c, 0x11];
}

#[derive(AnchorDeserialize, AnchorSerialize, Clone, Debug)]
pub struct JupiterRouteInfo {
    pub instruction_data: Vec<u8>,
    pub route_type: JupiterRouteType,
    pub num_hops: u8,
}

#[derive(AnchorDeserialize, AnchorSerialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum JupiterRouteType {
    Route,
    SharedAccountsRoute,
    SharedAccountsExactOutRoute,
}

/// Executes a swap through Jupiter V6 aggregator using pass-through approach.
///
/// # Architecture
///
/// Jupiter V6 routes vary by path (Orca, Raydium, etc.). Each route requires
/// different accounts in a specific order. The Swap API returns the complete
/// instruction. We pass it through without reconstruction.
///
/// # Arguments
/// * `jupiter_program` - Jupiter V6 program account
/// * `route_info` - Instruction data from Jupiter Swap API
/// * `signer_seeds` - PDA signer seeds for vault (vault signs the transfer)
/// * `remaining_accounts` - ALL accounts in Jupiter's expected order (from API)
///
/// # Returns
/// * `Ok(())` on successful swap
/// * `Err(GlobxError)` on failure
///
/// # Example
///nore
/// jupiter::execute_jupiter_swap(
///     &ctx.accounts.swap_program,
///     &route_info,
///     &signer_seeds,
///     &ctx.remaining_accounts,
/// )?;

pub fn execute_jupiter_swap(
    jupiter_program: &AccountInfo<'_>,
    route_info: &JupiterRouteInfo,
    signer_seeds: &[&[&[u8]]],
    remaining_accounts: &[AccountInfo<'_>],
) -> Result<()> {
    msg!("Jupiter CPI: Executing swap");
    msg!(" Route type: {:?}", route_info.route_type);
    msg!(" Num hops: {}", route_info.num_hops);

    require!(
        jupiter_program.key() == JUPITER_PROGRAM_ID,
        GlobxError::InvalidJupiterProgram,
    );

    require!(
        route_info.instruction_data.len() >= 8,
        GlobxError::InvalidRouteData
    );

    let account_metas: Vec<AccountMeta> = remaining_accounts
        .iter()
        .map(|acc| {
            if acc.is_writable {
                AccountMeta::new(acc.key(), acc.is_signer)
            } else {
                AccountMeta::new_readonly(acc.key(), acc.is_signer)
            }
        })
        .collect();

    let instruction = Instruction {
        program_id: jupiter_program.key(),
        accounts: account_metas,
        data: route_info.instruction_data.clone(),
    };

    let account_infos: Vec<AccountInfo<'_>> = remaining_accounts.iter().cloned().collect();
    msg!(
        "Jupiter CPI: Invoking with {} accounts",
        account_infos.len()
    );
    invoke_signed(&instruction, &account_infos, signer_seeds).map_err(|e| {
        msg!("Jupiter CPI: Swap failed with error: {:?}", e);
        GlobxError::JupiterSwapFailed
    })?;
    msg!("Jupiter CPI: Swap completed successfully");
    Ok(())
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug)]
pub struct JupiterQuote {
    /// Input amount in native decimals
    pub in_amount: u64,
    /// Expected output amount in native decimals
    pub out_amount: u64,
    /// Minimum output after slippage
    pub other_amount_threshold: u64,
    /// Price impact in basis points
    pub price_impact_pct: u16,
    /// Route plan summary
    pub route_plan: Vec<RoutePlanStep>,
}

/// Single step in the route plan
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug)]
pub struct RoutePlanStep {
    /// DEX used for this step
    pub swap_info: SwapInfo,
    /// Percentage of input going through this step (in bps)
    pub percent: u16,
}
/// DEX swap information
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug)]
pub struct SwapInfo {
    /// AMM label (e.g., "Orca", "Raydium")
    pub amm_key: Pubkey,
    /// Input mint for this step
    pub input_mint: Pubkey,
    /// Output mint for this step
    pub output_mint: Pubkey,
    /// Input amount for this step
    pub in_amount: u64,
    /// Output amount for this step
    pub out_amount: u64,
    /// Fee amount for this step
    pub fee_amount: u64,
    /// Fee mint
    pub fee_mint: Pubkey,
}

/// Validates Jupiter route data before execution.
///
/// # Checks
/// - Instruction data has minimum length (8-byte discriminator)
/// - Discriminator matches a known Jupiter instruction
pub fn validate_jupiter_route(route_info: &JupiterRouteInfo) -> Result<()> {
    require!(
    route_info.instruction_data.len() >= 8,
    GlobxError::InvalidRouteData
    );
    let discriminator: [u8; 8] = route_info.instruction_data[0..8]
    .try_into()
    .map_err(|_| GlobxError::InvalidRouteData)?;
    let is_valid_discriminator =
    discriminator == discriminators::ROUTE
    || discriminator == discriminators::SHARED_ACCOUNTS_ROUTE
    || discriminator == discriminators::SHARED_ACCOUNTS_EXACT_OUT;
    require!(is_valid_discriminator, GlobxError::InvalidJupiterDiscriminator);
    msg!("Jupiter route validated: {:?}", route_info.route_type);
    Ok(())
    }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_discriminator_length() {
        assert_eq!(discriminators::ROUTE.len(), 8);
        assert_eq!(discriminators::SHARED_ACCOUNTS_ROUTE.len(), 8);
        assert_eq!(discriminators::SHARED_ACCOUNTS_EXACT_OUT.len(), 8);
    }
    #[test]
    fn test_route_types() {
        let route = JupiterRouteType::Route;
        let shared = JupiterRouteType::SharedAccountsRoute;
        let exact_out = JupiterRouteType::SharedAccountsExactOutRoute;
        assert_ne!(route, shared);
        assert_ne!(shared, exact_out);
    }
    #[test]
    fn test_route_info_serialization() {
        let route_info = JupiterRouteInfo {
            instruction_data: vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
            route_type: JupiterRouteType::SharedAccountsRoute,
            num_hops: 2,
        };
        let serialized = route_info.try_to_vec().unwrap();
        let deserialized: JupiterRouteInfo =
            AnchorDeserialize::deserialize(&mut &serialized[..]).unwrap();
        assert_eq!(deserialized.instruction_data.len(), 10);
        assert_eq!(
            deserialized.route_type,
            JupiterRouteType::SharedAccountsRoute
        );
        assert_eq!(deserialized.num_hops, 2);
    }
    #[test]
    fn test_validate_jupiter_route() {
        let valid_route = JupiterRouteInfo {
            instruction_data: vec![0xc1, 0x20, 0x9b, 0x33, 0x41, 0xd6, 0x9c, 0x81, 0x00],
            route_type: JupiterRouteType::SharedAccountsRoute,
            num_hops: 1,
        };
        assert!(validate_jupiter_route(&valid_route).is_ok());
        let invalid_route = JupiterRouteInfo {
            instruction_data: vec![1, 2, 3],
            route_type: JupiterRouteType::Route,
            num_hops: 1,
        };
        assert!(validate_jupiter_route(&invalid_route).is_err());
    }
}
