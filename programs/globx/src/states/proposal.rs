// The GovernanceProposal account implements a timelock mechanism for config
// changes. This ensures all non-emergency changes are publicly visible for
// a minimum period before execution, allowing:
// - Community monitoring of governance actions
// - Detection of malicious proposals
// - Response time for emergency interventions

// TIMELOCK DESIGN:
// - Proposal created -> Execute_after = now + timelock_duration
// - Execution only possible after execute_after timestamp
// - Emergency pause has NO timelock (for security incidents)
// - Unpause, config changes, upgrades all have timelocks

use crate::constants::PROPOSAL_SPACE;
use crate::constants::{CONFIG_TIMELOCK_SECONDS, PROPOSAL_SEED, UPGRADE_TIMELOCK_SECONDS};
use crate::errors::*;
use crate::types::GovernanceActionType;
use anchor_lang::prelude::*;
/// Governance Proposal - Time locked governance proposal
///
/// Each proposal represents a pending change that must wait for its
/// timelock to elapse before execution. This provides transparency and
/// and resposne time for all governance actions.
///
/// LifeCycle :
/// 1) A governance action is created by a governance multisig
/// 2) Event is emitted and it waitsfor timelock period
/// 3) Executed by governance multisig (or anyone after timelock) after timelock period
/// 4) Cannot b e executed twice or after expiry

#[account]
pub struct GovernanceProposal {
    /// Unique identifier for this proposal
    pub proposal_id: u64,

    /// Type of governance action
    pub action_type: GovernanceActionType,

    /// Serialized action data (varies by action type)
    /// Format depends on action_type:
    pub action_data: [u8; 64],

    // Length of the action data
    pub data_len: u8,

    /// Who created the proposal
    pub proposer: Pubkey,

    /// When the proposal was created
    pub created_at: i64,

    /// When the proposal can be executed
    pub execute_after: i64,

    /// When the proposal expires
    pub expires_at: i64,

    /// Whether the proposal has been executed
    pub executed: bool,

    /// Whether the proposal has been cancelled
    pub cancelled: bool,

    /// Bump seed for PDA derivation
    pub bump: u8,
}

impl GovernanceProposal {
    /// size in bytes for rent calculation
    pub const SIZE: usize = PROPOSAL_SPACE;

    /// Proposal expiry duration after execution window (7 days in seconds = 604,000)
    pub const EXPIRY_DURATION: i64 = 604_800;

    /// Create proposal seeds
    pub fn seeds(proposal_id: u64) -> [Vec<u8>; 2] {
        [PROPOSAL_SEED.to_vec(), proposal_id.to_le_bytes().to_vec()]
    }

    /// Derive the proposal PDA address
    pub fn derive_address(proposal_id: u64, program_id: &Pubkey) -> (Pubkey, u8) {
        Pubkey::find_program_address(&[PROPOSAL_SEED, &proposal_id.to_le_bytes()], program_id)
    }

    /// Initialize a new proposal
    ///
    /// # Arguments
    /// * `proposal_id` - Unique proposal identifier
    /// * `action_type` - Type of governance action
    /// * `action_data` - Serialized action parameters
    /// * `proposer` - Who created this proposal
    /// * `current_timestamp` - Current Unix timestamp
    /// * `bump` - PDA bump seed
    pub fn initialize(
        &mut self,
        proposal_id: u64,
        action_type: GovernanceActionType,
        action_data: &[u8],
        proposer: Pubkey,
        current_timestamp: i64,
        bump: u8,
    ) -> Result<()> {
        require!(action_data.len() <= 64, GlobxError::InvalidGovernanceAction);

        // Determine timelock based on action type
        let timelock = Self::get_timelock_for_action(&action_type);

        self.proposal_id = proposal_id;
        self.action_type = action_type;

        // Copy action data
        let mut data = [0u8; 64];
        data[..action_data.len()].copy_from_slice(action_data);
        self.action_data = data;
        self.data_len = action_data.len() as u8;

        self.proposer = proposer;
        self.created_at = current_timestamp;
        self.execute_after = current_timestamp + timelock;
        self.expires_at = self.execute_after + Self::EXPIRY_DURATION;
        self.executed = false;
        self.cancelled = false;
        self.bump = bump;

        Ok(())
    }

    /// Get the timelock duration for a given action type
    fn get_timelock_for_action(action_type: &GovernanceActionType) -> i64 {
        match action_type {
            // Emergency pause has no timelock
            GovernanceActionType::Pause => 0,

            // Program upgrade requires longer timelock
            GovernanceActionType::UpgradeProgram => UPGRADE_TIMELOCK_SECONDS,

            // All other config related changes use standard timelock
            _ => CONFIG_TIMELOCK_SECONDS,
        }
    }

    /// Check if proposal can be executed
    ///
    /// # Arguments
    /// * `current_timestamp` - Current Unix timestamp
    pub fn can_execute(&self, current_timestamp: i64) -> Result<()> {
        // Check if the proposal has been executed
        require!(!self.executed, GlobxError::ProposalAlreadyExecuted);

        // Check if the proposal has been cancelled
        require!(!self.cancelled, GlobxError::ProposalCancelled);

        // This must be past timelock
        require!(
            current_timestamp >= self.execute_after,
            GlobxError::TimelockNotElapsed
        );

        require!(
            current_timestamp <= self.expires_at,
            GlobxError::ProposalExpired
        );

        Ok(())
    }

    /// Mark proposal as executed
    pub fn mark_executed(&mut self, _timestamp: i64) -> Result<()> {
        require!(!self.executed, GlobxError::ProposalAlreadyExecuted);
        require!(!self.cancelled, GlobxError::ProposalCancelled);
        self.executed = true;
        Ok(())
    }

    /// Cancel the proposal
    pub fn cancel(&mut self) -> Result<()> {
        require!(!self.executed, GlobxError::ProposalAlreadyExecuted);
        require!(!self.cancelled, GlobxError::ProposalCancelled);
        self.cancelled = true;
        Ok(())
    }

    /// Get the remaining time untill execution is allowed
    pub fn time_until_executable(&self, current_timestamp: i64) -> i64 {
        (self.execute_after - current_timestamp).max(0)
    }

    /// Check if proposal is already expired
    pub fn is_expired(&self, current_timestamp: i64) -> bool {
        current_timestamp > self.expires_at
    }

    // ACTION DATA HELPERS

    // Extract u64 value from action_data
    pub fn get_u64_value(&self) -> Result<u64> {
        require!(self.data_len >= 8, GlobxError::InvalidGovernanceAction);
        Ok(u64::from_le_bytes(
            self.action_data[..8].try_into().unwrap(),
        ))
    }

    /// Extract u16 value from action_data
    pub fn get_u16_value(&self) -> Result<u16> {
        require!(self.data_len >= 2, GlobxError::InvalidGovernanceAction);
        Ok(u16::from_le_bytes(
            self.action_data[..2].try_into().unwrap(),
        ))
    }

    /// Extract Pubkey from action_data
    pub fn get_pubkey_value(&self) -> Result<Pubkey> {
        require!(self.data_len >= 32, GlobxError::InvalidGovernanceAction);
        Ok(Pubkey::new_from_array(
            self.action_data[..32].try_into().unwrap(),
        ))
    }

    /// Create action data for u64 value
    pub fn encode_u64(value: u64) -> Vec<u8> {
        value.to_le_bytes().to_vec()
    }

    /// Create action data for u16 Pubkey
    pub fn encode_u16(key: u16) -> Vec<u8> {
        key.to_le_bytes().to_vec()
    }

    /// Create action data for Pubkey
    pub fn encode_pubkey(key: &Pubkey) -> Vec<u8> {
        key.to_bytes().to_vec()
    }
}

// Proposal Counter

#[account]
#[derive(Default)]
pub struct ProposalCounter {
    /// Next proposal ID to use
    pub next_id: u64,
    /// Bump seed
    pub bump: u8,
}

impl ProposalCounter {
    pub const SIZE: usize = 8 + 8 + 1 + 7; // dicriminator + id + bump + padding = 24

    pub const SEED: &'static [u8] = b"proposal_counter";

    pub fn derive_address(program_id: &Pubkey) -> (Pubkey, u8) {
        Pubkey::find_program_address(&[Self::SEED], program_id)
    }

    pub fn initialize(&mut self, bump: u8) {
        self.next_id = 1;
        self.bump = bump;
    }

    /// Get and increment the proposal ID
    pub fn get_next_id(&mut self) -> Result<u64> {
        let id = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or(GlobxError::ArithmeticOverflow)?;
        Ok(id)
    }
}

// UNIT TESTS

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn test_proposal_initialization() {
        let mut proposal = GovernanceProposal {
            proposal_id: 0,
            action_type: GovernanceActionType::UpdateMaxTrade,
            action_data: [0u8; 64],
            proposer: Pubkey::default(),
            created_at: 0,
            execute_after: 0,
            expires_at: 0,
            cancelled: false,
            bump: 0,
            data_len: 0,
            executed: false,
        };

        let proposer = Pubkey::new_unique();
        let timestamp = 1704067200i64;
        let new_max = 20_000_000_000u64;

        proposal
            .initialize(
                1,
                GovernanceActionType::UpdateMaxTrade,
                &GovernanceProposal::encode_u64(new_max),
                proposer,
                timestamp,
                254,
            )
            .unwrap();

        assert_eq!(proposal.proposal_id, 1);
        assert_eq!(proposal.proposer, proposer);
        assert_eq!(proposal.created_at, timestamp);
        assert_eq!(proposal.execute_after, timestamp + CONFIG_TIMELOCK_SECONDS);
        assert!(!proposal.executed);
        assert!(!proposal.cancelled);
    }

    #[test]
    fn test_proposal_execution_timing() {
        let mut proposal = GovernanceProposal {
            proposal_id: 1,
            action_type: GovernanceActionType::UpdateMaxTrade,
            action_data: [0u8; 64],
            data_len: 8,
            proposer: Pubkey::new_unique(),
            created_at: 1704067200,
            execute_after: 1704067200 + CONFIG_TIMELOCK_SECONDS,
            expires_at: 1704067200 + CONFIG_TIMELOCK_SECONDS + 604_800,
            executed: false,
            cancelled: false,
            bump: 254,
        };

        let before_timelock = 1704067200 + 1000;
        let after_timelock = 1704067200 + CONFIG_TIMELOCK_SECONDS + 1000;
        let after_expiry = 1704067200 + CONFIG_TIMELOCK_SECONDS + 604_800 + 1000;

        // Should fail before timelock
        assert!(proposal.can_execute(before_timelock).is_err());

        // Should succeed after timelock
        assert!(proposal.can_execute(after_timelock).is_ok());

        // Should fail after expiry
        assert!(proposal.can_execute(after_expiry).is_err());

        // Should fail after execution
        proposal.mark_executed(after_timelock).unwrap();
        assert!(proposal.can_execute(after_timelock).is_err());
    }

    #[test]
    fn test_pause_has_no_timelock() {
        let mut proposal = GovernanceProposal {
            proposal_id: 0,
            action_type: GovernanceActionType::Pause,
            action_data: [0u8; 64],
            data_len: 0,
            proposer: Pubkey::default(),
            created_at: 0,
            execute_after: 0,
            expires_at: 0,
            executed: false,
            cancelled: false,
            bump: 0,
        };

        let timestamp = 1704067200i64;
        proposal
            .initialize(
                1,
                GovernanceActionType::Pause,
                &[],
                Pubkey::new_unique(),
                timestamp,
                254,
            )
            .unwrap();

        // Pause should be executable immediately
        assert_eq!(proposal.execute_after, timestamp);
        assert!(proposal.can_execute(timestamp).is_ok());
    }

    #[test]
    fn test_action_data_encoding() {
        // Test u64 encoding
        let value = 12345678901234u64;
        let encoded = GovernanceProposal::encode_u64(value);
        assert_eq!(encoded.len(), 8);
        assert_eq!(u64::from_le_bytes(encoded.try_into().unwrap()), value);

        // Test pubkey encoding
        let key = Pubkey::new_unique();
        let encoded = GovernanceProposal::encode_pubkey(&key);
        assert_eq!(encoded.len(), 32);
        assert_eq!(Pubkey::new_from_array(encoded.try_into().unwrap()), key);
    }

    #[test]
    fn test_proposal_counter() {
        let mut counter = ProposalCounter::default();
        counter.initialize(255);

        assert_eq!(counter.next_id, 1);

        let id1 = counter.get_next_id().unwrap();
        assert_eq!(id1, 1);
        assert_eq!(counter.next_id, 2);

        let id2 = counter.get_next_id().unwrap();
        assert_eq!(id2, 2);
        assert_eq!(counter.next_id, 3);
    }
}
