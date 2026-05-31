# GlobX Protocol

GlobX is an on-chain asset management and swap protocol built on Solana using the Anchor framework. The program implements a segregated three-vault custody model, governance-controlled risk parameters, and routed token swaps executed through Jupiter via cross-program invocation.

Program ID: `MYCYuW3qGtkaG9pFq1WKfgWr69pWpGf846erKHCq4dz`

## Overview

The protocol is designed around two principles: custody segregation and governed execution. User funds never move through a single hot account. Instead they flow through a sequence of purpose-specific vaults, and every parameter that affects risk is owned by a governance authority rather than hardcoded or held by an individual key.

### Three-vault custody architecture

Funds move through three distinct program-derived accounts, each with a narrow responsibility:

```
User  ->  Deposit Vault  ->  Main Vault  ->  Withdrawal Vault  ->  User
```

- Deposit Vault receives inbound user funds.
- Main Vault holds active protocol liquidity and is the only vault permitted to execute swaps.
- Withdrawal Vault stages outbound funds before release to the user.

This segregation limits the blast radius of any single fault and creates clear, auditable transfer boundaries between custody stages.

### Governance

A governance authority, expected to be a multisig, owns the protocol configuration. Governance controls the token whitelist, risk parameters, and the proposal lifecycle. The authority is set once at initialization and cannot be the default public key.

### Swap execution

Swaps are executed from the Main Vault and routed through Jupiter using cross-program invocation. Routing data is validated against protocol invariants before any transfer is performed.

## Repository structure

```
programs/globx/src/
  lib.rs            Program entrypoint and instruction declarations
  constants.rs      Protocol constants and seeds
  errors.rs         Custom error codes
  events.rs         Emitted events for indexing and audit
  instructions/     Instruction handlers
    initialize.rs       Protocol and vault initialization
    governance.rs       Governance actions and proposals
    vault_governance.rs Vault-level governance
    execute_swap.rs     Jupiter-routed swap execution
    vault_transfers/    Inter-vault and user transfers
  states/           Account state definitions (vault, config, treasury, proposal)
  types/            Shared types and governance action types
  cpi/              Cross-program invocation adapters (Jupiter)
  utils/            Invariant checks and helpers
migrations/         Deployment scripts
tests/              Integration tests (ts-mocha)
```

## Prerequisites

- Rust and the Solana toolchain
- Anchor CLI version 0.32.1
- Node.js version 18 or later
- Yarn (configured as the Anchor package manager)

## Setup

Install JavaScript dependencies:

```bash
yarn install
```

Build the program:

```bash
anchor build
```

## Testing

Integration tests run against a local validator. A short timelock feature is provided so that timelocked governance flows can be exercised within test runtimes.

```bash
anchor test
```

The configured test command enables the `short-timelock` feature, which reduces the governance timelock to one second for integration testing only. This feature must never be enabled in production builds.

## Deployment

Configure the target cluster and wallet in `Anchor.toml`, then deploy:

```bash
anchor deploy
```

After deployment, call `initialize` once to create the Vault, Config, Treasury, and ProposalCounter accounts and to set the governance authority. Initialize a vault token account for each supported mint, then add tradeable tokens to the whitelist through governance.

## Security model

- Custody is segregated across three vaults with explicit transfer boundaries.
- All risk parameters are owned by the governance authority and adjustable only through the proposal lifecycle.
- Swap routing is validated against protocol invariants prior to execution.
- The governance authority cannot be set to the default public key.
- Test-only features such as `short-timelock` are excluded from production builds.

## License

ISC
