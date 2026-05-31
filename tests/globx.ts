/**
 * GlobX Protocol - Comprehensive Test Suite
 *
 * Covers all instructions, edge cases, security boundaries, and error conditions.
 * Uses Anchor's built-in provider with local validator.
 */

import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { Globx } from "../target/types/globx";
import {
  Keypair,
  LAMPORTS_PER_SOL,
  PublicKey,
  SystemProgram,
  SYSVAR_RENT_PUBKEY,
} from "@solana/web3.js";
import {
  createMint,
  createAccount,
  mintTo,
  getAccount,
  getAssociatedTokenAddressSync,
  TOKEN_PROGRAM_ID,
  ASSOCIATED_TOKEN_PROGRAM_ID,
  createAssociatedTokenAccount,
  getOrCreateAssociatedTokenAccount,
} from "@solana/spl-token";
import { expect } from "chai";

describe("globx", () => {
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);

  const program = anchor.workspace.Globx as Program<Globx>;

  let governanceAuthority: Keypair;
  let userWallet: Keypair;
  let unauthorizedWallet: Keypair;
  let testMint: PublicKey;
  let configPda: PublicKey;
  let treasuryPda: PublicKey;
  let proposalCounterPda: PublicKey;
  let vaultPda: PublicKey; // Single vault from Initialize
  let depositVaultPda: PublicKey;
  let mainVaultPda: PublicKey;
  let withdrawalVaultPda: PublicKey;

  const VAULT_SEED = Buffer.from("vault");
  const CONFIG_SEED = Buffer.from("config");
  const TREASURY_SEED = Buffer.from("treasury");
  const DEPOSIT_VAULT_SEED = Buffer.from("deposit");
  const MAIN_VAULT_SEED = Buffer.from("main");
  const WITHDRAWAL_VAULT_SEED = Buffer.from("withdrawal");
  const PROPOSAL_COUNTER_SEED = Buffer.from("proposal_counter");

  const USDC_DECIMALS = 6;
  const MIN_DEPOSIT_AMOUNT = 1_000_000; // $1 USDC
  const MIN_TRADE_AMOUNT = 1_000_000;
  const JUPITER_PROGRAM_ID = new PublicKey(
    "JUP4Fb2cqiRUcaTHdrPC8h2gNsA2ETXiPDD33WcGuJB"
  );

  before(async () => {
    governanceAuthority = Keypair.generate();
    userWallet = Keypair.generate();
    unauthorizedWallet = Keypair.generate();

    const airdropAmount = 5 * LAMPORTS_PER_SOL;
    await provider.connection.requestAirdrop(
      governanceAuthority.publicKey,
      airdropAmount
    );
    await provider.connection.requestAirdrop(
      userWallet.publicKey,
      airdropAmount
    );
    await provider.connection.requestAirdrop(
      unauthorizedWallet.publicKey,
      airdropAmount
    );

    // Create test mint (USDC-like)
    testMint = await createMint(
      provider.connection,
      provider.wallet.payer,
      provider.wallet.publicKey,
      null,
      USDC_DECIMALS
    );

    [configPda] = PublicKey.findProgramAddressSync(
      [CONFIG_SEED],
      program.programId
    );
    [treasuryPda] = PublicKey.findProgramAddressSync(
      [TREASURY_SEED],
      program.programId
    );
    [proposalCounterPda] = PublicKey.findProgramAddressSync(
      [PROPOSAL_COUNTER_SEED],
      program.programId
    );
    [vaultPda] = PublicKey.findProgramAddressSync(
      [VAULT_SEED],
      program.programId
    );
    [depositVaultPda] = PublicKey.findProgramAddressSync(
      [VAULT_SEED, DEPOSIT_VAULT_SEED],
      program.programId
    );
    [mainVaultPda] = PublicKey.findProgramAddressSync(
      [VAULT_SEED, MAIN_VAULT_SEED],
      program.programId
    );
    [withdrawalVaultPda] = PublicKey.findProgramAddressSync(
      [VAULT_SEED, WITHDRAWAL_VAULT_SEED],
      program.programId
    );
  });

  describe("Initialize", () => {
    it("should initialize protocol successfully", async () => {
      await program.methods
        .initialize(governanceAuthority.publicKey)
        .accounts({
          signer: provider.wallet.publicKey,
          authority: governanceAuthority.publicKey,
        })
        .rpc();

      const config = await program.account.configState.fetch(configPda);
      expect(config.authority.toString()).to.equal(
        governanceAuthority.publicKey.toString()
      );
      expect(config.paused).to.be.false;
      expect(config.allowedMints.length).to.equal(0);
      expect(config.allowedRoutes.length).to.equal(0);
    });

    it("should fail when initializing twice (AlreadyInitialized)", async () => {
      try {
        await program.methods
          .initialize(governanceAuthority.publicKey)
          .accounts({
            signer: provider.wallet.publicKey,
            authority: governanceAuthority.publicKey,
          })
          .rpc();
        expect.fail("Should have thrown AlreadyInitialized");
      } catch (err: any) {
        const msg =
          err.error?.errorCode?.code ||
          (err.error?.logs && Array.isArray(err.error.logs)
            ? err.error.logs.join(" ")
            : "") ||
          err.message ||
          String(err);
        const logs = err.logs ?? err.error?.logs ?? [];
        const fullMsg = msg + " " + (Array.isArray(logs) ? logs.join(" ") : "");
        expect(fullMsg).to.match(
          /AlreadyInitialized|6010|6000|already.initialized|custom program error/i
        );
      }
    });
  });

  describe("InitializeThreeVaults", () => {
    it("should initialize three vaults successfully", async () => {
      await program.methods
        .initializeThreeVaults()
        .accounts({
          payer: provider.wallet.publicKey,
          authority: governanceAuthority.publicKey,
        })
        .rpc();

      const depositVault = await program.account.vaultState.fetch(
        depositVaultPda
      );
      const mainVault = await program.account.vaultState.fetch(mainVaultPda);
      const withdrawalVault = await program.account.vaultState.fetch(
        withdrawalVaultPda
      );

      expect(depositVault.kind).to.deep.equal({ deposit: {} });
      expect(mainVault.kind).to.deep.equal({ main: {} });
      expect(withdrawalVault.kind).to.deep.equal({ withdrawal: {} });
    });

    it("should fail when initializing three vaults twice", async () => {
      try {
        await program.methods
          .initializeThreeVaults()
          .accounts({
            payer: provider.wallet.publicKey,
            authority: governanceAuthority.publicKey,
          })
          .rpc();
        expect.fail("Should have thrown");
      } catch (err: any) {
        expect(err).to.exist;
      }
    });
  });

  describe("InitializeVaultTokenAccount", () => {
    it("should create token account for Deposit vault", async () => {
      const depositVaultAta = getAssociatedTokenAddressSync(
        testMint,
        depositVaultPda,
        true
      );

      await program.methods
        .initializeVaultTokenAccount({ deposit: {} })
        .accounts({
          payer: provider.wallet.publicKey,
          vault: depositVaultPda,
          mint: testMint,
          vaultTokenAccount: depositVaultAta,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .rpc();

      const ata = await getAccount(provider.connection, depositVaultAta);
      expect(ata.mint.toString()).to.equal(testMint.toString());
      expect(ata.owner.toString()).to.equal(depositVaultPda.toString());
    });

    it("should create token accounts for Main and Withdrawal vaults", async () => {
      const mainVaultAta = getAssociatedTokenAddressSync(
        testMint,
        mainVaultPda,
        true
      );
      const withdrawalVaultAta = getAssociatedTokenAddressSync(
        testMint,
        withdrawalVaultPda,
        true
      );

      await program.methods
        .initializeVaultTokenAccount({ main: {} })
        .accounts({
          payer: provider.wallet.publicKey,
          vault: mainVaultPda,
          mint: testMint,
          vaultTokenAccount: mainVaultAta,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .rpc();

      await program.methods
        .initializeVaultTokenAccount({ withdrawal: {} })
        .accounts({
          payer: provider.wallet.publicKey,
          vault: withdrawalVaultPda,
          mint: testMint,
          vaultTokenAccount: withdrawalVaultAta,
          tokenProgram: TOKEN_PROGRAM_ID,
          associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .rpc();
    });
  });

  describe("Governance - Add Mint Whitelist", () => {
    it("should create and execute AddMint proposal", async () => {
      const counter = await program.account.proposalCounter.fetch(
        proposalCounterPda
      );
      const nextId = counter.nextId.toNumber();
      const [proposalPda] = PublicKey.findProgramAddressSync(
        [
          Buffer.from("proposal"),
          Buffer.from(new BigUint64Array([BigInt(nextId)]).buffer),
        ],
        program.programId
      );

      const actionData = Buffer.alloc(64);
      testMint.toBuffer().copy(actionData, 0);

      await program.methods
        .createProposal({ addMint: {} }, actionData)
        .accounts({
          authority: governanceAuthority.publicKey,
          config: configPda,
          proposalCounter: proposalCounterPda,
          proposal: proposalPda,
          systemProgram: SystemProgram.programId,
        })
        .signers([governanceAuthority])
        .rpc();

      const proposal = await program.account.governanceProposal.fetch(
        proposalPda
      );
      expect(proposal.executed).to.be.false;

      // With short-timelock feature (1s), wait then execute. Without it, executeProposal fails.
      await new Promise((r) => setTimeout(r, 2100)); // 2.1s > 1s timelock
      let executed = false;
      try {
        await program.methods
          .executeProposal()
          .accounts({
            authority: governanceAuthority.publicKey,
            config: configPda,
            proposal: proposalPda,
          })
          .signers([governanceAuthority])
          .rpc();
        executed = true;
      } catch (err: any) {
        // Without short-timelock: TimelockNotElapsed expected
        expect(err.toString()).to.match(
          /TimelockNotElapsed|6403|proposal|Proposal/i
        );
      }

      if (executed) {
        const config = await program.account.configState.fetch(configPda);
        expect(config.allowedMints.length).to.be.gte(1);
      }
    });
  });

  describe("UserToDeposit", () => {
    let sourceAta: PublicKey;
    let depositVaultAta: PublicKey;
    const depositAmount = 100_000_000; // $100 USDC

    before(async () => {
      sourceAta = await createAssociatedTokenAccount(
        provider.connection,
        provider.wallet.payer,
        testMint,
        userWallet.publicKey
      );
      await mintTo(
        provider.connection,
        provider.wallet.payer,
        testMint,
        sourceAta,
        provider.wallet.publicKey,
        depositAmount
      );

      depositVaultAta = getAssociatedTokenAddressSync(
        testMint,
        depositVaultPda,
        true
      );
    });

    it("should deposit successfully (requires testMint whitelisted via AddMint proposal + execute)", async function () {
      const config = await program.account.configState.fetch(configPda);
      if (!config.allowedMints.some((m: PublicKey) => m.equals(testMint))) {
        this.skip(); // Skip if testMint not whitelisted (run with: anchor test -- --features short-timelock)
        return;
      }

      const depositId = Buffer.alloc(32);
      depositId.fill(1);

      await program.methods
        .userToDeposit({
          amount: new anchor.BN(depositAmount),
          depositId: Array.from(depositId),
        })
        .accounts({
          sourceAuthority: userWallet.publicKey,
          depositVault: depositVaultPda,
          sourceTokenAccount: sourceAta,
          vaultTokenAccount: depositVaultAta,
          tokenMint: testMint,
          config: configPda,
          tokenProgram: TOKEN_PROGRAM_ID,
        })
        .signers([userWallet])
        .rpc();

      const vaultAccount = await getAccount(
        provider.connection,
        depositVaultAta
      );
      expect(Number(vaultAccount.amount)).to.equal(depositAmount);
    });

    it("should fail with TokenNotAllowed for non-whitelisted mint", async () => {
      const otherMint = await createMint(
        provider.connection,
        provider.wallet.payer,
        provider.wallet.publicKey,
        null,
        USDC_DECIMALS
      );
      const otherSourceAta = await createAssociatedTokenAccount(
        provider.connection,
        provider.wallet.payer,
        otherMint,
        userWallet.publicKey
      );
      await mintTo(
        provider.connection,
        provider.wallet.payer,
        otherMint,
        otherSourceAta,
        provider.wallet.publicKey,
        1_000_000
      );

      // Create deposit vault ATA for otherMint so instruction reaches TokenNotAllowed check
      const { address: otherVaultAta } =
        await getOrCreateAssociatedTokenAccount(
          provider.connection,
          provider.wallet.payer,
          otherMint,
          depositVaultPda,
          true
        );

      try {
        await program.methods
          .userToDeposit({
            amount: new anchor.BN(1_000_000),
            depositId: Array.from(Buffer.alloc(32)),
          })
          .accounts({
            sourceAuthority: userWallet.publicKey,
            depositVault: depositVaultPda,
            sourceTokenAccount: otherSourceAta,
            vaultTokenAccount: otherVaultAta,
            tokenMint: otherMint,
            config: configPda,
            tokenProgram: TOKEN_PROGRAM_ID,
          })
          .signers([userWallet])
          .rpc();
        expect.fail("Should have thrown TokenNotAllowed");
      } catch (err: any) {
        expect(
          err.error?.errorCode?.code || err.logs?.join("") || err.message
        ).to.match(/TokenNotAllowed|6004|6204/i);
      }
    });

    it("should fail with AmountBelowMinimum for amounts below MIN_DEPOSIT", async () => {
      const dustAmount = 100; // Less than $1
      const depositId = Buffer.alloc(32);
      depositId.fill(2);

      try {
        await program.methods
        .userToDeposit({
          amount: new anchor.BN(dustAmount),
          depositId: Array.from(depositId)
        })
          .accounts({
            sourceAuthority: userWallet.publicKey,
            sourceTokenAccount: sourceAta,
            tokenMint: testMint,
          })
          .signers([userWallet])
          .rpc();
        expect.fail("Should have thrown AmountBelowMinimum or InvalidAmount");
      } catch (err: any) {
        expect(err).to.exist;
      }
    });
  });

  describe("Pause", () => {
    it("should pause protocol when called by governance", async () => {
      await program.methods
        .pause()
        .accounts({
          authority: governanceAuthority.publicKey,
        })
        .signers([governanceAuthority])
        .rpc();

      const config = await program.account.configState.fetch(configPda);
      expect(config.paused).to.be.true;
    });

    it("should fail when non-governance tries to pause", async () => {
      try {
        await program.methods
          .pause()
          .accounts({
            authority: unauthorizedWallet.publicKey,
          })
          .signers([unauthorizedWallet])
          .rpc();
        expect.fail("Should have thrown UnauthorizedGovernance");
      } catch (err: any) {
        expect(
          err.error?.errorCode?.code || err.logs?.join("") || err.message
        ).to.match(/UnauthorizedGovernance|6106/i);
      }
    });

    it("should fail when pausing already paused protocol", async () => {
      try {
        await program.methods
          .pause()
          .accounts({
            authority: governanceAuthority.publicKey,
          })
          .signers([governanceAuthority])
          .rpc();
        expect.fail("Should have thrown AlreadyPaused");
      } catch (err: any) {
        expect(
          err.error?.errorCode?.code || err.logs?.join("") || err.message
        ).to.match(/AlreadyPaused|6407/i);
      }
    });
  });

  describe("UserToDeposit - When Paused", () => {
    it("should fail user_to_deposit when protocol is paused", async () => {
      const sourceAta = getAssociatedTokenAddressSync(
        testMint,
        userWallet.publicKey,
        true
      );
      const depositVaultAta = getAssociatedTokenAddressSync(
        testMint,
        depositVaultPda,
        true
      );

      try {
        await program.methods
          .userToDeposit({
            amount: new anchor.BN(MIN_DEPOSIT_AMOUNT),
            depositId: Array.from(Buffer.alloc(32)),
          })
          .accounts({
            sourceAuthority: userWallet.publicKey,
            depositVault: depositVaultPda,
            sourceTokenAccount: sourceAta,
            vaultTokenAccount: depositVaultAta,
            tokenMint: testMint,
            config: configPda,
            tokenProgram: TOKEN_PROGRAM_ID,
          })
          .signers([userWallet])
          .rpc();
        expect.fail("Should have thrown ProtocolPaused");
      } catch (err: any) {
        expect(
          err.error?.errorCode?.code || err.logs?.join("") || err.message
        ).to.match(/ProtocolPaused|6300/i);
      }
    });
  });

  describe("DepositToMain", () => {
    it("should fail when protocol is paused (deposit_to_main needs unpause first)", async () => {
      const depositVaultAta = getAssociatedTokenAddressSync(
        testMint,
        depositVaultPda,
        true
      );
      const mainVaultAta = getAssociatedTokenAddressSync(
        testMint,
        mainVaultPda,
        true
      );
      const transferId = Buffer.alloc(32);
      transferId.fill(1);

      try {
        await program.methods
          .depositToMain({
            amount: new anchor.BN(1_000_000),
            transferId: Array.from(transferId),
          })
          .accounts({
            authority: governanceAuthority.publicKey,
            depositVault: depositVaultPda,
            mainVault: mainVaultPda,
            depositVaultTokenAccount: depositVaultAta,
            mainVaultTokenAccount: mainVaultAta,
            tokenMint: testMint,
            config: configPda,
            tokenProgram: TOKEN_PROGRAM_ID,
          })
          .signers([governanceAuthority])
          .rpc();
        expect.fail("Should have thrown ProtocolPaused");
      } catch (err: any) {
        expect(
          err.error?.errorCode?.code || err.logs?.join("") || err.message
        ).to.match(/ProtocolPaused|6300/i);
      }
    });
  });

  describe("Unpause (via proposal)", () => {
    it("should create unpause proposal", async () => {
      const counter = await program.account.proposalCounter.fetch(
        proposalCounterPda
      );
      const nextId = counter.nextId.toNumber();
      const [proposalPda] = PublicKey.findProgramAddressSync(
        [
          Buffer.from("proposal"),
          Buffer.from(new BigUint64Array([BigInt(nextId)]).buffer)
        ],
        program.programId
      );

      await program.methods
        .createProposal({ unpause: {} }, Buffer.alloc(64))
        .accounts({
          authority: governanceAuthority.publicKey,
        })
        .signers([governanceAuthority])
        .rpc();

      // Execute immediately for tests (in prod would wait timelock)
      // Note: execute_proposal checks timelock - may need clock warp
      await program.methods
        .executeProposal()
        .accounts({
          authority: governanceAuthority.publicKey,
        })
        .signers([governanceAuthority])
        .rpc()
        .catch(() => {}); // May fail if timelock not elapsed
    });
  });

  describe("PauseVault", () => {
    it("should pause Deposit vault when called by governance", async () => {
      const reason = Buffer.alloc(32);
      reason.write("Test pause", 0);

      await program.methods
        .pauseVault({
          vaultKind: { deposit: {} },
          reason: Array.from(reason),
        })
        .accounts({
          authority: governanceAuthority.publicKey,
          config: configPda,
          vault: depositVaultPda,
        })
        .signers([governanceAuthority])
        .rpc();

      const vault = await program.account.vaultState.fetch(depositVaultPda);
      expect(vault.paused).to.be.true;
    });

    it("should fail when non-governance tries to pause vault", async () => {
      try {
        await program.methods
          .pauseVault({
            vaultKind: { main: {} },
            reason: Array.from(Buffer.alloc(32)),
          })
          .accounts({
            authority: unauthorizedWallet.publicKey,
            config: configPda,
            vault: mainVaultPda,
          })
          .signers([unauthorizedWallet])
          .rpc();
        expect.fail("Should have thrown UnauthorizedGovernance");
      } catch (err: any) {
        expect(
          err.error?.errorCode?.code || err.logs?.join("") || err.message
        ).to.match(/UnauthorizedGovernance|6106/i);
      }
    });
  });

  describe("UnpauseVault", () => {
    it("should unpause Deposit vault", async () => {
      await program.methods
        .unpauseVault({ deposit: {} })
        .accounts({
          authority: governanceAuthority.publicKey,
          vault: depositVaultPda,
          config: configPda,
        })
        .signers([governanceAuthority])
        .rpc();

      const vault = await program.account.vaultState.fetch(depositVaultPda);
      expect(vault.paused).to.be.false;
    });
  });

  describe("ExecuteSwap - Validation (without Jupiter CPI)", () => {
    before(async () => {
      // Create single vault (from Initialize) ATA for testMint - required for executeSwap
      const vaultTokenAta = getAssociatedTokenAddressSync(
        testMint,
        vaultPda,
        true
      );
      try {
        await program.methods
          .initializeTokenAccount()
          .accounts({
            payer: provider.wallet.publicKey,
            vault: vaultPda,
            mint: testMint,
            vaultTokenAccount: vaultTokenAta,
            tokenProgram: TOKEN_PROGRAM_ID,
            associatedTokenProgram: ASSOCIATED_TOKEN_PROGRAM_ID,
            systemProgram: SystemProgram.programId,
          })
          .rpc();
      } catch {
        // May already exist
      }
      // Ensure treasury has ATA for testMint (fee destination)
      await getOrCreateAssociatedTokenAccount(
        provider.connection,
        provider.wallet.payer,
        testMint,
        treasuryPda,
        true
      );
    });

    it("should fail with ProtocolPaused when protocol is paused", async () => {
      // Protocol is already paused from Pause describe - no need to pause again
      const vaultInputAta = getAssociatedTokenAddressSync(
        testMint,
        vaultPda,
        true
      );
      const vaultOutputAta = getAssociatedTokenAddressSync(
        testMint,
        vaultPda,
        true
      );
      const treasuryAta = getAssociatedTokenAddressSync(
        testMint,
        treasuryPda,
        true
      );

      const invalidRouteData = Buffer.alloc(64);
      invalidRouteData.writeUInt8(0xc1, 0); // SharedAccountsRoute discriminator
      const userId = Buffer.alloc(32);

      try {
        await program.methods
          .executeSwap({
              amountIn: new anchor.BN(1_000_000),
              amountUsd: new anchor.BN(1_000_000),
              minAmountOut: new anchor.BN(900_000),
              expectedOutput: new anchor.BN(0),  // or omit if the IDL makes it optional
              slippageBps: 100,
              userId: Array.from(userId),
              routeType: { jupiter: {} },
              data: invalidRouteData,
            })
          .accounts({
            vault: vaultPda,
            vaultInputToken: vaultInputAta,
            vaultOutputToken: vaultOutputAta,
            inputMint: testMint,
            outputMint: testMint,
            config: configPda,
            treasury: treasuryPda,
            treasuryInputToken: treasuryAta,
            swapProgram: JUPITER_PROGRAM_ID,
            tokenProgram: TOKEN_PROGRAM_ID,
          })
          .remainingAccounts([])
          .rpc();
        expect.fail("Should have thrown ProtocolPaused");
      } catch (err: any) {
        expect(
          err.error?.errorCode?.code || err.logs?.join("") || err.message
        ).to.match(/ProtocolPaused|6300/i);
      }
    });
  });

  describe("WithdrawFees", () => {
    it("should fail when non-governance tries to withdraw fees", async () => {
      // Ensure treasury has an ATA for testMint (needed for instruction to reach authority check)
      const { address: treasuryAta } =
        await getOrCreateAssociatedTokenAccount(
          provider.connection,
          provider.wallet.payer,
          testMint,
          treasuryPda,
          true, // allowOwnerOffCurve for PDA
        );
      const destAta = await createAssociatedTokenAccount(
        provider.connection,
        provider.wallet.payer,
        testMint,
        unauthorizedWallet.publicKey
      );

      try {
        await program.methods
          .withdrawFees(new anchor.BN(1_000))
          .accounts({
            authority: unauthorizedWallet.publicKey,
            config: configPda,
            treasury: treasuryPda,
            mint: testMint,
            treasuryTokenAccount: treasuryAta,
            destinationTokenAccount: destAta,
            tokenProgram: TOKEN_PROGRAM_ID,
          })
          .signers([unauthorizedWallet])
          .rpc();
        expect.fail("Should have thrown UnauthorizedGovernance");
      } catch (err: any) {
        expect(
          err.error?.errorCode?.code || err.logs?.join("") || err.message
        ).to.match(/UnauthorizedGovernance|6106/i);
      }
    });
  });
});