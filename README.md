# CEC

**Confidential Exclusion Consensus**

CEC is a blockchain for private, everyday payments. The goal is to make digital cash easy to send, receive, recover, and exchange while keeping personal financial details confidential.

CEC focuses on payments, with a dedicated protocol and no general-purpose virtual machine.

> **On-chain settlement with off-chain private note delivery.**

**Current stage: active development toward testnet.** This repository contains the core network, wallet runtime, private delivery services and recovery mechanisms. Several newer features require explicit development settings. This is not yet a production release for real funds.

## What CEC is building

- **Confidential payments.** The network checks that a payment is valid without publishing the private amounts and recipient details carried by its notes.
- **Private delivery.** Encrypted payment information reaches the recipient separately from the public settlement record, including through services that can hold it while the recipient is offline.
- **Reliable recovery.** Wallets preserve payment history and track uncertain or interrupted operations so they can resume safely.
- **Simple wallets.** The planned wallet applications will bring sending, receiving, recovery, staking, and swaps into an approachable interface.

## How a payment works

A **note** is the private information a wallet needs to recognize and use a payment. CEC separates delivering that information from recording the payment on the blockchain.

1. **The sender prepares a payment.** The wallet creates the private notes and a cryptographic proof that the payment follows the rules.
2. **Validators check it.** CEC's exclusion process prevents conflicting spends from both succeeding and provides verifiable payment receipts.
3. **The recipient gets the private details.** PNDR sends encrypted notes through the separate delivery system. A recipient who is offline can retrieve retained notes later.
4. **The wallet verifies settlement.** CometBFT records the payment in an agreed, signed checkpoint. The recipient's wallet checks both the private note and the authenticated ledger history before treating the received funds as spendable.

**PNDR** stands for **Private Note Delivery and Recovery**. Its implementation includes encrypted delivery, recipient retrieval, retained-history recovery, and explicit tracking of delivery and protection status.

Delivery, settlement, and spendability have separate statuses. An early receipt or a successful network request does not by itself make funds spendable. Recovery also depends on the required retained data and backups; a seed alone is not a complete substitute for wallet history and private delivery data.

Storage providers can still observe which encrypted items are requested, when requests happen, and how much data moves. Private delivery does not hide every form of metadata.

## What is implemented today

The following components are present in the development code. Local tests and experiments establish specific behavior; they do not establish public-network readiness.

| Area | Current implementation |
| --- | --- |
| **Native assets (NAM)** | Admitted assets, confidential per-asset accounting, atomic mixed payments, issuer-managed supply, exact CEC fees and conditional fee funding. Public asset admission remains disabled. |
| **Confidential payments** | Proof-checked payments, change, receipts, signed ledger replay, and spending after verified checkpoint inclusion. |
| **Private delivery and recovery** | Opt-in PNDR components for encrypted notes, mailbox storage and retrieval, recovery protection, and recovery from retained history. |
| **Persistent wallets** | A command-line wallet and encrypted runtime with indexed history, incremental synchronization, restart handling, exact payment retries, and backup/restore tools. |
| **Derived accounts and independent observation** | W03 account derivation, durable catalog and account selection, portable account-view export, and independent observation with encrypted cache and later-spend verification. See the [wallet account guides](docs/wallet-keys/README.md). |
| **Native swaps** | Signed bilateral terms, native settlement and wallet integration with retained uncertainty and recovery state. S04 R15 passed the selected local wallet and original-kit recovery journey; external-chain execution and public activation remain closed. |
| **Viewing keys and selective disclosure** | Selected ordinary Transfer receipts, control proofs, and encrypted fixed snapshots with independent verification. See the [disclosure contract](docs/disclosure/CONTRACT.md). |
| **Nodes and consensus** | Rust node software, validator networking, APIs, durable storage, and CometBFT integration. Current isolated profiles include authenticated DPoS power updates. |
| **Private transport** | Opt-in Tor/SOCKS routing for supported PNDR services, plus optional note-envelope padding and less revealing external error responses. |

Recent efficiency improvements are also merged. They reuse verified tree data, avoid redundant work when retrying an already saved publication, and reuse transaction checks within the same proposed block. These changes reduce repeated work while preserving verification and recovery rules; they are not a published network-throughput guarantee.

Earlier DPoS, viewing-key, native-swap and W03 wallet development histories were integrated into `main`; later topic results retain their own revision scope.
DPoS also reuses resident wallet work, paired snapshots and bounded provider reads
under fresh authority checks. The [S06 development closeout](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/S06-P13/SUMMARY.md)
records its completed isolated financial, recovery and stopped-replay scope.
DPoS includes [S07 terminal evidence, historical collection
and composed H+2 exclusion](docs/dpos-native-exit.md#s07-authenticated-evidence-at-development-scope).
The scoped [S07-H01 continuation](docs/dpos-native-exit.md#s07-h01-terminal-commit-and-halt)
adds terminal commit-and-halt for empty eligibility. Fresh native H4 and four
independent stopped replays pass; original writer and signer reopen remain halted.
The [H01 completion report](https://github.com/echo28303/cec-support/blob/codex/dpos/reports/CEC-DPoS/S07-P3/SUMMARY.md#s07-h01-completion-continuation--2026-11-08)
preserves the failed attempts and exact execution scope. Accountable downtime,
censorship and general emitted-move/zero-backing completion remain unresolved;
whole-S07 qualification and public activation stay closed.

On `codex/dpos`, the [S11 audit/service map](docs/dpos-s11-entry.md) records both
implemented audits and the bounded [ordinary-service startup/reopen result](docs/dpos-s11-local-service-entry.md#current-interface-and-source-map)
across P4/F1/F2. The [S12-P1 stopped-history exporter](docs/dpos-s12-entry.md)
passed bounded single-home implementation and genuine stopped F4 native-history
verification ([owning report](https://github.com/echo28303/cec-support/blob/1353100cb000c54b7365fd10280ddde3fc3c4590/reports/CEC-DPoS/S12-P1/SUMMARY.md)).
[S13-P1](docs/dpos-s13-entry.md) subsequently demonstrated one effective-rotation
native closure at F10, including required transition-response refusals. The
[A01 completion audit](docs/dpos-completion-audit.md) reconciles the complete
original baseline, current implementation/evidence and finite remaining outcomes.
Native closure does not establish private S(F), signing recovery or financial
completion; backend/testnet remain incomplete and public activation closed.

The selected NAM development plan is complete through its documentation handoff.
Start with the [NAM contract and source map](docs/nam-contract.md),
[fee contract](docs/nam-fees.md) and [owner API](crates/cec-wallet/PNDR-OWNER-API.md).
The [final S13 handoff](https://github.com/echo28303/cec-support/blob/main/reports/CEC-NAM/S13/SUMMARY.md)
maps implementation to evidence and remaining limits (local sibling:
`../cec-support/reports/CEC-NAM/S13/SUMMARY.md`; the branch link becomes available
when separately published).
[S12's accepted native result](https://github.com/echo28303/cec-support/blob/e2eb4240cfac9eab8f03cfcf505fc2a1fadca927/reports/CEC-NAM/S12/SUMMARY.md)
records four financial operations in three entries, original-kit restoration,
recovered-note spending and once-only fee consumption at its fixed local profile.
This closes bounded Linux/headless development, with public activation, real
funds, wider platform/performance qualification and external assurance still outside scope.

This experimental source uses one current checkpoint response and paged payment
format: CECCHK1, CECPAY03 and `cec-paged-ledger-nam-v4`. Old JSON checkpoint clients
and v1/v2/v3 paged stores are unsupported. Replacing executables does not upgrade
old stores. See [current data formats and cutover](docs/current-data-formats.md)
for the API/storage contract and preserved recovery guarantees.
The [Phases 1–4 integration note](docs/efficiency-integration.md) records their
integration with accepted S28 and the focused checks actually run.


## Roadmap toward testnet

The main planned work includes:

- **Custom delegated proof of stake (DPoS) on CometBFT.** Complete the remaining participation/accountability rules and native qualification. The existing pool accountant already consumes NAM fees with subsidy; this does not complete the wider DPoS program. See the [native authority boundary](docs/dpos-native-authority.md).
- **Tauri wallet applications.** Build the user-facing light wallet and desktop node wallet, including payment requests, QR codes, activity, contacts, backups, and guided node operation.
- **Wallet-integrated swaps.** The isolated S03 path implements local NAM native settlement. Wallet/PNDR recovery, external integration and bounded financial liveness remain required before user-facing execution. See the [current contract](docs/swaps/nam-swap-contract.md). The superseded pre-NAM runtime is removed.
- **Public testnet services.** Prepare validator operations, network deployment, a faucet, an explorer, a website, and clear documentation for users, operators, developers, and agent integrations.
- **Further hardening and measurement.** Continue privacy review, recovery and failure testing, and realistic network performance measurements as these features are integrated.

These are development goals, not claims that the features are already active.

## Explore the project

Start with the guide closest to what you want to do:

| Goal | Guide |
| --- | --- |
| Understand or use the wallet runtime | [Wallet guide](crates/cec-wallet/README.md) |
| Run an isolated development network | [Local network lab](crates/cec-lab/README.md) |
| Manage local validator and mailbox services | [Hosting guide](crates/cec-lab/HOSTING.md) |
| Understand delivery metadata | [PNDR metadata controls](experiments/pndr-private/S24-METADATA.md) |
| Contribute code or work with coding agents | [Engineering instructions](AGENTS.md) |

### For developers

The core is written in Rust. Current payments use the NAM monetary proof and full per-asset accounting; Orchard 0.16.0 remains for current wallet key derivation and contact primitives. CometBFT provides checkpoint consensus. The former Ironwood payment profile, prover, startup vectors and monetary artifacts are removed.

Use the pinned [Rust toolchain](rust-toolchain.toml) and [dependency lockfile](Cargo.lock). Running the local network also requires the matching native engine, verification helper, and profile artifacts described in the lab guide. The [artifact guide](crates/cec-lab/ARTIFACTS.md) explains how compatible builds are retained and reused.

Most implementation code is under [`crates/`](crates/). PNDR delivery experiments are under [`experiments/`](experiments/).

When contributing, follow the current feature specifications and [engineering instructions](AGENTS.md), keep changes focused, and validate the behavior they affect.

