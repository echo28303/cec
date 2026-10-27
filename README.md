# CEC

**Confidential Exclusion Consensus**

CEC is a blockchain for private, everyday payments. The goal is to make digital cash easy to send, receive, recover, and exchange while keeping personal financial details confidential.

CEC focuses on payments, with a dedicated protocol and no general-purpose virtual machine.

> **On-chain settlement with off-chain private note delivery.**

**Current stage: active development toward testnet.** This repository contains the core network, wallet runtime, private delivery services, recovery mechanisms, and atomic-swap components. Several newer features require explicit development settings. This is not yet a production release for real funds.

## What CEC is building

- **Confidential payments.** The network checks that a payment is valid without publishing the private amounts and recipient details carried by its notes.
- **Private delivery.** Encrypted payment information reaches the recipient separately from the public settlement record, including through services that can hold it while the recipient is offline.
- **Reliable recovery.** Wallets preserve payment history and track uncertain or interrupted operations so they can resume safely.
- **Direct exchange.** Atomic-swap components are being developed for exchanging native CEC with BTC, USDC on Base, and native ETH.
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
| **Confidential payments** | Proof-checked payments, change, receipts, signed ledger replay, and spending after verified checkpoint inclusion. |
| **Private delivery and recovery** | Opt-in PNDR components for encrypted notes, mailbox storage and retrieval, recovery protection, and recovery from retained history. |
| **Persistent wallets** | A command-line wallet and encrypted runtime with indexed history, incremental synchronization, restart handling, exact payment retries, and backup/restore tools. |
| **Contention recovery** | Opt-in mechanisms for resolving conflicting or stalled payments, with wallet policies and limits that preserve existing payment obligations. |
| **Nodes and consensus** | Rust node software, validator networking, APIs, durable storage, and CometBFT integration. Current development networks use configured validator sets with equal voting weight. |
| **Private transport** | Opt-in Tor/SOCKS routing for supported PNDR services, plus optional note-envelope padding and less revealing external error responses. |
| **Atomic swaps** | Native CEC escrow, a shared swap engine, BTC/Base-USDC/ETH adapters, and local test tools. Each has its own qualification scope; public operation remains disabled. |

Recent efficiency improvements are also merged. They reuse verified tree data, avoid redundant work when retrying an already saved publication, and reuse transaction checks within the same proposed block. These changes reduce repeated work while preserving verification and recovery rules; they are not a published network-throughput guarantee.

This experimental source uses one current checkpoint response and paged payment
format: CECCHK1, CECPAY02 and `cec-paged-ledger-v4`. Old JSON checkpoint clients
and v1/v2/v3 paged stores are unsupported. Replacing executables does not upgrade
old stores. See [current data formats and cutover](docs/current-data-formats.md)
for the API/storage contract and preserved recovery guarantees.
The [Phases 1–4 integration note](docs/efficiency-integration.md) records their
integration with accepted S28 and the focused checks actually run.


## Roadmap toward testnet

The main planned work includes:

- **Custom delegated proof of stake (DPoS) on CometBFT.** Add stake-based validator selection, delegation, rewards, and the rules for joining, leaving, and validator accountability.
- **Native assets (NAM).** Add development-team-admitted assets with confidential per-asset accounting and atomic payments involving multiple assets or recipients. Use one current NAM monetary profile and NAM-native initialization, deleting displaced code and supporting files as their last callers move. Existing-note conversion and pre-NAM compatibility are outside scope. Fees are CEC-only with a zero minimum and a shared DPoS market contract; see the [S00 handoff](../cec-support/reports/CEC-NAM/S00/SUMMARY.md), the maintained [NAM cryptographic component](crates/cec-nam/src/proof.rs), and the [current NAM contract](docs/nam-contract.md) with its [shared fee boundary](docs/nam-fees.md). Direct authenticated genesis and the common atomic ledger now support genuine bounded transfers with conserved fees; [S05](../cec-support/reports/CEC-NAM/S05/SUMMARY.md) records the core evidence. Public admission remains disabled. The current [owner API](crates/cec-wallet/PNDR-OWNER-API.md) carries asset/amount/CEC-fee intent through the maintained all-output PNDR path; the S06 report records its executed development scope. General mixed-recipient payments remain S07.
- **Tauri wallet applications.** Build the user-facing light wallet and desktop node wallet, including payment requests, QR codes, activity, contacts, backups, and guided node operation.
- **Wallet-integrated swaps.** Build the trading experience and offer discovery around the existing swap components.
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
| Explore the swap implementation | [Swap lab](crates/cec-swap-lab/README.md) and [swap protocol](docs/atomic-swaps-v1-amendment.md) |
| Understand optional delivery padding | [PNDR metadata controls](experiments/pndr-private/S24-METADATA.md) |
| Contribute code or work with coding agents | [Engineering instructions](AGENTS.md) |

### For developers

The core is written in Rust. The current cryptographic implementation uses the Ironwood V3 profile with upstream Orchard 0.16.0, and CometBFT provides checkpoint consensus.

Use the pinned [Rust toolchain](rust-toolchain.toml) and [dependency lockfile](Cargo.lock). Running the local network also requires the matching native engine, verification helper, and profile artifacts described in the lab guide. The [artifact guide](crates/cec-lab/ARTIFACTS.md) explains how compatible builds are retained and reused.

Most implementation code is under [`crates/`](crates/). External swap contracts are under [`contracts/`](contracts/), and the PNDR delivery experiments are under [`experiments/`](experiments/).

When contributing, follow the current feature specifications and [engineering instructions](AGENTS.md), keep changes focused, and validate the behavior they affect.

