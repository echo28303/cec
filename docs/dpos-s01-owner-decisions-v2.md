# S01 owner decisions v2

## D07 · OPEN-18

Todd approved this amendment in the S01 follow-up on November 20, 2026.

> Amend D07 to allow manual acceleration with explicit approval for each extra fee. Let users set their own limits.

The initial synthetic testnet release candidate must support manual fee
acceleration. This supersedes the D07 exclusion in the
[v1 decision](dpos-s01-owner-decisions-v1.md#d07--open-18). The
[D04 decision](dpos-s01-owner-decisions-v1.md#d04--open-31) continues to apply.

Use the existing independently funded `FeeContribution` for an eligible
Transfer. The wallet must show the exact added fee and target and obtain
explicit approval before creating each contribution. Advice can inform that
choice within its validity window. It cannot approve, increase or resubmit a
fee on its own.

The user sets limits on cumulative fees, contribution rate and simultaneously
collectible offers. The wallet must enforce the limits before admitting new
offers, with durable accounting per payer across instances, devices and
restarts. Count still-collectible and uncertain offers against the available
budget alongside fees already collected within the applicable window.
Authenticated settlement moves the original's exposure to collected fees.
Authenticated noncollection releases it. Changing a limit applies to new
offers and cannot change a prior approval, release its locks or authorize a
replacement. Existing protocol capacity and eligibility bounds still apply.
Ordinary user-selected fees, explicit zero where allowed, and private
conditional-fee originals retain their existing semantics. PNDR service fees
continue under their own policy.

## Candidate acceptance

Reuse the [B10-P4 conditional-fee engine and local evidence](dpos-b10-conditional-admission.md).
Demonstrate on the successor synthetic candidate that a fresh, explicitly
approved contribution settles once against its exact target and leaves the
target's original effects intact. Exercise the wallet's approval and limits on
new offers, including overlapping offers from independent instances. Reopen or
retry the same uncertain original to verify retained exposure and no duplicate
charge. Check that authenticated noncollection releases exposure and that a
changed target or fee requires fresh approval. The X01 wallet join must cover
the actual approval and limit-setting flow.

The [S01 v1 candidate](dpos-s01-candidate-v1.md) retains its original profile
and exclusion evidence. Successor implementation and candidate testing are
pending. Testnet activation requires its existing separate authorization.
