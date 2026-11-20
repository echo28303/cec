# S01 owner decisions v1

Todd selected the following options in the S01 goal thread on November 20,
2026, in response to the D04 and D07 questions from
`CEC-DPoS-S01-Policy-Backend-v0.1.0/OWNER-DECISIONS.md`.

## D04 · OPEN-31

> Approve fail-closed halt and original-quorum restoration

If authenticated consensus voting power falls below the required strict
quorum, progress halts. Resume the original chain only with sufficient
original authorized voting power, current trust, unchanged committed history,
and intact private signing histories. An unavailable financial handover or
authority keeps financial effects fenced independently of native progress.
Retain operator alerts, stopped-state evidence, liabilities, reservations,
and unresolved originals. Irrecoverable loss can halt the chain indefinitely.
Any exceptional repair requires a separate approved protocol and rehearsal.
This decision grants no recovery root, committee replacement, rebootstrap,
tombstone reversal, ledger reset, fabricated height or time, or signature
bypass. The existing [D03 administrator policy](dpos-b03-authority-continuity.md#d03-owner-decision)
continues to govern administration. Release assurance remains with T03.

## D07 · OPEN-18

> Exclude public fee acceleration

The initial synthetic testnet candidate excludes third-party `FeeContribution`,
fee-acceleration suggestions, and new collectible acceleration offers. The
candidate must refuse acceleration before protected effects. Ordinary fees
remain user-selected, including zero where the protocol permits it. Preserve
the [existing private conditional-fee engine and originals](dpos-b10-conditional-admission.md)
in their original contexts and preserve PNDR service-fee policy. Future public
acceleration requires a separate approved policy and qualification.

These decisions apply to the initial synthetic testnet candidate. Final D05
numbers follow S02/T01 measurements. T02, T03, T04, and separate activation
authority remain outstanding. The older decision register records its own date.
