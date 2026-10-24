# CEC Efficiency Phase 1

Package: CEC-Efficiency-Phase1-v1.0.0, frozen base
`197d8e691264fcc03143591c452f653e427427ad`. Implementation is isolated on
`codex/efficiency-phase1-20261024`; this is not S28 qualification or activation.
Evidence: `.local/efficiency-phase1/` in the retained implementation worktree.
`ISOLATION.json` binds the package, baseline blobs, dependency lock and observed
concurrent source. Individual command JSON/log files bind tested source and
configuration. Cargo 1.98.1 toolchain; locked dependencies; one dedicated target,
4 build jobs, 2 Rayon threads. No timing/speedup or network-throughput claim.

## P1.1 — strict decoder

P1.1-C / P1.1-E: PASS. `cec-api` default-feature test-profile
`tests::strict_envelopes_and_binary_bounds` passed (1 test, 0 ignored).
The old-predicate oracle covers 34 inputs against 18 limits, including all
residues, malformed padding/trailing bits/alphabet/whitespace, exact bounds,
empty/zero, and addition/multiplication overflow. See `p1.1-final.{json,log}`.

Pinned base64 0.22.1 STANDARD uses PAD (`GeneralPurposeConfig::new`), canonical
padding and no nonzero trailing bits. Remove one successful-decode re-encode,
output String and comparison; encoded/decoded bounds and errors are unchanged.
Independent read-only Sol/High reviewer found no material issue. Suggested
multiplication-overflow coverage was added and unrelated formatting reverted.
Changed code was rustfmt-formatted; pre-existing unrelated format differences
were preserved. `git diff --check` passed. Network/benchmark campaigns NOT_RUN.

## Integration

Retain this branch and evidence. After S28 finishes, start a separate integration
worktree at its actual accepted final main HEAD, replay only the completed Phase
1 commits, preserve S28 behavior in overlaps, and rerun invalidated affected
checks. A clean replay alone does not establish compatibility. No main update,
push, PR, or later-phase implementation is authorized by this handoff.
