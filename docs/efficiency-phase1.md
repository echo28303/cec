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

## P1.2 — borrowed proposal lookup

P1.2-C / P1.2-D / P1.2-E: PASS. The shared cache lookup accepts
borrowed request Bytes, preserves the hash domain and framing, exact ordered
comparison, context/time/parent checks, retention and accounting. ProcessProposal
uses a match-only lookup; FinalizeBlock consults the durable record first and
clones the shared preparation only to stage it. A cache hit removes the outer
entry vector and one payload copy per transaction; Process also avoids the
preparation clone. This does not claim removal of a previous deep Arc payload copy.

Coverage composes the 3 existing cache/binding/charge tests, retained genuine
Legacy/PNDR public fixtures for proposal hit/cold/reject, the stale-parent test,
and one freshly generated genuine recovery Seal for real durable warm/cold
Finalize/Commit, exact repeat and conflicting replay before/after Commit.
Fresh writer identities and original histories remain in the private evidence
directory; no network services or S28 state are used. Fixtures are hash-checked
by the existing loader. This is component coverage, not a single network run.

`p1.2-cache`, `p1.2-callbacks-fixed`, and `p1.2-stale` logs/JSON record
3 + 2 + 1 passing tests, zero failures/ignored in the selected runs. ABCI
used `pndr-local-network-candidate`, locked dependencies, test profile.
The two callback tests were explicitly selected with `--ignored`.

Independent read-only review found no material production or test issue.
Initial new-test compilation failed on an ambiguous Bytes conversion; explicit
Bytes construction fixed it. Failure retained as `p1.2-callbacks.{json,log}`.
The frozen baseline emits existing unused/dead-code warnings; no unrelated
repairs were made. Changed-file rustfmt and diff whitespace checks passed.

## Integration

Retain this branch and evidence. After S28 finishes, start a separate integration
worktree at its actual accepted final main HEAD, replay only the completed Phase
1 commits, preserve S28 behavior in overlaps, and rerun invalidated affected
checks. A clean replay alone does not establish compatibility. No main update,
push, PR, or later-phase implementation is authorized by this handoff.
