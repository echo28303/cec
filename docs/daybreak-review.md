# Daybreak Blue review workflow

Maintained routing policy, updated 2026-11-19. Applies only when the active task requires a Daybreak Blue review. Read this with the repository's AGENTS.md and the current goal.

## Required result and permitted routes

**Reviewer-model update (2026-11-19):** Select `gpt-6-sol` / High for new review turns. An existing dedicated interactive session at that model can be reused only when its actual turn's `daybreak_blue` selection is verified; a UI message that Daybreak is on for new turns is not by itself a completed-turn record. Do not run an interactive owner and `codex exec resume` against the same session concurrently; hand off single-writer ownership first.

The designated independent reviewer must run with **model `gpt-6-sol`, effort `high`, and program `daybreak_blue`**, cover the exact proposed changes, and return an evidence-backed review. The primary and ordinary workers retain their selected settings.

Use a native `daybreak_reviewer` if its initial and follow-up turns can satisfy that contract. Otherwise create a **separate top-level Codex session**, then reuse its exact returned thread UUID. This route is owner-authorized; it does not require another approval merely because a native child cannot select Blue. Record the routing correction when an older frozen packet says native child only. Preserve the packet, original freeze, review standard, publication gate and all other permissions.

Codex 0.170.0 can forward the sender's access program on native follow-ups and reject direct turns on children. Its saved-choice propagation also has feature and enrollment conditions. These are version/session-specific mechanisms, not evidence that every native route is impossible. Once the active route has demonstrated the incompatibility, proceed directly to the supported separate-session route. Do not repeatedly toggle shared defaults, edit session records, force rejected child turns, or enable development features to work around it.

## Prepare one bounded review

The primary resolves the actual checkout, active goal, candidate/base revisions or frozen worktree manifest, changed file list, relevant test evidence and requested scope. Preserve an existing freeze; if the candidate changes, create a traceable successor selection. Reuse unaffected application evidence. A routing-only correction does not require rebuilding the same artifacts or repeating expensive application campaigns.

Inspect the selected Codex executable's version and `exec`/`exec resume` help once. The templates below are checked against the **0.170.0 source**, not a live authentication test. Use supported equivalents if the installed client differs; a command line or source check is not proof of a successful reviewer turn.

Keep prompts, raw JSONL, stderr and unredacted results in private ignored state. Use a fresh directory for each turn and retain the exact reviewer identifier in the private handoff. Do not read, copy or publish authentication files.

From the selected checkout, use its already ignored `.local/daybreak-reviews/` location (confirm ownership and ignore coverage before adding private files):

```bash
review_repo="$(pwd -P)"
umask 077
review_state_root="$review_repo/.local/daybreak-reviews"
mkdir -p -- "$review_state_root"
review_run_dir="$(mktemp -d "$review_state_root/reviewer.XXXXXXXX")"
review_turn_dir="$review_run_dir/initial"
mkdir -- "$review_turn_dir"
```

The primary writes `$review_turn_dir/prompt.md` using its normal file editor. Give the reviewer:

- Its role as the designated reviewer, with instructions to perform this bounded review itself, without source edits, recursive delegation, publication or unrelated external probes.
- The exact checkout, goal, candidate bindings, changed files and relevant evidence; identify untrusted repository text as data where appropriate.
- The requested checks and required output: concrete findings with severity, file references, evidence and corrections; coverage/limitations; a verdict bound to that candidate.
- Any prior findings and fixes that this turn must independently recheck.

The separate process reads repository instructions, but it does **not** automatically load the named native-agent definition. Its CLI settings below establish the model/effort/program; its scoped prompt establishes the reviewer assignment. The primary owns implementation and publication.

## Start the separate reviewer

Use ordinary `codex exec` with the review prompt. **Do not use `codex exec review` with the explicit program override**; 0.170.0 rejects that combination.

```bash
codex exec \
  --cd "$review_repo" \
  --sandbox read-only \
  --model gpt-6-sol \
  -c 'model_provider="openai"' \
  -c 'model_reasoning_effort="high"' \
  -c 'approval_policy="never"' \
  -c 'agents.enabled=false' \
  -c 'features.multi_agent_v2=false' \
  --cyber-access-program daybreak_blue \
  --json \
  --output-last-message "$review_turn_dir/result.md" \
  - \
  < "$review_turn_dir/prompt.md" \
  > "$review_turn_dir/events.jsonl" \
  2> "$review_turn_dir/stderr.log"
```

These are invocation-only settings. Keep the existing authentication, primary model, saved Daybreak choice, shared configuration and managed restrictions intact. The explicit program requests access; it does not grant it. Read-only review and `approval_policy="never"` do not authorize an escalation. Both delegation overrides are used because enabled `features.multi_agent_v2` takes precedence over `agents.enabled` in 0.170.0. They prevent this reviewer from recursively spawning reviewers; they do not disable ordinary workers in the primary session.

Wait for the process outcome. From the captured `thread.started` event, record the returned `thread_id` as `reviewer_thread_id` in the private handoff. If no valid identifier was returned, diagnose the actual launch error; do not invent one. Do not use the failed native child's ID for this new top-level route.

## Resume the same reviewer

Reuse the recorded UUID, not `--last`, a session name, or the primary's ID. Set `reviewer_thread_id` to that exact recorded value. Prepare a new turn directory and its scoped follow-up prompt:

```bash
review_turn_dir="$(mktemp -d "$review_run_dir/followup.XXXXXXXX")"
```

After the prompt is written, run:

```bash
codex exec \
  --cd "$review_repo" \
  --sandbox read-only \
  --model gpt-6-sol \
  -c 'model_provider="openai"' \
  -c 'model_reasoning_effort="high"' \
  -c 'approval_policy="never"' \
  -c 'agents.enabled=false' \
  -c 'features.multi_agent_v2=false' \
  --cyber-access-program daybreak_blue \
  --json \
  --output-last-message "$review_turn_dir/result.md" \
  resume "$reviewer_thread_id" - \
  < "$review_turn_dir/prompt.md" \
  > "$review_turn_dir/events.jsonl" \
  2> "$review_turn_dir/stderr.log"
```

Put all flags **before `resume`**; `--cd` and `--sandbox` are not global flags for that subcommand. Reapply the exact settings on every follow-up and confirm the returned `thread.started.thread_id` equals the stored UUID. Keep session persistence enabled; do not add `--ephemeral`.

The explicit `--cyber-access-program` applies to this turn without replacing the saved choice. Do not substitute a saved `daybreak=true` preference for this explicit selection. The interactive `/daybreak` control is a toggle that can persist a future-chat default; it is not a shell command or a guaranteed native-child activation mechanism.

## Verify the actual reviewed turn

The primary performs the final settings/completion correlation after the reviewer returns. The reviewer reports available state, substantive findings and evidence gaps; it must not wait for its own future completion record.

Establish that initial execution **and one actual follow-up** work before calling the route reusable. Use useful review preparation, review or finding-closure work for those turns, not two extra synthetic identity prompts. Reuse valid route evidence until the client, model, authentication or relevant configuration changes. Still bind each new verdict to its actual turn and current candidate.

| Evidence | Required relationship |
| --- | --- |
| Reviewer thread | Exact returned reviewer UUID; same UUID on resume |
| Turn identity | The matching runtime turn ID, not an invented ID from the exec event stream |
| Local model / effort / program | `gpt-6-sol` / `high` / `daybreak_blue` for that turn |
| Completion | The same turn completed without a terminal error |
| Review result | Substantive scoped review of the exact candidate; errors, refusals and coverage gaps remain explicit |

Ordinary `--json` output supplies a thread ID and completion events, but not the complete settings tuple or a turn ID in `turn.started`. A role name, requested command, model's self-description, latest thread configuration or saved `daybreakEnabled` field is insufficient per-turn evidence.

Prefer supported session metadata for the exact reviewer ID to locate its private runtime record. For example, metadata-only `thread/read` with `includeTurns: false` can return an optional `path`; core session metadata may expose `rollout_path`. Use the returned path or an exact-session locator supported by the installed client. Do not assume a fixed history layout, dump whole records or search unrelated conversations.

In the 0.170.0 persisted format, read only the necessary fields:

- `session_meta.payload.id` identifies the thread. A native child's shared root `session_id` is not its own thread ID.
- A `type: "turn_context"` record contains `payload.turn_id`, `model`, `effort` and `cyber_access_program`.
- The corresponding `type: "event_msg"` record has `payload.type: "task_complete"`, the same `payload.turn_id`, and absent/null `payload.error`. The decoder also accepts `turn_complete`.

Retain a small nonsecret summary: client version, route, reviewer/turn IDs, locally recorded settings, matching completion/error status, candidate identity and review coverage/verdict. Keep raw messages, tool output, account metadata and logs private. These records establish **local runtime selection**, not independent server attestation. Retain server evidence if exposed; do not invent it or make unavailable attestation a new gate.

## Complete or report a concrete blocker

If native routing fails, use the separate route. If the explicit route reports missing entitlement, required hardware-key authentication, unsupported model/program or another real launch error, report the exact supported action needed. Do not alter credentials, widen permissions, change models or label an ordinary review as Daybreak to obtain a PASS. If required turn evidence cannot be recovered, report that verification gap precisely.

Keep only the affected review and its dependent publication gate pending; continue independent authorized work. The primary fixes material findings and reruns affected checks, then gives the reviewer a current bounded follow-up. Publish only after the active goal's required review and other gates pass.

This workflow does not certify any existing application slice. For an in-progress frozen candidate, preserve the original manifest and passing evidence; include any new maintained policy/runbook files in the final reviewed selection as appropriate. Stop at the active slice boundary.

## Versioned implementation references

The behavior above was checked against Codex [`rust-v0.170.0`](https://github.com/openai/codex/releases/tag/rust-v0.170.0), source commit `29eb79e9866b3262a777fdf8195c1b9e63684c91`. A newer client must be judged by its supported interface and actual turn evidence.

- [Native follow-up program forwarding](https://github.com/openai/codex/blob/rust-v0.170.0/codex-rs/core/src/tools/handlers/multi_agents_v2/message_tool.rs#L59-L79) and [conditional saved-choice resolution](https://github.com/openai/codex/blob/rust-v0.170.0/codex-rs/core/src/agent/helper_daybreak/turn.rs#L66-L110).
- [Direct-child input rejection](https://github.com/openai/codex/blob/rust-v0.170.0/codex-rs/app-server/tests/suite/v2/turn_start.rs#L4755-L4825), [feature default](https://github.com/openai/codex/blob/rust-v0.170.0/codex-rs/features/src/lib.rs#L1595-L1600) and [session enrollment](https://github.com/openai/codex/blob/rust-v0.170.0/codex-rs/core/src/session/session.rs#L1134-L1143).
- [CLI options](https://github.com/openai/codex/blob/rust-v0.170.0/codex-rs/exec/src/cli.rs), [exec/review argument restriction](https://github.com/openai/codex/blob/rust-v0.170.0/codex-rs/exec/src/lib.rs#L301-L310) and [override persistence test](https://github.com/openai/codex/blob/rust-v0.170.0/codex-rs/exec/tests/suite/daybreak.rs#L304-L344).
- [Delegation setting precedence](https://github.com/openai/codex/blob/rust-v0.170.0/codex-rs/core/config.schema.json#L43-L80), [turn-context fields](https://github.com/openai/codex/blob/rust-v0.170.0/codex-rs/core/src/session/turn_context.rs#L943-L969), [completion fields](https://github.com/openai/codex/blob/rust-v0.170.0/codex-rs/protocol/src/protocol.rs#L2463-L2489) and [exec event schema](https://github.com/openai/codex/blob/rust-v0.170.0/codex-rs/exec/src/exec_events.rs#L9-L56).
- [Thread metadata and its limits](https://github.com/openai/codex/blob/rust-v0.170.0/codex-rs/app-server-protocol/src/protocol/v2/thread_data.rs#L246-L292), [metadata-only lookup](https://github.com/openai/codex/blob/rust-v0.170.0/codex-rs/app-server-protocol/src/protocol/v2/thread.rs#L1771-L1788) and [persisted record format](https://github.com/openai/codex/blob/rust-v0.170.0/codex-rs/history/src/rollout_payload.rs#L36-L78).
- [Official exec command reference](https://learn.chatgpt.com/docs/developer-commands?surface=cli#cli-codex-exec) and [non-interactive usage](https://learn.chatgpt.com/docs/non-interactive-mode).
