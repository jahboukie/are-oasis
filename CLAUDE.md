# OASIS — working agreement for agents building OASIS

This project is dogfooded: build each layer with the layers already built. Master plan: [PLAN.md](PLAN.md).

## At the start of every session
1. Enter OASIS via the `oasis` MCP server: `oasis_enter(name="Wayfinder")` (Claude Code's resident agent).
   Sub-agents choose their own names and enter with `kind="subagent", parent="Wayfinder"`.
2. `memory_recall` the topic you are about to work on before reading code — decisions, gotchas and
   environment quirks from earlier sessions live there, each with its source.
3. Open [TASKS.md](TASKS.md): it tracks progress against PLAN.md. Work the first open item of the current
   phase, and tick items (with evidence) as soon as they are verified. Update "Current phase" and
   "Last updated" before the session ends.

## While working
- Store decisions (`kind="decision"`), reusable how-tos/gotchas (`"procedure"`), and measurements
  (`"observation"`) with `memory_remember`, always citing the file/section they came from.
- Correct, don't contradict: use `memory_supersede` / `memory_retract`.
- Every tool call is already recorded by the hooks in `.claude/settings.json` (agent `Wayfinder`).

## Changing OASIS (Phase 2 dogfood: every change passes OASIS's own gate)
Every change to a tracked file except TASKS.md goes through a changeset — never edit the working tree.
1. Write the new versions into a staging folder outside the repo that mirrors repo paths (e.g. the session
   scratchpad), then `oasis change submit --title "..." --stage <dir> [--delete <path>]`.
   New behaviour needs new tests in the same changeset.
2. `oasis change score <id>` must say `accepted` (≥ 90 % and no hard failures).
3. `oasis change promote <id>`. High-risk changes (existing tests, `src/oasis/exec/**`, `gate.toml`,
   CLAUDE.md, PLAN.md) stop at `pending_approval`: ask the user to run
   `oasis change approve <id> --agent <their name> --reason "..."` in their own terminal, then promote again.
4. Commit promoted files with git only when the user asks.
- Any edit to the repo after scoring invalidates the score (promotion refuses; re-score). So TASKS.md, the
  one file edited directly, is only edited while no changeset is waiting to be promoted.
- After a crash or a stuck lock: `oasis change recover`. To undo a promotion: `oasis change rollback <id>`.

## Commands
- Tests: `.venv/Scripts/python.exe -m pytest -q` (live TSA test: `-m network`)
- Benchmark: `.venv/Scripts/python.exe bench/bench_memory.py`
- CLI: `.venv/Scripts/oasis.exe --home D:/My-Projects/oasis-ARE/.oasis <status|mem|audit|agent|change|exec|runtime> ...`
- Audit: `oasis audit verify`, `oasis audit replay [--narrate]`, `oasis audit anchor`, `oasis audit export <dir>`
- Changes: `oasis change submit|score|status|show --diff|promote|rollback|recover` (`approve` is for humans)

## Rules
- Never write to `.oasis/` directly; the ledger is append-only and every bypass is detectable.
- Nothing may act anonymously: new entry points must require a registered agent identity.
- Never approve your own changeset, and never work around the approval check.
