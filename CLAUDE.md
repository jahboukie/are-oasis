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

## Commands
- Tests: `.venv/Scripts/python.exe -m pytest -q` (live TSA test: `-m network`)
- Benchmark: `.venv/Scripts/python.exe bench/bench_memory.py`
- CLI: `.venv/Scripts/oasis.exe --home D:/My-Projects/oasis-ARE/.oasis <status|mem|audit|agent> ...`
- Audit: `oasis audit verify`, `oasis audit replay [--narrate]`, `oasis audit anchor`, `oasis audit export <dir>`

## Rules
- Never write to `.oasis/` directly; the ledger is append-only and every bypass is detectable.
- Nothing may act anonymously: new entry points must require a registered agent identity.
- From Phase 2 on, changes to OASIS code go through the L2 ≥ 90 % gate.
