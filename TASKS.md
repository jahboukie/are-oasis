# OASIS — task tracker

Working checklist for [PLAN.md](PLAN.md). **Read this at the start of every session**, after entering
OASIS and recalling memory (see [CLAUDE.md](CLAUDE.md)). Tick items only when they are verified (tests
pass / command output seen), and add the evidence in brackets. Keep it in step with PLAN.md §4 (roadmap).

Legend: `[x]` done and verified · `[ ]` open · `[~]` partly done (note says what is missing)

**Current phase: 3 — Phase 2 exit criteria met; Phase 3 nearly complete: ingest + library (c_acf518b4b93f4943), parsers (c_6d73273baa134e73), training ground (c_d908a8c9951546ac, promoted seq 1198, 296/296 tests). Remaining: container runner decision (WSL vs Docker), ingest OASIS docs + sample SME corpus.**
Last updated: 2026-12-30 by Wayfinder (on top of changeset c_d908a8c9951546ac, promoted op p_fcf4b9de59b9, https://github.com/jahboukie/are-oasis).

---

## Session start checklist (every session)

- [ ] `oasis_enter(name="Wayfinder")` (MCP) — or CLI with `OASIS_AGENT=Wayfinder`
- [ ] `memory_recall` the topic of the next open task below
- [ ] `.venv/Scripts/python.exe -m pytest -q` is green before changing anything
- [ ] `oasis audit verify` is ok
- [ ] Pick the first open item in the current phase; update this file when it is done

---

## Phase 0 — Plan

- [x] Master plan written: [PLAN.md](PLAN.md) (vision, L0–L6 architecture, compliance mapping, roadmap, honest limits)
- [x] Stack chosen: Python 3.13 venv, SQLite (WAL + FTS5), cryptography, asn1crypto, mcp 2.x, wasmtime
- [x] Git repo initialised and pushed (`main`, first commit `a5fc3f5`); `.oasis/` and `.venv/` ignored; `.gitattributes` forces LF

## Phase 1 — L0 Trust Kernel + L1 Memory Engine ✅ (exit criteria met)

### L0 Identity — [src/oasis/identity.py](src/oasis/identity.py), [src/oasis/keys.py](src/oasis/keys.py)
- [x] Self-chosen names (`^[A-Za-z][A-Za-z0-9_-]{2,31}$`, case-insensitive unique, immutable, reserved names refused)
- [x] Ed25519 key per agent; public key recorded in the ledger at `agent.register`
- [x] Sub-agents require a registered parent (`kind="subagent"`)
- [x] Lifecycle events: `agent.register`, `agent.enter`, `agent.exit`, `agent.suspend`, `agent.reinstate`
- [x] Suspended agents cannot act (kill switch) [tests/test_identity.py]

### L0 Audit ledger — [src/oasis/ledger.py](src/oasis/ledger.py), [src/oasis/verify.py](src/oasis/verify.py)
- [x] Hash-chained, Ed25519-signed entries from a genesis signed by the instance key
- [x] UPDATE/DELETE blocked by triggers; `BEGIN IMMEDIATE` multi-process appends [tests/test_ledger.py]
- [x] Tamper detection: out-of-band row edit, deleted entry, payload content edit, forged signature, wrong signing key [tests/test_ledger.py, tests/test_identity.py]
- [x] Salted payload store; GDPR erasure via audited `privacy.erase`, chain still verifies
- [x] Reads are audited (`memory.recall`, `memory.get`, `memory.graph`)

### L0 RFC 3161 anchoring — [src/oasis/tsa.py](src/oasis/tsa.py), [src/oasis/anchor.py](src/oasis/anchor.py)
- [x] Checkpoint policy: 100 entries / 600 s / session end / on demand
- [x] DigiCert primary, FreeTSA fallback; only SHA-256 leaves the machine
- [x] Full CMS verification (imprint, nonce, messageDigest, signature, timeStamping EKU, validity)
- [x] Anchors saved as `.tsq`/`.tsr`; live DigiCert anchor verified with `openssl ts -verify` → `Verification: OK`
- [~] Offline handling: a failed anchor leaves entries pending and the next due check retries; no dedicated queue/backoff yet

### L0 Replay & export — [src/oasis/replay.py](src/oasis/replay.py), [src/oasis/export.py](src/oasis/export.py)
- [x] `oasis audit replay`: verify + rebuild memory from ledger; replay digest == live digest
- [x] `oasis audit replay --narrate` timeline
- [x] `oasis audit export`: self-contained bundle with standalone `verify_bundle.py`, signed manifest, OpenSSL instructions

### L1 Memory — [src/oasis/memory/](src/oasis/memory/)
- [x] Event-sourced projection; `projector.apply` shared by live sync and replay
- [x] Kinds: fact, episode, decision, procedure, observation; supersede / retract / erase
- [x] Mandatory provenance (self-source `oasis-ledger:seq/N` when none given)
- [x] Knowledge graph: entities, typed relations with sources, mentions, neighbourhood query
- [x] Hybrid retrieval (BM25 + graph + recency + confidence) with score breakdown and sources
- [x] Benchmark at 10k memories: retrieval p95 27 ms (target < 50), write ~505/s, verify 2.3 s [bench/bench_memory.py]

### Interfaces & dogfooding
- [x] CLI `oasis` (init, status, agent, mem, audit, hook) — [src/oasis/cli.py](src/oasis/cli.py)
- [x] MCP server with 11 tools; stdio smoke test passes [tests/test_mcp.py]
- [x] Claude Code hooks → ledger (SessionStart, UserPromptSubmit, PostToolUse, SessionEnd) — `tool.use` entries recorded under Wayfinder
- [x] Wayfinder registered; Phase 1 decisions/procedures/observations stored as sourced memories
- [x] Test suite: 54 passed + 1 live network test passed
- [x] **MCP server live in Claude Code** — restart Claude Code and approve the `oasis` server from [.mcp.json](.mcp.json); then confirm `oasis_enter` works [2026-12-22: `oasis_enter(Wayfinder)` → session `s-8e6324fe886b4a00`, ledger seq 60; `audit_verify` ok, 63 entries, 0 errors; hooks recording `tool.use` for MCP calls, seq 62–63]

### Phase 1 follow-ups (non-blocking)
- [ ] Make `.mcp.json` / `.claude/settings.json` portable (absolute `D:/My-Projects/oasis-ARE` paths today)
- [ ] Hook latency ~230 ms/call → persistent hook daemon if it becomes a bottleneck
- [ ] Phase 1.5: real `Embedder` backend (optional `[vectors]` extra) for semantic recall
- [ ] Anchor retry queue with backoff + `oasis status` showing unanchored entries
- [ ] README.md for GitHub visitors (quick start, verify-an-export walkthrough)

---

## Phase 2 — L2 Execution Engine ✅ (exit criteria met; follow-ups open)

Exit criteria (PLAN.md §4): sandbox escapes blocked in tests · gate rejects < 90 % · promotion is atomic and audited.
Dogfood: from the end of this phase, all further changes to OASIS's own code pass through the gate.

### Decisions to settle first (store each as a `decision` memory)
- [x] CPython WASI runtime source (official CPython WASI build vs. other), pinned by sha256, stored outside git
      — decided: CPython 3.15.3 from `brettcannon/cpython-wasi-build` v3.15.3, `python-3.15.3-wasi_sdk-33.zip`
      sha256 `5c164233…ae09` (download matches GitHub digest), installed via audited `oasis runtime install` into
      `.oasis/runtimes/<sha256>/` [memory m_892ea2eab25049ea, superseded with verification]. Probe under wasmtime-py 51
      (user-approved): starts in ~0.08 s / ~125M fuel; OUT_OF_FUEL, epoch INTERRUPT at 2.00 s and the 256 MB memory cap
      (MemoryError, exit 1) all hold; gotchas recorded for sandbox.py
- [x] How OASIS's own test suite runs behind the gate: it needs native extensions (`cryptography`) that do not
      exist in WASI → decide host-subprocess / container runner behind the same gate, with WASM for untrusted code
      — decided: `host` runner now (pytest subprocess on a temp repo copy + temp OASIS_HOME, clean env, timeout),
      `runner=` recorded on every event; WSL/Docker `container` runner later [m_508b5da6a59f4fa6]
- [x] Changeset format (unified diff vs. full-file replacements) and where overlays live (`.oasis/overlays/<id>/`)
      — decided: full-file replacements with per-file `base_sha256`; unified diff generated for people [m_50157a41a7334019]
- [x] Which baseline suite is mandatory per target path (e.g. `tests/` for `src/oasis/**`)
      — decided: full `tests/` always; edits to existing tests, `src/oasis/exec/**`, `gate.toml`, CLAUDE.md,
      PLAN.md → high-risk; rules in checked-in `gate.toml` [m_72691ac1826e466f]

### Sandbox — `src/oasis/exec/sandbox.py`, `src/oasis/exec/runtimes.py`
- [x] Runtime install: pinned archive/wasm/tree hashes in code, safe extraction, audited `runtime.install`,
      full re-verify on first load, on stat-fingerprint change and at least every 60 s; python.wasm hashed
      from the bytes that get compiled. Guarantee stated in runtimes.py: a same-size edit with restored
      timestamps can go unnoticed for at most 60 s. Broken installs are quarantined (`runtime.quarantine`)
      and replaced; concurrent installs reuse the winner; `runtime.fetch`/`runtime.verify` audited; fetch
      has a 60 s socket timeout [tests/test_runtimes.py; live install seq 175]
- [x] Windows MAX_PATH: runtime dirs are `<sha256[:16]>` (temp `.t-*`, quarantine `.q-*`), so the folder holding
      `.oasis` may be ~150 chars instead of ~86; deeper roots are refused up front with a clear message
      (`OASIS_RUNTIMES_DIR` overrides); legacy full-hash installs are moved by `install` (`runtime.migrate`)
      [tests/test_runtimes.py; live migrate seq 292; CLI refusal at a 182-char root]
- [x] wasmtime engine with fuel limit, epoch interruption (wall-clock timeout), memory cap (store limits)
      — shared engine + 10 ms epoch ticker, per-run deadlines [tests/test_sandbox.py: fuel/timeout/memory/concurrent]
- [x] WASI config: only the work dir (rw) + runtime stdlib (ro) preopened, no network, stdout/stderr captured
      in memory (capped, hashed in full), env scrubbed [tests/test_sandbox.py]
- [x] Every run is a ledger event: `exec.start` before, `exec.run` after (status, exit, trap code / exception
      type, fuel, sizes in attrs; argv, outputs, output hashes and error/trap messages in the salted payload);
      host errors and interrupts (Ctrl-C → `interrupted`) still close the run [live CLI runs seq 177–188;
      tests/test_sandbox.py; m_9dcf4876f55a41c1]

### Phase 2 follow-ups (non-blocking, found while verifying the sandbox — m_1a2d48f1ef1b45d6)
- [x] Ctrl-C during a run only takes effect at the run's timeout/fuel limit (the wasm call doesn't check
      Python signals; Ctrl-C at 0.5 s surfaced at 3.2 s with `timeout_s=3`) → SIGINT handler that ends the
      store's epoch deadline — done: per-run `_Watchdog` on wasmtime's epoch-deadline callback (~50 ms) stops
      the guest on Ctrl-C (main-thread runs only; handler restored) and enforces the timeout; `exec.run`
      records `interrupted` with the output so far, then KeyboardInterrupt is re-raised; falls back to the old
      single deadline if wasmtime-py's private bindings are missing. Changeset `c_302eaa8047234131`
      (high-risk) accepted 210/210 (gate.score seq 759), approved by the user, promoted at seq 766 (op
      `p_f5297d314baf`); a 60 s loop now stops in < 1 s; full suite 210 passed; live replay ok
      [tests/test_sandbox_interrupt.py; m_b82eaa0e0a794d91, gotchas m_3ef26a17b01841b0]. Not covered:
      Ctrl-Break, blocking host calls, MCP shutdown stopping a running guest
- [x] Review fixes for commit `04dd57c` (5 findings): (1) an exception raised by any signal handler
      during a run (e.g. SystemExit from a SIGTERM handler) used to escape into ctypes at the callback's
      first bytecode and be lost — now every Python handler is deferred during the run and called inside
      the watchdog's `try`; the run is recorded with that exception's type and the same exception is
      re-raised; late signals are delivered after the run; (2)+(3) only Python's default SIGINT handler is
      replaced — SIG_IGN, custom and C-level handlers keep their behaviour; (4) watchdog period shrinks
      near the deadline (timeout accurate to ~1 tick again); (5) test presser thread always joined.
      Changeset `c_c33b405c4a754724` (high-risk) accepted 219/219 (gate.score seq 841), approved by the
      user (seq 854), promoted at seq 857 (op `p_3f8f294eae2d`); full suite 219 passed; live replay ok,
      10 changesets, 0 violations [tests/test_sandbox_interrupt.py; m_41be2ebe7ecc4c7d, gotcha m_3f8eea1c33f647a0]
- [x] Two processes opening a brand-new OASIS home at once can fail with `database is locked`
      (ledger `connect()` / genesis, Phase 1 code); an existing home is fine — reproduced 12/120 failures
      (8 processes × 15 rounds) at `PRAGMA journal_mode=WAL` (SQLite ignores busy_timeout for the WAL switch),
      then a system-key `FileExistsError`. Fixed: `connect()` retries the WAL switch with backoff (30 s
      deadline → `LedgerError`); keys published whole (temp + hard link, O_EXCL fallback) and shared via
      `KeyStore.load_or_create` (genesis + registration); `enter` accepts losing a same-name registration race.
      Changeset `c_c2b48d36f4554297` (normal risk) accepted 228/228, promoted at seq 905 (op `p_c8a1706ab447`);
      race now 240/240 (12 × 20); full suite 228 passed; live replay ok, 11 changesets, 0 violations
      [tests/test_concurrent_home.py; m_9dcf70ac2c734691]
- [x] Quarantined runtime installs (`.q-*`, ~76 MB each) are kept forever → audited `oasis runtime prune`
      — done: `oasis runtime prune [--dry-run]` deletes only `.q-*` trees and `.t-*` temp trees older than
      1 h (an install may still be extracting; the runtimes root can be shared) directly under the runtimes
      root; never the pinned install (current or legacy name), unpinned installs (listed as `kept`), files,
      or links/junctions (links inside a pruned tree are removed, not followed); read-only files handled.
      `runtime.prune.start` (targets, sizes, link to each `runtime.quarantine`) is recorded before deleting,
      `runtime.prune` (removed, failed, bytes freed) after; dry runs and no-op prunes record nothing.
      Changeset `c_f5474b6c294f4573` (high-risk) accepted 239/239 (gate.score seq 947), approved by the
      user (seq 954), promoted at seq 957 (op `p_ca4484767e40`); full suite 239 passed; live replay ok,
      12 changesets, 0 violations; live dry run: nothing to prune [tests/test_runtime_prune.py; m_8aa678aed5234687]
- [x] Test suite ~70 s (was ~10 s before L2): each real runtime install costs ~10 s (cold hashing) →
      consider a persistent per-user test runtime — done. Measured causes: Defender scans each NEW .py/.js
      file on first open (~10 s per fresh 594-file tree), `file_sha256` chunked reads (1.3 s vs 0.44 s per
      full verify with `hashlib.file_digest`, also in production), and a fresh RSA key in every `FakeTSA`
      (~25 s of setup). Fixed: `file_digest`; `wasi_install` uses a persistent `<OASIS cache>/test-runtimes`
      (`OASIS_TEST_RUNTIMES=<dir>|fresh`), fully re-verified each session and at session end; install /
      tamper / quarantine / migration tests use a 5-file `fake_runtime`; real pins checked from the zip in
      memory; one fake-TSA key per process. Changeset `c_16304f686bef47a1` (high-risk) accepted 241/241
      (gate.score seq 1003; gate 435 s → 247 s), approved by the user (seq 1010), promoted at seq 1013 (op
      `p_011e2683d6ae`); full suite 241 passed in 90 s (was 140-363 s); live replay ok, 13 changesets,
      0 violations [tests/conftest.py, tests/test_runtimes.py; m_c20025820b96413b]. Remaining time is
      inherent (gate subprocess runs, MCP subprocesses, WASM sandbox runs, concurrent-home race)
- [x] Review fixes for commits `6325ac6` (prune) and `bc09812` (test speed), from two independent
      sub-agent reviews: (1) POSIX: the read-only retry chmod-ed THROUGH a symlink (an outside 0o600 file
      became 0o200) and retried os.open with one argument (TypeError escaped the prune) — now POSIX
      directories are made writable first without following links, and Windows retries only
      unlink/rmdir after clearing that entry's own read-only bit; (2) Python 3.11 has no isjunction:
      junctions went undetected and a junction loop hung planning — links now detected from lstat
      (S_ISLNK / reparse-point attribute); (3) `.t-*` age now = newest mtime anywhere in the tree;
      (4) the `runtime.prune` outcome is always written (exceptions, Ctrl-C → `interrupted`);
      (5) `install()` re-checks a broken install before quarantining (another installer may have
      repaired it); tests: fake runtime zip has directory entries + extraction test (real archive
      extraction was no longer covered), shared-runtime test accepts `installed concurrently`
      (flaky with two sessions), damage found at session start is a warning and leftovers are pruned.
      Not done: replay flagging a `runtime.prune.start` with no outcome if that ledger append fails.
      Changeset `c_c2bfe706326e4f5a` (high-risk) accepted 251/252 (the POSIX-only test is skipped on
      Windows; gate.score seq 1120), approved by the user (seq 1128), promoted at seq 1131 (op
      `p_28255bd8a693`); full suite 251 passed, 1 skipped (92 s); live replay ok, 14 changesets,
      0 violations [tests/test_runtime_prune.py, tests/test_runtimes.py; m_2720e3f4b6d249f0]
- [ ] Default fuel 2e9 is tight for odd calls (`os.listdir('/')` alone ≈ 2.1e9) → revisit with gate workloads

### Overlay & Changeset — `src/oasis/exec/overlay.py`, `changeset.py`, `paths.py`, `gate.toml`
- [x] Copy-on-write overlay of the targeted files; real files untouched — `.oasis/overlays/<id>/` holds only
      the new contents (content-addressed blobs) + a manifest whose sha256 is in the ledger; `materialize`
      builds snapshot + changes elsewhere, re-checking base, blob and manifest hashes; partial trees removed
      [tests/test_changeset.py; live c_f8915141c95e4d9f materialized: 50 files, real repo unchanged]
- [x] Changeset model: author agent, file changes, agent-written tests, risk flag — full-file changes with
      base/new sha256; stale, no-op and oversized changes refused; risk from the REAL repo's `gate.toml`
      (a changeset cannot weaken its own rules); `change.submit` + `change.materialize` audited, paths and
      unified diff in the payload only [tests/test_changeset.py; m_dda453e57df8429f]
- [x] Path safety: reject `..`, absolute paths, symlinks out of the overlay, writes to `.oasis/` — also `.git`,
      `.venv`, drive letters, backslashes, Windows device names / trailing dots / ADS, case-insensitive
      duplicates, symlinks and junctions anywhere along the path [tests/test_changeset.py: 20 bad paths]
- Gate prerequisite found while dogfooding: tests in a materialized tree import the REAL `src/` (editable
  install) unless `PYTHONPATH=<tree>/src`; the host runner must set it and assert `oasis.__file__` is in the
  tree [m_311a7c83d9094309; full suite passed in the copy with it: 141 in ~80 s]

### Gate — `src/oasis/exec/gate.py`
- [x] Score = required tests passed ÷ total, baseline tests (not written by the agent) always included —
      base run (cached as `gate.baseline` by tree digest) + change run of the full baseline suites;
      skips on both runs excluded, agent skips count as not passed; exact Fraction comparison
      [tests/test_gate.py; m_9132cb1b257045c6]
- [x] Hard gates independent of score: no writes outside overlay (`repo_modified`), limits respected
      (`timeout`, `runner_error`), no new baseline failures (`baseline_regression`, incl. skipped/missing),
      plus `wrong_code` (import check: package must come from the tree), `stale_base`, `no_tests`, `interrupted`
- [x] `gate.score` ledger event with per-test results; < 90 % → rejected and recorded — `gate.start` →
      `gate.score` (verdict/score/counts/hard failures in attrs, per-test ids in the payload)
      [live: c_7c6f22a64a5c4715 accepted 159/159 (seq 364); c_538a1654b188418a rejected 113/158 with 45
      regressions, cached base, 1 min]

### Promotion — `src/oasis/exec/promote.py`
- [x] Atomic apply (backup → write temp → rename), rollback on failure, `change.promote` ledger event —
      only the gate-accepted snapshot (repo digest must equal the gate's base digest); lock + journal written
      before any repo write; failure/Ctrl-C restores and records `change.promote.failed`; process death →
      `oasis change recover` [tests/test_promote.py incl. a real os._exit mid-commit; CLI run on a scratch repo]
- [x] High-risk changesets go to a pending-approval state (stub for the L6 queue) — `change.pending_approval`
      (CLI exit 4); `oasis change approve` only from a real console (NUL/pipes refused), not by the author,
      with a reason and typed id → `change.approve`. Stub limit: an agent could register a second identity
      (RBAC is Phase 6) [m_12a06841bb584002]
- [x] `oasis change rollback <id>` restores the backup, audited — refuses if files changed since promotion

### Interfaces
- [x] MCP tools: `sandbox_run`, `changeset_submit`, `changeset_status`, `changeset_promote` — plus
      `changeset_score` (gate in a background thread; `changeset_status(wait_s=...)` waits for it). No approve
      tool. OASIS refusals now reach MCP clients as ToolError messages (also the memory tools). Built through
      the gate: changeset `c_a571d48bb86e492e` accepted 172/172 (5m26s), promoted at seq 492 (op
      `p_fc16199a3b37`) [tests/test_mcp_l2.py; real server lists all 5 tools; design m_fa5059b9665249d3]
- [x] Review fixes for commit `8e87519`: bounded sandbox read-back, seed file/folder clash, fuel=0, refusal
      classes, host error detail hidden, no re-scoring promoted/rolled-back changesets (`Gate.check_scorable`),
      gate cancel at server shutdown (recorded as `interrupted`), failed thread start, linked folders listed.
      Changeset `c_662f283f94f144c1` (high-risk: gate.py) accepted 188/188 (gate.score seq 561), approved by
      the user, promoted at seq 572 (op `p_190078c1ae6d`) [tests/test_mcp_hardening.py; design m_bbb25ae7cbf74b27]
- [x] CLI: `oasis exec run`, `oasis change submit|status|promote|rollback` — done: `oasis exec run`,
      `oasis runtime fetch|install|list|verify`, `oasis change submit|show|list|materialize|score|status|
      promote|approve|rollback|recover` — all done
- [x] Replay covers exec/gate/promote events (state digest includes changeset projection) — new
      `exec/projection.py` rebuilds every changeset, gate run, sandbox run and promote/rollback from ledger
      attrs alone (erasure-stable digest); `next_state` is the one lifecycle definition, shared with
      `Promoter.status`. Replay reports lifecycle violations (no accepted gate, self-approval, unapproved
      high-risk, scoring after promotion, unmatched/foreign closes, unknown changesets), lists open operations,
      and at the head compares live `Promoter.status` per changeset and checks overlay + backup manifests
      against the ledger. Changeset `c_160b2e160a564a63` (high-risk) accepted 198/198 (gate.score seq 633),
      approved by the user, promoted at seq 641 (op `p_bcc0c8490887`). Live `oasis audit replay`: ok, 7
      changesets, 0 violations, nothing open, live matches, 5 backups intact; full suite 198 passed
      [tests/test_replay_exec.py; design m_e84ac175c38743e5, superseded by m_f08f3161217a43a5]
- [x] Review fixes for commit `ec999f6`: erased submit payload skipped (not an overlay problem), live states
      read up to replay's head (no false mismatch while a gate finishes), malformed ids → `malformed_entry`
      violations instead of crashes, `op_id` validated before use as a folder name, only real erasures count as
      skipped, stale-lock `change.recover` → `abandoned_operations`, unmatched closes leave the real start open.
      Changeset `c_5c2b2a3439324137` (high-risk) accepted 204/204 (gate.score seq 691), approved by the user,
      promoted at seq 698 (op `p_5a96e3ffed32`). Live replay: ok, 8 changesets, 0 violations, 8 overlays and
      6 backups intact; full suite 204 passed [tests/test_replay_exec_hardening.py; m_f08f3161217a43a5].
      Known gap (pre-existing): memory replay's `live.sync()` syncs to the current head, not replay's

### Tests (exit criteria)
- [x] Escape attempts blocked: read outside preopen, path traversal, symlink escape, network, fuel bomb, memory bomb, infinite loop
      [tests/test_sandbox.py — also junction escape and writes to read-only /lib; full suite 140 passed in ~76 s]
- [x] Gate rejects a changeset scoring 89 %; accepts at 90 %; hard gate overrides a 100 % score
      [tests/test_gate.py: 89/100 rejected, 90/100 accepted, 100 % with a vanished baseline test rejected;
      real host runs: 9/10 accepted, 9/11 rejected]
- [x] Promotion atomic under simulated crash; every step in the ledger; replay still equals live
      [tests/test_promote.py: injected failure + subprocess os._exit(9) mid-commit → recovered byte-for-byte;
      submit→gate.start→gate.score→change.promote.start→change.promote; replay ok; full suite 168 passed]
- [~] Container fallback for native PowerShell/bash scripts — **deferred** by the user (2026-12-25) to the first
      phase that needs native scripts (Phase 3 parsers at the earliest; tracked there). Not an exit criterion; nothing
      in Phase 2 runs native scripts. Machine state: no Docker; WSL2 Ubuntu present but not isolated by default
      (/mnt/c automount, Windows interop, shared network) → a WSL runner would be partial isolation, Docker real
      isolation. Ask the user before creating a distro or requiring Docker [m_f89be96b915440bb]

### Dogfood switch-over
- [x] First OASIS change promoted through its own gate (record the changeset id here) — `c_7c6f22a64a5c4715`
  (adds `tests/test_gate_toml.py`): first refused for drift, re-scored accepted 169/169, promoted at ledger
  seq 421 (op `p_7030e45ebb1b`)
- [x] CLAUDE.md updated: changes to OASIS code go through `changeset_submit` → gate → promote — itself shipped
  as changeset `c_443172e780bd4ed3` (high-risk): accepted 169/169 (gate.score seq 429), approved by human
  operator `Jeremy` at seq 437, promoted at seq 442 (op `p_c0625b18602b`); `oasis audit verify` clean.
  The MCP tools exist since `c_a571d48bb86e492e`; the CLI workflow still works.

---

## Phase 3 — L3 Ingestion & File Library

Exit: library + parsers for PDF, DOCX, XLSX, CSV, EML; exercises graded. Dogfood: OASIS's own docs are the first corpus.
- [x] Content-addressed, read-only ingest (`ingest.file` ledger event, sha256 identity, dedup) — changeset c_acf518b4b93f4943, promoted seq 1182, 269/269 tests [tests/test_ingest.py]
- [x] Library hierarchy `library/<family>/<ext>/` incl. `unknown/<ext>/`; archives unpacked into own entries — changeset c_acf518b4b93f4943, promoted seq 1182 [src/oasis/ingest.py]
- [x] Parsers run inside the L2 sandbox; emit text, structure, locators (page / cell / line) — changeset c_6d73273baa134e73, promoted seq 1190, 280/280 tests [src/oasis/parsers/, src/oasis/parse.py]
- [ ] Container runner for native PowerShell/bash scripts, if any parser or exercise needs one (deferred from
      Phase 2; decide WSL vs Docker with the user first) [m_f89be96b915440bb]
- [x] Parsers: PDF, DOCX, XLSX, CSV, EML (then ODT, XLS, MSG, images/OCR) — changeset c_6d73273baa134e73, promoted seq 1190 [src/oasis/parsers/]
- [x] Training ground: graded exercises per file type with ground truth; scores ledgered; winning approaches stored as `procedure` memories — changeset c_d908a8c9951546ac, promoted seq 1198, 296/296 tests [src/oasis/training.py, tests/test_training.py]
- [ ] Ingest PLAN.md, CLAUDE.md, TASKS.md and a sample SME corpus

## Phase 4 — L4 Intelligence Layer

Exit: cited answers only; reconciliation finds seeded discrepancies. Dogfood: Wayfinder answers questions about the OASIS codebase with citations.
- [ ] SME ontology: Party, Invoice, PurchaseOrder, Contract, Payment, Account, LineItem, Document + relations
- [ ] Extraction into the graph, every fact → document hash + locator
- [ ] Cited retrieval: answers without sources are refused
- [ ] Reconciliation (invoice ↔ PO ↔ payment ↔ bank line), rule + fuzzy matching, discrepancy reports citing both sides
- [ ] Pattern recognition: rank procedures by scored outcomes from L2/L3

## Phase 5 — L5 Model adapters

Exit: a local model and the Claude API both run the Phase 3 exercises under their own names.
- [ ] Claude API / Agent SDK runner
- [ ] OpenAI-compatible adapter (Ollama, llama.cpp, vLLM)
- [ ] Cross-process identity isolation per agent (closes the "same-process identity" limit)
- [ ] Side-by-side model comparison on the graded exercises

## Phase 6 — L6 Governance & Operations

Exit: approval queue, RBAC, WORM backend, key rotation. Dogfood: operator role used for every promotion.
- [ ] Human-oversight approval queue (consumes Phase 2 high-risk changesets)
- [ ] RBAC: agent, operator, auditor
- [ ] Retention policy for redactable payloads (ledger never deleted)
- [ ] WORM / object-lock ledger backend
- [ ] Key rotation; OS keyring / HSM keys
- [ ] Two independent TSAs anchoring each checkpoint; qualified (eIDAS) TSA option
