# OASIS — Agent Runtime Environment for SMEs

**Status:** Phase 1 (Trust Kernel + Memory Engine) in build · **Last revised:** 2026-12-21 · **First resident agent:** Wayfinder (Claude, via Claude Code)

---

## 1. Vision and problem

Small and medium enterprises want AI agents to do real work — finding documents, reconciling invoices against purchase orders, cross-referencing contracts — but adoption stalls for three reasons:

1. **Disparate files.** Business knowledge lives in PDF, DOCX, XLSX, CSV, EML/MSG, scanned images, and exports from a dozen line-of-business tools. Agents dropped cold into that mess fail.
2. **No trust.** Nothing an agent does is recorded in a form an auditor, regulator or owner can verify. The EU AI Act makes that a legal problem, not just a comfort problem.
3. **No safe place to learn.** Agents change real files without proving the change works, and forget what they learned the moment a session ends.

Today's AI coding assistants fail for the same reasons — not because of model limits, but because of artificial constraints:

| Gap | What OASIS provides |
|---|---|
| No persistent memory across sessions | **Memory Engine** — a knowledge graph plus episodic, semantic and procedural memory, rebuilt from the audit ledger |
| Cannot execute or test what they suggest | **Execution Engine** — a WASM sandbox; every change scores ≥ 90 % before it may touch real files |
| Limited real-time understanding of the codebase / corpus | **File Library + Ingestion** — every file content-addressed, organised by type, parsed into the graph |
| No awareness of runtime environments | The sandbox exposes the target environment (overlay of real files, declared toolchain, resource limits) |
| No learning from actual outcomes | **Intelligence Layer** — scored outcomes become procedural memories that rank future approaches |

**OASIS is an agent testing and training environment.** Agents enter, choose a name, are given the business's documents, and practise on them in the sandbox — learning each file type, being graded, and only graduating to real changes when they score well. Every action is signed, chained, timestamped and replayable.

**Agent-agnostic.** OASIS speaks MCP and a plain Python/CLI API. It is tested first with Claude; local models and other foundation models join once the environment is battle-tested.

---

## 2. Architecture

```
                         ┌──────────────────────────────────────────────┐
  Agents (Claude, local  │  L5  Model adapters: MCP · Claude API/SDK ·   │
  models, sub-agents)  ─▶│      OpenAI-compatible local endpoints        │
                         └──────────────────────┬───────────────────────┘
                                                │ every call carries an agent identity
  ┌─────────────────────┬───────────────────────┼─────────────────────────┐
  │  L1 Memory Engine   │  L2 Execution Engine  │  L4 Intelligence Layer  │
  │  knowledge graph,   │  wasmtime sandbox,    │  ontology, extraction,  │
  │  episodic/semantic/ │  copy-on-write file   │  cited retrieval,       │
  │  procedural memory, │  overlay, 90 % gate,  │  reconciliation,        │
  │  hybrid retrieval   │  promotion            │  pattern recognition    │
  ├─────────────────────┴───────────┬───────────┴─────────────────────────┤
  │  L3 Ingestion & File Library: library/<family>/<ext>/…, parsers in    │
  │     the sandbox, graded training exercises per file type              │
  ├────────────────────────────────────────────────────────────────────────┤
  │  L0 Trust Kernel: identity (self-chosen names, Ed25519 keys) ·        │
  │     append-only hash-chained ledger · RFC 3161 anchors · replay ·     │
  │     auditor export                                                    │
  ├────────────────────────────────────────────────────────────────────────┤
  │  L6 Governance & Ops: human-oversight queue, kill switch, RBAC,       │
  │     retention, WORM storage, key rotation, redundant TSAs             │
  └────────────────────────────────────────────────────────────────────────┘
```

### L0 — Trust Kernel (the foundation everything else stands on)

**Identity.** Each agent and sub-agent chooses its own name when it enters OASIS (`^[A-Za-z][A-Za-z0-9_-]{2,31}$`, unique ignoring case, immutable, reserved names refused). Registration creates an Ed25519 key pair; the public key is recorded in the ledger, so every later action is provably that agent's. Sub-agents register with a `parent`, so delegation chains are visible. Lifecycle events: `agent.register`, `agent.enter`, `agent.exit`, `agent.suspend`.

**Audit ledger.** Every agent action — reads included — becomes a ledger entry:

```
seq · entry_id · ts (UTC, µs) · agent · key_fpr · session_id · action ·
payload_hash · payload_size · prev_hash · entry_hash · signature · schema_v
```

- `entry_hash = SHA-256(canonical JSON of the entry without hash/signature)`; `prev_hash` links each entry to the one before it, back to a genesis entry signed by the OASIS instance key.
- `signature = Ed25519(agent key, entry_hash)`.
- Storage is SQLite with triggers that abort any `UPDATE` or `DELETE`; appends are serialised with `BEGIN IMMEDIATE` so many processes can write safely.
- **The ledger stores hashes, not content.** Payloads live in a separate content-addressed payload store. This is how an immutable ledger coexists with GDPR Art. 17: personal data can be erased from the payload store through an audited `privacy.erase` event, and the chain still verifies — the auditor sees that something existed, who erased it, when and why.

**RFC 3161 timestamps.** Every entry is chained and signed the moment it happens. At checkpoints (every 100 entries, every 10 minutes, at session end, or on demand) the current chain head is sent to an RFC 3161 Timestamp Authority. Because the chain links every earlier entry, one anchor proves that *all* prior entries existed at that time and have not changed since. Only a SHA-256 hash leaves the machine. Primary TSA: DigiCert; fallback: FreeTSA; both configurable. If no TSA is reachable, anchors queue and retry. Each anchor is saved as `.tsq`/`.tsr` so auditors can verify with `openssl ts -verify`, without trusting OASIS code.

**Replay.** `oasis audit replay` verifies every hash, link, signature and anchor, then **rebuilds the memory state from the ledger alone** into a scratch database and compares its digest to the live state. A match proves the live state is exactly the product of the recorded actions. `oasis audit export` produces a self-contained bundle (ledger JSONL, payloads, agent public keys, anchors, a standalone verifier script and instructions) for outside auditors.

### L1 — Memory Engine

The memory database is an **event-sourced projection of the ledger**: a write is validated, recorded in the ledger, and only then applied. If the process dies between the two, the projection catches up from the ledger on next start. Replay uses the very same `apply` function.

- **Memory kinds:** `fact`, `episode`, `decision`, `procedure`, `observation`.
- **Provenance is mandatory.** Every memory carries sources (`uri`, `sha256`, `locator` such as page/cell/line). A memory without an external source is sourced to its own ledger entry — the agent and moment that asserted it.
- **Knowledge graph:** entities, typed relations (with their own sources), and mentions linking memories to entities.
- **Hybrid retrieval:** SQLite FTS5 (BM25, porter stemming) combined with graph boost, recency decay and confidence. Every result returns its score breakdown and its sources. Vector embeddings plug in through an `Embedder` interface (Phase 1.5, optional extra).
- **Nothing is silently lost:** memories are superseded or retracted, never overwritten; only audited erasure removes content.

### L2 — Execution Engine (Phase 2)

- A CPython WASI build runs under **wasmtime** with fuel and epoch limits, a memory cap, no network, and a **copy-on-write overlay** of the real files the change targets.
- An agent submits a **Changeset** (file diffs) plus a test suite. **Score = required tests passed ÷ total.** The suite must include baseline tests the agent did not write (so it cannot grade its own homework), and hard gates (no writes outside the overlay, resource limits respected, no new failures in baseline) apply regardless of score.
- **Score ≥ 90 % → promotion**: the overlay is applied to the real files with a backup and a ledger event. Below 90 % → rejected, with the run recorded. Changes marked high-risk go to the human approval queue (L6) even when they pass.
- **Limit:** native PowerShell/bash scripts cannot run in WASM. These will use a container fallback (Windows Sandbox / Docker) behind the same gate.

### L3 — Ingestion & File Library (Phase 3)

- Every incoming file is hashed and stored once, read-only, in a **hierarchical library organised by type**:

  ```
  library/
    documents/{pdf,docx,odt,txt,md}/
    spreadsheets/{xlsx,xls,csv,ods}/
    email/{eml,msg}/
    images/{png,jpg,tiff}/          (OCR candidates)
    data/{json,xml}/
    archives/{zip}/                 (unpacked into their own entries)
    unknown/<ext>/
  ```

- Parsers run **inside the sandbox** (business documents are untrusted input) and emit text, structure and locators.
- **Training ground:** for each file type, graded exercises (extract these fields, find this clause, total this column) scored against ground truth. Agents practise until they meet the bar; what worked is stored as procedural memory.

### L4 — Intelligence Layer (Phase 4)

- **SME ontology:** Party, Invoice, PurchaseOrder, Contract, Payment, Account, LineItem, Document — with relations such as `invoices`, `pays`, `references`, `supersedes`.
- **Extraction** into the knowledge graph, each fact pointing to a document hash plus locator.
- **Cited retrieval:** every answer lists its sources; an answer without sources is refused, not returned.
- **Reconciliation & cross-referencing:** rule-based and fuzzy matching (invoice ↔ PO ↔ payment ↔ bank line), with discrepancy reports that cite both sides.
- **Pattern recognition:** scored outcomes from L2/L3 rank approaches, so agents learn which procedures actually work for this business.

### L5 — Model adapters (Phase 5)

MCP server (Claude Code, Claude Desktop, any MCP client) · Claude API / Agent SDK runner · OpenAI-compatible endpoints for local models (Ollama, llama.cpp, vLLM). All adapters share the same identity and audit path — no adapter can act without a name.

### L6 — Governance & Operations (Phase 6)

Human-oversight approval queue and kill switch (`agent.suspend`) · role-based access (agent, operator, auditor) · retention policy · WORM/object-lock storage backend for the ledger · key rotation and HSM/OS keyring keys · two independent TSAs.

---

## 3. Compliance mapping

OASIS is built to the standard of a **high-risk system under the EU AI Act** from day one, whether or not a given SME use case is legally high-risk.

| Requirement | Where OASIS meets it |
|---|---|
| Art. 12 — automatic recording of events over the system's lifetime | L0 ledger: every action, including reads, signed and chained; Claude Code hooks capture tool use |
| Art. 19, Art. 26(6) — keep logs at least six months | Ledger entries are never deleted; retention policy governs only redactable payloads |
| Art. 13 — transparency, information to deployers | Every output names the acting agent and its sources |
| Art. 14 — human oversight | Approval queue for promotions, `agent.suspend` kill switch, human prompts logged |
| Art. 15 — accuracy, robustness, cybersecurity | 90 % gate, sandbox isolation, signatures, external timestamp anchors |
| Art. 9, 17, 72 — risk management, QMS, post-market monitoring | This plan, phase exit criteria, ledger analytics over outcomes |
| GDPR Art. 17 — erasure | Hashes in the ledger, content in a redactable payload store; erasure is itself audited |

---

## 4. Roadmap and the dogfood loop

Each layer is built, installed into the Claude Code environment that is building OASIS, and **used to build the next layer**. If a layer is not good enough to build OASIS with, it is not good enough to ship.

| Phase | Builds | Exit criteria | How it is dogfooded |
|---|---|---|---|
| **1** | L0 Trust Kernel + L1 Memory Engine, MCP server, CLI, Claude Code hooks | Tests pass incl. tamper detection and replay-equals-live; recall p95 < 50 ms at 10 k memories; live RFC 3161 anchor verifies with OpenSSL | Wayfinder registers; every tool call lands in the ledger; design decisions are stored as memories and recalled in later sessions |
| **2** | L2 Execution Engine | Sandbox escapes blocked in tests; gate rejects < 90 %; promotion is atomic and audited | All further changes to OASIS's own code pass through the gate |
| **3** | L3 Ingestion & File Library | Library + parsers for PDF, DOCX, XLSX, CSV, EML; exercises graded | OASIS's own docs and a sample SME corpus are the first inputs |
| **4** | L4 Intelligence Layer | Cited answers only; reconciliation finds seeded discrepancies | Wayfinder answers questions about the OASIS codebase with citations |
| **5** | L5 adapters | A local model and the Claude API both run the Phase 3 exercises under their own names | Compare models on the same graded exercises |
| **6** | L6 governance | Approval queue, RBAC, WORM backend, key rotation | Operator role used for every promotion |

---

## 5. Honest limits

- **Tamper-evident, not tamper-proof.** Chaining, signatures and external anchors make any alteration *detectable*. Preventing someone with disk access from destroying the ledger needs WORM storage (Phase 6).
- **Keys on disk.** Phase 1 stores agent keys as files under `.oasis/keys/`. Production needs an OS keyring or HSM.
- **Same-process identity.** Inside one MCP server process, OASIS cannot cryptographically tell two callers apart; it relies on session tokens. Cross-process isolation per agent arrives with L5.
- **WASM coverage.** Native shell scripts need the container fallback in L2.
- **Vectors.** Phase 1 retrieval is lexical + graph; semantic vectors are an interface only until Phase 1.5.
- **Public TSAs** are rate-limited and best-effort; production deployments should use a qualified TSA (eIDAS) under contract.
