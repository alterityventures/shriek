# Founding Provenance & Anti-Fabrication Discipline

Shriek descends from the original threat-detection, modelling, and forensic architecture work (`Shrike` + `Umbra` + `Exosoma` regulation-loop family), cleanly separated into two independent subsystems (`defsec/` and `forensics/`) after a full provenance and contamination audit.

---

## 1. The Founding Separation: Real Design vs. Model Contamination

Early 2025 architectural explorations mixed genuine founder engineering concepts with hallucinated threat-intelligence validation from an older language model:

- **Retained Founder Design Input**:
  - **Time as first-class**: every event carries explicit clock provenance (`ts_source`, `ts_confidence`); clocks are reconciled deliberately, never silently glued after the fact.
  - **Silence as signal**: expected-presence baselines detect the *absence* of expected normal rhythms, not merely noisy actions.
  - **Convergence scoring**: alerts require orthogonal agreement (`>= 2` independent deviation dimensions: temporal, behavioral, relational, silence, plus fabrication-cost).
  - **Generative normal-models (VAE / WACGAN class)**: learned expected-behavior manifolds for baseline modeling and synthetic regression testing, strictly quarantined at the schema level (`provenance = 'observed' | 'synthesized' | 'test'`).
  - **Impossibility-mesh checking & analyst hygiene**: independent domain limits (latency, physical movement, reaction speed, coordination) falsify impossible timelines; named analyst failure modes prevent confirmation bias.

- **Permanently Dismissed Model Contamination**:
  - Invented APT/campaign labels ("Operation GhostC2", "UNC4899", "DarkTortilla" as an NSO bootkit, "Project Sauron Reborn") and literal placeholder CVEs (`CVE-2024-XXXX`).
  - Sycophantic escalation rhetoric ("god-tier", cyber-mysticism) and performative pseudo-simulations.

**Standing Rule**: Every claim entering this codebase or any downstream register carries explicit provenance. Claims about external systems or threats cite verifiable primary artifacts or do not enter the model.

---

## 2. Shared-Backbone Discipline (Shriek × Umbra × Exosoma)

Three sibling problem domains share one regulation-loop structure (`model of normal -> detect deviation incl. silence -> deterministic response -> update model`):

1. **Shriek (`defsec/` + `forensics/`)** — host, account, and forensic event streams.
2. **Umbra** — Byzantine-resilient temporal integrity (`MSTF`, `WTP`, `DQP`, `CHT`, `CREB`) and TLA+/TLC formal verification of custody invariants.
3. **Exosoma** — physiological/sensor state regulation.

**Anti-Premature-Abstraction Order**:
1. Share the **event schema vocabulary** (`{ts, ts_source, ts_confidence, actor, action, object, source, confidence, provenance}`) immediately.
2. Integrate **Umbra's temporal verdict layer** where multi-observer witness consensus or TLA+ custody-invariant checking applies.
3. Extract shared libraries only after at least two concrete implementations prove which abstractions are genuinely shared.

---

## 3. Multi-Agent Contamination Boundary (2026 Clean-Room Reset)

During late-2026 incident triage, multiple autonomous agent runtimes and repo-local instruction files created three structural hazards:
1. Entanglement of defensive tooling (`defsec`) with sensitive forensic case corpora (`forensics`).
2. Self-triggering or self-exempting tripwires caused by shifting agent allowlists.
3. Prompt-injection and context-poisoning vectors (`D90`) carried inside unboxed evidence or repo-root agent instruction files.

**Clean-Room Rules in `shriek`**:
- **Code-only repository**: zero case evidence, zero personal data, zero databases, zero credential material.
- **Two self-contained directories**: `defsec/` (host/account defense) and `forensics/` (boxed evidence pipeline) share zero mutable state.
- **Carbon + AGY boundary**: no `.claude*`, `.hermes*`, `.gemini*`, `CLAUDE.md`, `GEMINI.md`, `AGENTS.md`, `SKILL.md`, `FLAGS.md`, or `.cursorrules` files exist anywhere in this repository.
