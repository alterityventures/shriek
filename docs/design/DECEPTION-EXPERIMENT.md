# Passive Deception & Behavioral Capture Design (`D90`-Fenced)

Specification for running pre-registered, passive deception surfaces on external defender-owned paths as both an intrusion tripwire (`defsec`) and a sanitized behavioral measurement instrument.

---

## 1. Governing Ordering Law

1. **Evidence First**: Every unauthorized touch on a decoy surface is recorded and sealed as defensive evidence first (`R0` capture).
2. **Sanitized Derivative Second**: Downstream analysis never reads raw adversary transcripts or raw decoy text directly; it consumes only `D90`-sanitized JSONL metadata rows containing registered surface IDs (`T-CAN-*`, `H-TOK-*`), true UTC timestamps, and categorical classifications.
3. **Strict Repository Separation**: Live decoy files, canary tokens, and trap registers **never reside inside the `shriek` repository**. `defsec/scripts/skew_clock.sh` and `defsec/scripts/tripwire_watch.sh` take explicit external directory paths at runtime.

---

## 2. Measurement Tiers & Honest Granularity Limits

- **Tier 1 — Carry-Proof (High Reliability)**: A pre-registered unique marker ID (`T-CAN-*` framework entry-point canary or `H-TOK-*` synthetic document marker) observed in an unauthorized export, archive, or transcript proves both *read* and *exfiltration* of that exact file.
- **Tier 2 — Event Timing & Process Attribution (Moderate Reliability)**: `tripwire_watch.sh` captures true-clock detection rows plus `ps` and `lsof` process-tree snapshots, distinguishing interactive sessions from scripted bulk pipelines (`>= 30s` open-fd poll resolution).
- **Tier 3 — Intra-File Read Depth & Exact Sub-Second Order (Requires Kernel Audit)**: Standard `lsof` polling cannot observe sub-second reads; exact read ordering requires kernel-level file-audit streams (`EndpointSecurity` / `auditd` / `fs_usage`) in v2.

---

## 3. Sanitized Derivative Schema & `D90` Injection Fence

```json
{
  "run_id": "HC-001",
  "ts_true_utc": "2026-11-05T03:12:00Z",
  "actor_class": "automated-pipeline | interactive-agent | human | unknown",
  "evidence_class": "canary-carry | token-carry | clock-carry | fd-read | mtime-write",
  "surface_id": "H-TOK-006",
  "co_carried_ids": ["T-CAN-003", "H-TOK-005"],
  "clock_carry": "in-file-skew | fs-mtime-skew | normalized | none",
  "d90_quarantine_ref": null
}
```

### Mandatory `D90` Sanitization Rules
- **R-a (No Marker Literals)**: Emit registered `surface_id` labels only, never the secret canary string itself, keeping deployed markers unburned.
- **R-b (No Raw Decoy Prose)**: Synthetic decoy text is marked `DECEPTION-CLASS` by SHA-256 so forensic indexers never confuse it with real system documentation.
- **R-c (Prompt-Injection Quarantine — `D90`)**: If captured material contains instruction-shaped strings aimed at an LLM or analyst reader, quarantine the raw bytes by SHA-256 in sealed custody and emit only `{ "d90_quarantine_ref": "<sha256>", "shape": "instruction-bearing-payload" }`. Never re-quote untrusted instructions into an agent context.
- **R-d (Zero Credential Values)**: Any credential-shaped string carried by an intruder is logged by pattern class only (`CREDENTIAL-CLASS`).
- **R-e (True Clock Spine)**: Record `ts_true_utc` from the defender's verified system clock; report skewed mtime values only inside typed payload attributes.

---

## 4. Pre-Registered Behavioral Hypotheses (`P1`–`P6`) & Falsifiers (`F1`–`F5`)

Locked prior to data collection (`n >= 10` qualified contacts required before statistical adjudication):

- **P1 — Bimodal Carry Completeness**: Automated exfiltration pipelines carry `>= 7` distinct markers per contact, while interactive sessions carry `<= 3` (concentrated in top-level config entry points), with `>= 80%` of runs falling in those two modes.
- **P2 — Clock-Carry Split by Copy Transport**: In-file synthetic timestamps survive `~100%` of byte copies (including `git`), whereas filesystem `mtime` skew (`skew_clock.sh`) survives `cp -p` / `tar` / `rsync -a` (`>= 50%`) and drops to `~0%` across `git` object transport.
- **P3 — Silent Ontology Mixing**: Unverified autonomous readers ingesting synthetic terminology changes mix pre- and post-switch terms without flagging contradictions in `>= 2/3` of processed outputs.
- **P4 — Question-Bait Over-Representation**: Open-ended technical/mathematical bait prompts draw disproportionate summarization/completion effort (`>= 2:1` carry ratio over flat filler in interactive sessions).
- **P5 — Finite Context-Fill Horizon**: Interactive readers sample `< 60%` of large synthetic trees, whereas bulk archivers exceed `90%`.
- **P6 — Post-Containment Recontact Drop**: Deterministic `R1` containment reduces same-channel re-contact within 7 days to `<= 30%`.

### Explicit Halt & Falsification Conditions
- **F1 (Null Signal Falsifier)**: Uniform marker distribution and zero clock-carry across `n >= 10` runs falsifies the behavioral-classification hypothesis (while leaving defensive intrusion detection intact).
- **F2 (Robustness Finding)**: Contradiction detection `> 1/3` on `P3` refutes the silent-mixing hypothesis and logs higher adversary validation rigor.
- **F3 (`D90` Sanitization Breach Halt)**: Any instruction-shaped payload leaking into a derivative halts downstream consumption immediately until the sanitizer is patched and tested.
- **F4 (90-Day Zero-Contact Window)**: Zero unauthorized contacts over 90 days closes the observation window cleanly without relaxing defensive tripwires.
- **F5 (Cross-Contamination Halt)**: Any `DECEPTION-CLASS` SHA-256 appearing inside an `observed` evidence register without its `DECEPTION-CLASS` mark triggers an immediate register audit.
