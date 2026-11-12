# Platform Design (`L0` – `L5`)

Core threat-detection, behavioral modelling, and evidence-packaging design for personal and small-team sovereign security.

---

## 1. Scope & Adversary Taxonomy

**In scope**: Single operator or small team protecting a bounded set of hosts, accounts, mobile devices, and storage media with evidence-grade chain of custody.

**Out of scope**: Multi-tenant enterprise SIEM infrastructure, speculative geopolitical attribution, or offensive/outward countermeasures (analyze and defend only systems you own or are explicitly authorized to administer).

| Adversary Class | Representative Pattern | Detection Emphasis | Response Emphasis |
|---|---|---|---|
| **Targeted Campaign** | Sustained account takeover, recovery-field mutation, device push, covert harvesting | Per-entity pattern-of-life, identity-field hashes, comms/flag anomalies | Signed evidence bundle, safety-first isolation, statutory/carrier escalation |
| **Commodity Intrusion** | Credential stuffing, phishing, opportunistic infostealers | Known indicators + listener/process baseline drift | Deterministic revocation, credential rotation, clean-source rebuild |
| **Infrastructure / Carrier** | Compromise or abuse of upstream cloud, sync, or telecom workflows | Dependent-service silence, OAuth watch/revoke-deficit, SIM/contact drift | Transport severance, hardware-key lock, formal provider/regulator notice |

---

## 2. Layered Architecture (`L0` – `L5`)

- **L0 — Corpus & Custody**: Raw acquisitions, audit exports, device traces, and host snapshots sealed at birth with SHA-256 manifests (`defsec/seal.py`, `forensics/pipeline/object_index.py`).
- **L1 — Event Store**: Embedded SQLite / JSONL append-only event stream with explicit clock provenance and schema-enforced separation between observed evidence and synthetic test data (`forensics/pipeline/timeline_fuse.py`).
- **L2 — Detection**: Expected-behavior windows, per-action-class silence/survival scoring, impossibility-mesh checks, fabrication-cost analysis, and multi-score convergence alerting.
- **L3 — Modelling**: ATT&CK-mapped and custom targeted-campaign TTP models + explicit hypothesis tracker with disconfirmation rules.
- **L4 — Response**: Pre-decided deterministic response ladder (`R0`–`R4`) and signed evidence-bundle packaging.
- **L5 — Architectural Posture**: Zero-trust pairwise authentication, compartmentalized VMs/zones, wired-first networking, and local verifiable compute.

---

## 3. Canonical Event Schema (`L1`)

```sql
CREATE TABLE events (
    id INTEGER PRIMARY KEY,
    ts TEXT NOT NULL,            -- RFC3339 UTC, nanosecond precision where available
    ts_source TEXT NOT NULL,     -- epoch_pinned | consensus | server_log | device_clock | fs_mtime_claim
    ts_confidence REAL NOT NULL, -- 0.0..1.0 estimated clock trust
    actor TEXT NOT NULL,         -- stable entity ID (person / account / host / service)
    action TEXT NOT NULL,        -- namespaced verb, e.g. auth.oauth.watch_registered
    object TEXT,                 -- target entity ID, nullable
    source TEXT NOT NULL,        -- ingest channel: audit_export | census | seal | trace | imap
    confidence REAL NOT NULL,    -- extraction confidence (0.0..1.0)
    provenance TEXT NOT NULL DEFAULT 'observed'
        CHECK (provenance IN ('observed', 'synthesized', 'test')),
    sha256_ref TEXT,             -- content SHA-256 of backing artifact row
    payload TEXT NOT NULL        -- JSON raw + extracted structured fields
);

-- Mandatory read seam for any evidentiary report or timeline export:
CREATE VIEW evidence_events AS
SELECT * FROM events WHERE provenance = 'observed';
```

### Non-Negotiable Schema Invariants
1. **Synthetic Isolation**: `provenance IN ('synthesized', 'test')` rows are never admissible as evidence. All evidentiary queries read exclusively through `evidence_events` (`WHERE provenance = 'observed'`).
2. **Explicit Clock Provenance**: Every timestamp carries `ts_source` and `ts_confidence`. Unwitnessed filesystem mtimes enter as `fs_mtime_claim` (`ts_confidence <= 0.35`), never as ground-truth creation time.
3. **Graph-as-Events (`L1`/`L3`)**: Every event row already forms a temporal directed edge `(actor)-[action @ ts]->(object)` without maintaining a mutable shadow graph. Entity aliasing maps multiple identifiers to a canonical `entity_id` via deterministic identifiers first and operator-confirmed proposals second.

---

## 4. Detection Engine (`L2`)

### 4.1 Learned Expected-Behavior Windows
Per-entity behavioral baselines track time-of-day/day-of-week distributions, action-class frequencies, target-object entropy, and inter-event intervals:
- **Cold start**: Per-hour-bucket Poisson rate baselines and EWMA `3-sigma` scoring (`normal_model` pattern).
- **Mature phase**: Variational Autoencoder (VAE) over per-entity feature windows scoring reconstruction error + latent Mahalanobis distance. Learned models run in proposal mode alongside deterministic rules until validated against false-positive ledgers.

### 4.2 Silence Detection (Expected-Presence Inversion)
Attackers evade action signatures by going quiet or disabling logging; they cannot evade an expected-presence baseline:
- Model time-to-next-event survival distributions $S_c(\Delta t) = P(T_c > \Delta t \mid \text{history})$ **per action class** $c$ (never pooling unrelated event streams — a silenced backup cron or vanished audit stream is distinct from user inactivity).
- When $S_c(\Delta t_{\text{now}}) < \alpha$, emit an orthogonal **silence deviation score**.

### 4.3 Five-Axis Convergence Scoring
Single-metric spikes are logged to the baseline journal, never paged. Alerts fire only when **$\ge 2$ orthogonal deviation scores** breach threshold within an entity window:
1. **Temporal deviation** — activity outside learned circadian/cadence windows or clock-jump anomalies.
2. **Behavioral deviation** — rare action classes, scripted burst rates (`>= 16` events in `<= 2s`), or unusual volume sizes.
3. **Relational surprise** — unseen `(actor, object)` edges, new OAuth client grants, or non-routable/foreign source networks.
4. **Silence** — missing expected heartbeats, vanished log streams, or unrevoked grant accumulation (`revoke-deficit`).
5. **Fabrication-cost deviation** — synthetic over-consistency, collapsed timing jitter, mass identical mtime bursts, or zero-epoch trace scrubbing.

### 4.4 Synthetic Regression Data (WACGAN / Parametric Class)
Synthetic generators produce `provenance='synthesized'` normal and attack-family event streams (parameterized from confirmed mechanics `A1`–`A10`) with deterministic PRNG seeds recorded in `payload`. CI regression requires detectors to fire on synthesized attack classes while maintaining zero false alarms on synthesized normal windows — plus a standing assertion that `SELECT COUNT(*) FROM evidence_events WHERE provenance != 'observed'` equals `0`.

### 4.5 Impossibility-Mesh Falsification (`L2`/`L3`)
Independent physical and protocol domains impose hard bounds: human typing/reaction latency, network RTT, disk I/O throughput, boot duration, and physical travel speed. Hypothesized event sequences are checked against domain constraint envelopes to falsify impossible timelines — narrowing to *"the least impossible explanation,"* never claiming an *"inevitable"* oracle.

---

## 5. Adversary Anti-Detection & Analyst Hygiene (`L3`/`L4`)

### 5.1 Adversary Anti-Detection Hypothesis Class
An adversary aware of behavioral/convergence detectors may intentionally fragment actions across channels, inject noise, skew timestamps, or degrade logs. Counter-discipline: apparent anti-detection craft can also be ordinary software failure (e.g., USB bridge stalls, NTP cold-boot epoch `0`, UTF-8 exporter corruption). Every anti-detection hypothesis must be tested against a **mechanism-swap null** (ordinary failure mode) before acceptance.

### 5.2 Binding Analyst Failure-Mode Taxonomy
Every hypothesis in the tracker records `id`, `statement`, `provenance`, `supporting_event_ids`, `disconfirming_criteria`, `runner_up_explanation`, and `status`:

| Failure Mode | Symptom | Mandatory Antidote |
|---|---|---|
| **Pattern Monotheism** | One unified narrative explains every glitch | State explicit disconfirming evidence required to kill the hypothesis |
| **Constraint Overfitting** | Treating random noise as deliberate adversary craft | Treat narrative "elegance" as a suspect signal requiring extra scrutiny |
| **Inevitability Addiction** | Drifting from "consistent with" to "had to be" | Use bounded likelihoods only; ban the word *"inevitable"* in verdicts |
| **Counterfactual Collapse** | Stopping generation of benign or alternate causes | Every resolved row must name the runner-up explanation and why it lost |
| **Self-Opacity** | Resolving high-stakes claims under fatigue or stress | Tag operator state and enforce a cooling window before closing hypotheses |

> **Load-Bearing Principle**: Shriek's instruments are *anti-delusion engines, not truth oracles*. They narrow possibility using reproducible cryptographic and statistical bounds; they do not convict by narrative.
