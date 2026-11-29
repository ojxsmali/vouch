# VOUCH: Know Your Agent

Perfios × Techfest IIT Bombay 2026, *Agentic AI in BFSI*, Theme 2 (Fraud Detection & Prevention), Problem 2: Know Your Agent.

**Round 1 submission (abstract + architecture diagram):** https://drive.google.com/drive/folders/1rjRWyekZFy6cxdarnQhkUR-imK0lvBO0

VOUCH reads one banking session's event log and answers three questions:

1. **Who is driving?** A human, a scripted bot, or an LLM agent.
2. **Is it safe to let this action proceed?** It gives an Agent Trust Score from 0 to 100, where higher is safer.
3. **What should the bank do?** It chooses one action (allow, step-up, hold or block) and gives ranked, plain-language reasons.

The action is the one with the **lowest expected cost in rupees** under the bank's cost matrix. It is not taken from a fixed score cut-off.

Everything is Python standard library only. Retraining takes about 25 seconds on a laptop CPU.

## Run it

```
python gen.py          # writes data/sessions.jsonl (2,200 labelled sessions) + data/profiles.json
python evaluate.py     # trains, tunes on val, writes model.json + outputs/results.json
```

Scoring API:

```python
from vouch import Vouch
Vouch.load().score_session(events)
# -> {agent_class, class_probs, p_malicious, trust_score, action, reasons, expected_cost, latency_ms}
```

## Data (synthetic; generator, dataset and labels included)

| Split | Sessions | Human | Scripted bot | LLM agent | Notes |
|---|---|---|---|---|---|
| train | 1,200 | 408 | 312 | 480 | seen configurations |
| val | 300 | 102 | 78 | 120 | used only to pick L2 strength |
| test | 400 | 136 | 104 | 160 | seen configurations, never used in training or tuning |
| **unseen** | 300 | 90 | 45 | 165 | adds an agent framework and an attack never seen in training |

**Seen configurations:**
- humans (including password-manager and autofill users)
- a legitimate bill-pay aggregator script holding a mandate
- credential stuffing
- mule-account farming
- legitimate browser and tool-calling LLM agents holding a mandate
- prompt-injected agents redirected to an attacker's payee
- out-of-scope, forged or expired mandates
- agents acting with no mandate

**Unseen-only configurations:**
- the **mimic** framework: an LLM agent with human-like typing and mouse movement on a residential proxy (hard mode)
- the **salami** attack: many small in-limit payments to fresh mule payees

The mandate is an HMAC-SHA256 signed token inspired by AP2. It states the principal, agent ID, maximum amount, allowed merchant categories, allowed payees, maximum payments per session and expiry.

## Results (seed 2026, `outputs/results.json`)

| Metric | Test set | VOUCH | Baseline |
|---|---|---|---|
| Macro-F1 (human / bot / LLM) | unseen | **0.764** | 0.561 (rule classifier) |
| Per-class recall (human / bot / LLM) | unseen | 1.00 / 1.00 / 0.455 | 1.00 / 0.867 / 0.230 |
| Macro-F1 | seen test | 1.000 | 0.701 |
| Hard mode: LLM-agent recall on mimic agents | unseen, mimic + human | **0.00** | 0.00 |
| ROC-AUC, malicious vs legitimate | unseen | **0.981** | 0.878 (rule score) |
| PR-AUC, malicious vs legitimate | unseen | **0.979** | 0.803 |
| ROC-AUC, hard mode | unseen, mimic + human | 0.967 | 0.933 |
| Expected cost per 1,000 sessions | unseen | **₹3,12,650** | ₹35,31,867 allow-all · ₹11,27,193 rule policy |
| Expected cost per 1,000 sessions | seen test | ₹4,125 | ₹49,82,162 allow-all · ₹3,75,492 rule policy |
| Scoring latency p50 / p95 | test | 0.14 / 0.62 ms | budget 100 ms |
| Share of decisions with reason codes | all | 100% | target 100% |

**Stability across 4 data seeds** (`outputs/seed_check.txt`):
- unseen ROC-AUC: 0.967–0.981
- unseen expected cost: ₹2.2–4.1 lakh per 1,000 sessions, against ₹7.2–11.3 lakh for the rule policy

**Honest reading of these numbers:**
- **The seen test set is a sanity check only.** The simulator separates seen configurations too cleanly, so the claims rest on the unseen set.
- **Hard mode currently fails at detection.** No mimic agent is recognised as an agent. The trust layer (mandate and history checks) still ranks the mimic frauds well (ROC-AUC 0.967), so the money-level decision degrades gracefully.
- **Next step: Round 2 data.** It will use real recorded human sessions and real Playwright and browser-agent runs.

## Files

- `gen.py`: seeded session generator (the event schema is documented in its builders)
- `vouch.py`: features, mandate verifier, logistic models, reason codes, cost-optimal policy, `score_session`
- `evaluate.py`: training, validation tuning, every success metric, baselines
- `docs/`: Round 1 abstract and architecture note (HTML → PDF)

By Ojas Mali · Team ReconX.
