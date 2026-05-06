# agent-runtime-guardrail

A research prototype that intercepts Windows file, network, and process syscalls produced by an AI coding agent's process tree and asks a hosted large language model (Claude Haiku 4.5 via AWS Bedrock) for an allow-or-block verdict before the syscall completes. A small synchronous deny-list runs on the publishing thread to short-circuit unambiguous high-risk patterns without consulting the LLM.

This repository is the artifact accompanying the paper *Toward LLM-Assisted Policy Enforcement at the Kernel Boundary: A Userspace Latency Study of a Windows AI-Agent Runtime Guardrail* (Sterling Morrison, Generative Development Framework, 2026).

> **Status: research prototype, not production software.** The kernel drivers were built and signed for development hosts only. The userspace pipeline is the artifact under measurement in the paper. Do not deploy this on a host you cannot reset; it intentionally pauses syscalls and can disrupt unrelated workloads if mis-scoped.

## What's in here

```
.
├── kernel/        Three Windows kernel drivers (filesystem minifilter, WFP callout, process notify)
│   ├── common/    Shared event-protocol header (request id, event types, verdict enum)
│   ├── fs/
│   ├── net/
│   └── proc/
├── bridge/        Userspace bridge DLL (C) — unifies driver event streams over IOCTLs and filter ports
├── pipeline/      Python policy engine
│   ├── events.py          EventBus, SecurityEvent dataclass; runs the synchronous fast-path
│   ├── fast_path.py       Pre-registered regex pattern set + classify_fast()
│   ├── bedrock_reviewer.py  Batched Claude Haiku 4.5 review thread
│   └── timing.py          Per-event JSONL timing logger
├── monitors/      Kernel-mode and user-mode-fallback event sources
├── dashboard/     Rich-based live TUI for an operator
├── tests/         Scenario manifest + experiment harness
│   ├── scenarios_pilot.json     20-scenario benchmark across five threat categories
│   ├── eval_harness.py          Runs the manifest as the monitored agent process
│   ├── eval_analyze.py          Joins event log with scenario bounds; computes confusion + latency CDF
│   ├── eval_sweep.py            Cost-vs-latency batching sweep (E5)
│   ├── eval_regions.py          Multi-region sweep (E4)
│   └── eval_sweep_analyze.py    Aggregates a sweep's per-config results
├── scripts/       Driver build / sign / install helpers (Windows .bat)
├── run.py         Entry point: launch | attach | demo | eval modes
├── session.py     Agent process tracking
└── config.py      Tunable parameters; reads .env via python-dotenv
```

## Quick start

**Userspace-only run** (no kernel drivers; the policy engine drives off watchdog/psutil monitors):

```powershell
# 1. Set up Python
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

# 2. Configure AWS Bedrock access
copy .env.example .env
# Edit .env and set:
#   AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_REGION
#   BEDROCK_MODEL_ID = arn:aws:bedrock:us-east-1:<YOUR_ACCOUNT>:inference-profile/us.anthropic.claude-haiku-4-5-20251001-v1:0

# 3. Run the demo against the synthetic agent simulator
python run.py demo

# 4. Or run the experimental harness
$env:AIPROTECT_TIMING_LOG="1"
python run.py eval tests/scenarios_pilot.json --no-dashboard
python tests/eval_analyze.py <session_id_printed_at_start>
```

**Kernel-mode run.** The kernel drivers under `kernel/` build with the Windows Driver Kit and Visual Studio. They are signed for test-signing only; production install requires a properly signed driver bundle. See `scripts/install_drivers.bat` for the install sequence on a development host with test-signing enabled.

## Reproducing the paper's experiments

The paper ships per-experiment configurations as environment variables understood by `run.py eval`:

| Experiment | Command |
|---|---|
| E1 — latency CDF (n≈1,000) | `BEDROCK_MAX_CALLS=400 AIPROTECT_EVAL_REPEAT=50 AIPROTECT_EVAL_DELAY=1.5 python run.py eval tests/scenarios_pilot.json --no-dashboard` |
| E5 — cost-vs-latency sweep | `python tests/eval_sweep.py tests/scenarios_pilot.json --repeat 10 --delay-between 1.5` |
| E4 — multi-region | `python tests/eval_regions.py tests/scenarios_pilot.json --repeat 10 --delay-between 1.5` |

Each run writes per-event timing JSONL to `runs/<session_id>.jsonl` and a scenario-bounds JSONL to `runs/<session_id>_scenarios.jsonl`. The `tests/eval_*_analyze.py` scripts produce the tables and figures.

## Costs

Bedrock calls are token-priced (Haiku 4.5 is approximately \$1/MTok input, \$5/MTok output at the time of writing). The full set of experiments in the paper cost approximately \$0.70 of Bedrock spend total. The `BEDROCK_MAX_CALLS` cap in `config.py` is a hard per-session brake to bound runaway cost.

## Threat model

The prototype is intended to mediate the syscall behavior of an AI coding agent running in the developer's interactive session. The threat model assumes the LLM driving the agent may be compromised by prompt injection, training-data poisoning, or model error, and that the adversary has no kernel-level privileges. It is *not* a host-wide EDR replacement; it scopes enforcement to the agent's process subtree.

See the paper §4 for the full threat model and §8 for limitations.

## License

MIT. See `LICENSE`.

## Citation

```
@misc{morrison2026agentruntimeguardrail,
  title  = {Toward LLM-Assisted Policy Enforcement at the Kernel Boundary:
            A Userspace Latency Study of a Windows AI-Agent Runtime Guardrail},
  author = {Sterling Morrison},
  year   = {2026},
  note   = {Independent Researcher, Generative Development Framework (GDF.ai)}
}
```
