# AI cloud-security triage agent

An LLM agent that investigates suspicious AWS CloudTrail activity with read-only tools and writes a
report whose every finding cites an event it was actually shown. Work in progress.

## What runs today (30 Dec 2026)

| Piece | File |
|---|---|
| Multi-region trail and event plumbing (Terraform) | `infra/` |
| Scrubbed replay snapshots and labels | `agent/snapshot.py`, `agent/labels.py` |
| Read-only replay tools | `agent/tools.py` |
| Agent loop with budgets and stop rules | `agent/loop.py` |
| Evidence ledger and report validators | `agent/ledger.py` |
| Model back-ends: fake, Bedrock (untested on a live model), Gemini (development) | `agent/llm.py`, `agent/gemini.py` |

Four attack scenarios, detonated with Stratus Red Team: CloudTrail logging stopped (SC-01), new admin
IAM user (SC-03), EBS snapshot shared (SC-07), S3 bucket policy backdoor (SC-08).

## First baseline

Gemini `gemini-3.1-flash-lite`, three runs: **1 of 4 passed in each**. See `results/baseline.md`.
This is a development model, not the Claude target, and every scenario is an attack, so it says
nothing about false positives.

## Not built yet

Traces, safety hooks, per-finding checks, MCP tool server, detection gate, deployment, Slack alerts,
benign scenarios, injection tests.

## Run

    pip install -r requirements.txt
    python -m pytest agent -q
    python agent/run_fake.py
    python agent/run_gemini.py     # needs GEMINI_API_KEY

The scenario runs need local snapshots built from your own CloudTrail logs; snapshots are not committed.

## Design

`design/SPEC.md`. Current differences from it: the sandbox is in `ap-south-1`, and Gemini is used for
development while Bedrock quota is unavailable.
