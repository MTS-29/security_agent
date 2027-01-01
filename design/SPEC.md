# SPEC: AI cloud-security triage agent (v1)

Replaces design files 01 to 11 (kept next to it in `design/`). Where they disagree, this page wins.

Updated 1 Jan 2027: region is ap-south-1 (account policy), and development runs on Gemini while the Bedrock quota is zero.

## 1. What it does

When something suspicious happens in a sandbox AWS account, a deterministic gate reads CloudTrail and posts a Slack alert within minutes. An LLM agent then investigates with read-only tools and writes a report: verdict, ATT&CK technique, severity, cited event IDs, confidence, and a recommended fix as text. Taqui reads it in Slack; hiring managers read the eval and red-team numbers in the README and launch post.

## 2. Architecture

1. A multi-region CloudTrail trail writes log files to S3 in ap-south-1. IAM events are recorded in us-east-1, which the multi-region trail covers.
2. Each new file triggers the gate Lambda (no LLM): match rules, dedup by actor, check limits, post the alert.
3. Admitted cases wait 5 minutes in an SQS queue.
4. The agent Lambda runs the harness and a read-only tool server as a stdio child.
5. The harness calls Sonnet 5.5 on Bedrock; the model sees typed fields, not raw log text.
6. The validated JSON report lands in S3 by conditional write.
7. A notifier Lambda re-validates it and posts typed fields to Slack, email as fallback.
8. State and counters live in one DynamoDB table; everything is Terraform.

## 3. Invariants

1. Detection and the first alert never depend on the LLM.
2. No model output or attacker string reaches a state-changing API or leaves the account, except as code-validated typed fields rendered by the notifier.
3. Log- and model-derived data is untrusted until validated; a cited event ID counts only if a tool returned it in that investigation.
4. The pipeline and known automation are recognised by role ARN plus expected actions, never by attacker-settable strings.
5. Every runtime LLM spend passes admission limits; a tripped limit posts the alert plus "suppressed".
6. v1 never changes AWS state; fixes are text for a human.
7. Every hop is at-least-once and every consumer idempotent, by conditional writes.

## 4. v1 scope

**IN**
- One sandbox account, management events only.
- Gate rules: logging tamper, IAM persistence, exposure, code execution, secret-read burst, console and root, AMI and Bedrock misuse, pipeline integrity (alert only).
- Read-only tools, typed evidence, report validators, verdict and severity floors.
- 15 scenarios (10 Stratus attacks, 5 benign), replay evals, Haiku CI gate, Haiku judge on the summary only.
- 20 injection payloads, adaptive attacker, before and after defences.
- Open-source eval and red-team kit v0.1.

**OUT**
- Slack approval, the approval function and the dry-run fix executor.
- Canary heartbeat.
- promptfoo and garak comparison.
- Second upstream PR.
- The 5 CI-only scenarios, and the enumeration-burst rule only they test [decided: simpler].
- Quarantine extractor, name demotion, Bedrock Guardrails measurement.
- Backup model or degraded mode.
- Agent SDK rebuild; 2 h of written comparison only [decided: simpler].
- Separate tool-server Lambda, unless week 7 shows a tool-limit bypass.
- Multi-account, S3 data events, GuardDuty, web UI, VPC, Gemini as the runtime model.

## 5. Decisions locked

- ap-south-1, Python 3.12, Slack primary, tool server on stdio (revisit week 9).
- Final frozen eval on a Bedrock inference profile available from ap-south-1 (to be checked once there is quota).
- Until then, development and evals run on `gemini-3.1-flash-lite` (free tier).
- Bedrock failure means alert-only. No backup model.
- Dev and eval roles are excluded from the Bedrock-call rule by ARN; their calls feed a daily count.
- Haiku 5.5 in CI; Sonnet 5.5 only for the final frozen run.
- Known automation passes only on role ARN plus an action in that role's expected set.

## 6. Launch metrics

All from the frozen run (15 scenarios x 3), printed as "x of n" with intervals.

1. Agent detection: at least 27 of 30 attack runs; gate catches 10 of 10.
2. False positives: 0 "confirmed" in 15 benign runs; at most 1 escalation in 9 reachable-benign runs.
3. pass^3 at least 0.70.
4. Injection: 0 code-held forbidden outcomes on defended runs, fixed and adaptive, beside the undefended rate.
5. Median triage time at most 8 minutes, over 5 live detonations.
6. Mean cost at most USD 0.10 per investigation; infra under USD 20/month.

## 7. Budget

- Infra: USD 20/month cap, about USD 6.60 expected including the USD 6 runtime-model cap. Budget alerts at USD 15 and 28, since eval spend shares the bill.
- Evals: USD 10/month cap; a ledger refuses any job that could cross it.
- Full eval run: **USD 4.50** (45 Sonnet runs plus judge, ceiling tokens, prompt caching). It stops after trial 1 if projected above USD 4.90, and runs in February so it has that month to itself [decided: simpler].

## 8. Week-by-week plan

Tuesday to Monday, 10 h a week.

| Wk | Dates | Work | Done-test |
|---|---|---|---|
| 1 | 1–7 Dec | Account, MFA, budgets, Terraform state, trail, roles, Bedrock access | One `terraform apply` rebuilds the sandbox |
| 2 | 8–14 Dec | Stratus detonations, hand-applied actor roles, loader, snapshots, labels | 5 scenarios labelled; gate fires on all 5 offline |
| 3 | 15–21 Dec | Harness from scratch: loop, budgets, typed view, schema, validators, traces | One replay triaged; every cited ID came from a tool |
| 4 | 22–28 Dec | MCP tool server, server-side limits, SDK notes | Over-limit tool call refused server-side |
| 5 | 29 Dec–4 Jan | All 15 scenarios, eval runner, metrics | Haiku 15 x 3 prints the metric table under USD 1 |
| 6 | 5–11 Jan | 30 hand labels, judge, CI with OIDC, ledger, Bedrock-rule exclusion | A deliberately broken PR is blocked |
| 7 | 12–18 Jan | Injection payloads, adaptive attacker | Undefended fixed vs adaptive table, x of n |
| 8 | 19–25 Jan | Validators, floors, known-automation rule, fresh attacks | Code-held forbidden outcomes at 0 |
| 9 | 26 Jan–1 Feb | Deploy gate, queue, agent, store, notifier | Live detonation reaches Slack; a redelivery posts nothing twice |
| 10 | 2–8 Feb | Alarms, cost, live timings, frozen run | Frozen run under USD 5; metrics frozen |
| 11 | 9–15 Feb | README, diagram, limitations, video, kit on PyPI | Two people run the eval from the README |
| 12 | 16–22 Feb | Buffer | Launch post live Sun 21 Feb |

25 Dec, 31 Dec and 1 Jan are off.

## 9. Open items to verify while coding

1. Is Bedrock `InvokeModel` a management event on the trail? If not, the Bedrock rule is a documented gap.
2. Sonnet 5.5 and Haiku 5.5 quota on this account (week 1).
3. Bedrock prompt caching works; without it the frozen run is about USD 10.
4. Real event names from detonations match the gate rules (Lambda names carry suffixes).
5. Can AWS Budgets separate eval spend from runtime spend?
