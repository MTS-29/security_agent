# 01 — System Architecture: CloudTrail Triage Agent

Status: v1 draft · Date: 2026-11-13 · Repo path: `/design/01-architecture.md`
Earlier design files checked: none exist (repo has only `readme.md`; project knowledge has the 12-week handoff only). This file **defines the names** all later files must reuse. Contradictions with the handoff plan are flagged in §11.

Tag legend: `[verified: link]` = read on the page this session. `[unverified]` = from memory/estimate; check before relying on it.

---

## 0. Decisions up front (read this if nothing else)

| # | Decision | Why (one line) |
|---|---|---|
| D1 | **Two ingest paths, not one chain.** `PATH-LIVE`: EventBridge direct from CloudTrail API events → trigger. `PATH-REPLAY`: S3 log file → trigger (evals, Stratus replays, recon aggregation). S3 stays the **evidence store**, not the trigger for live alerts. | S3 log files land ~5 min after the call and arrive as files, not events. [verified: https://aws.amazon.com/cloudtrail/faqs/] "delivers log files … approximately every five minutes" / "within 5 minutes". Your stated chain (CloudTrail → S3 → EventBridge) makes every alert ≥5 min late and forces file parsing in the trigger. |
| D2 | **Split the Lambda in two:** `fn-gate` (small zip, cheap, always runs) and `fn-investigate` (container, LLM). | Gate does filter/dedup/budget in <1 s and ~0 $; only survivors pay for a container + LLM. |
| D3 | **Harness role has no AWS read power over the account.** Reads go through `fn-tools` (MCP server) with its own read-only role. | Puts the trust boundary at a real IAM edge, not a Python module boundary. |
| D4 | **Agent never writes.** Only `fn-remediate`, after a signed human approval, can change state. | Rule-of-Two: the agent holds untrusted input + sensitive data, so it must not also hold state-change/egress. |
| D5 | **Runtime LLM: Claude on Bedrock** (investigator = Sonnet-class, extractor = Haiku-class). Gemini only for dev/eval on synthetic logs. | See §9. Cost is 3–10× higher than Gemini Flash; accepted for security/ops reasons. |
| D6 | **Region: `us-east-1` for the sandbox** (pending your check, see Q1). | IAM/STS/console-login events are global-service events that I believe only surface in us-east-1 `[unverified]`; Bedrock model availability is widest there `[unverified]`. |
| D7 | **Hard caps:** 20 investigations/hour, 8 in flight/day-burst, LLM spend $0.50/day and $8/month, 9-min wall clock, 15 steps, 150k input-token budget per run. | Keeps infra+LLM under your $20/mo (handoff §3). Numbers derived in §8. |
| D8 | **No resume/continuation in v1.** Timeout ⇒ `PARTIAL` report + human. | Continuation adds state machine + replay bugs for a case that should be <5% of runs. |

---

## 1. Naming scheme (the stable vocabulary)

Later files MUST use these IDs verbatim. Rename only by editing this file.

- `C##` component · `H##` hop (edge) · `TB#` trust boundary · `D-*` data store · `AI-##` attacker-controlled input point · `F-H##-n` failure mode · `R-*` role · `PATH-*` ingest path.
- Lowercase `fn-*`, `sqs-*`, `ddb-*`, `s3-*`, `eb-*`, `role-*` are the AWS resource logical names (Terraform resource names should match).

---

## 2. Components

| ID | Name | AWS / tech | Job | Runs as |
|---|---|---|---|---|
| C01 | `ct-trail` | CloudTrail org/account trail, management events (all regions), log file validation ON | Records API activity | service |
| C02 | `s3-ct-logs` | S3 bucket (SSE-S3/KMS, versioning, object-lock optional) | Evidence store, source for PATH-REPLAY and tool lookups | — |
| C03 | `eb-default` + `eb-trigger-rule` | EventBridge default bus + rule | Pattern-filters Tier-1 API-call events (see §6) | — |
| C04 | `sqs-intake` (+ `sqs-intake-dlq`) | SQS standard queue + DLQ | Buffers, retries, caps concurrency | — |
| C05 | `ddb-dedup` | DynamoDB on-demand, TTL | Idempotency + incident-window dedup | — |
| C06 | `ddb-budget` | DynamoDB (counters) | Hourly/daily/monthly investigation and $ counters | — |
| C07 | `fn-gate` | Lambda zip, Python | Normalise event → `Case`, dedup, rate-limit, budget check, enqueue | `role-gate` |
| C08 | `fn-investigate` | Lambda **container image** | Hosts `harness` (C09) | `role-harness` |
| C09 | `harness` | Python, from scratch (W3) | Loop, step/token/time limits, pre/post-tool hooks, report schema validation, trace writer | in C08 |
| C10 | `fn-tools` (MCP server `mcp-tools`) | Lambda (function URL, IAM auth) in prod; stdio subprocess locally | The *only* path to account data: `ct_*`, `iam_*`, `res_*` read tools (names reserved, defined in 02) | `role-tools` (read-only) |
| C11 | `llm-runtime` | Bedrock `InvokeModel`/Converse, Claude | Reasoning; two roles: `llm-investigator`, `llm-extractor` | — |
| C12 | `quarantine-extractor` | `llm-extractor` call with no tools, schema-only output | Turns raw attacker-influenced strings into typed fields before the investigator sees them (W8 defence) | in C08 |
| C13 | `s3-reports` | S3 | Final `Report` JSON, one object per `run_id` | — |
| C14 | `s3-traces` | S3 | Per-step trace objects `traces/{run_id}/{step:03}.json` (S3 has no append, so one object per step) | — |
| C15 | `fn-notify` | Lambda zip | S3-notification triggered; renders inert text to Slack + SES email | `role-notify` |
| C16 | `fn-approve` | Lambda function URL (or API GW) | Verifies Slack signature / signed one-time token; records decision | `role-approve` |
| C17 | `fn-remediate` | Lambda zip | Executes **allow-listed** fix for an approved `Proposal` | `role-remediate` (write, narrow) |
| C18 | `ssm-secrets` | SSM Parameter Store (SecureString) | Slack signing secret, webhook; no LLM key needed with Bedrock | — |
| C19 | `cw-alarms` | CloudWatch alarms + AWS Budgets | DLQ depth, error rate, spend | — |
| C20 | `human` | Taqui / analyst | Reads report, approves/rejects | — |
| C21 | `s3-tfstate` | S3 remote state | Terraform state (W1) | — |

Trade-off on C10 (MCP as separate Lambda vs in-process stdio): separate Lambda adds roughly one network hop per tool call (my estimate: 20–60 ms warm, 300–800 ms cold, `[unverified]`) × ~12 calls ≈ 0.3–0.7 s/run warm. Cost of in-process instead: harness and tools share one IAM role, so a harness compromise = account read access. 0.5 s is cheap against that. Local dev/W3–W4 uses stdio; the boundary TB4 is *defined now* and enforced from W9.

---

## 3. The hops (end-to-end)

Your requested chain, expanded with the dedup/budget gate and the human loop.

| Hop | From → To | Mechanism | Payload |
|---|---|---|---|
| H01 | AWS API call → `ct-trail` | CloudTrail | raw event |
| H02 | `ct-trail` → `s3-ct-logs` | log file delivery, gzip JSON, ~5 min cadence [verified: https://aws.amazon.com/cloudtrail/faqs/] | file with N events |
| H03 | AWS API event → `eb-default` | "AWS API call via CloudTrail" event (PATH-LIVE) | single event (`[unverified]`: latency, and whether read-only calls are delivered — Q3) |
| H04 | `eb-trigger-rule` → `fn-gate` | EventBridge target (async invoke) | event JSON, 1 MB async payload cap [verified: https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html] |
| H04b | `s3-ct-logs` → `fn-gate` | S3 ObjectCreated → EventBridge/SQS (PATH-REPLAY only) | object key, not contents |
| H05 | `fn-gate` → `sqs-intake` | `SendMessage` | **`Case` = IDs + pointers only** (eventIDs, time window, principal ARN hash). No raw log text. |
| H06 | `sqs-intake` → `fn-investigate` | Lambda event source mapping, batch size 1, reserved concurrency 2 | `Case` |
| H07 | `harness` → `fn-tools` | MCP over HTTPS (IAM SigV4) | tool name + args; returns typed JSON |
| H08 | `fn-tools` → AWS read APIs / `s3-ct-logs` | SDK read calls | log records, IAM/resource metadata |
| H09 | `harness` → `llm-runtime` | Bedrock Converse | system prompt + tool results + history |
| H10 | `harness` → `s3-reports`, `s3-traces` | `PutObject` | `Report` JSON; trace steps |
| H11 | `s3-reports` → `fn-notify` | S3 event notification | object key |
| H12 | `fn-notify` → Slack / SES | HTTPS / SES | rendered inert text + approve link |
| H13 | `human` → `fn-approve` | Slack interactive button or signed link | decision on one `Proposal` |
| H14 | `fn-approve` → `fn-remediate` | async invoke | approved `Proposal` id |
| H15 | `fn-remediate` → AWS write API | SDK | the one allow-listed action |

---

## 4. Mermaid diagram

```mermaid
flowchart LR
  subgraph TBX["TB0 - Attacker-influenced world"]
    ATK["Attacker / Stratus detonation"]
  end

  subgraph ACCT["AWS sandbox account"]
    direction LR
    C01["C01 ct-trail"]
    C02[("C02 s3-ct-logs")]
    C03["C03 eb-default + eb-trigger-rule"]
    C07["C07 fn-gate"]
    C05[("C05 ddb-dedup")]
    C06[("C06 ddb-budget")]
    C04["C04 sqs-intake + DLQ"]

    subgraph INV["C08 fn-investigate (role-harness)"]
      C09["C09 harness"]
      C12["C12 quarantine-extractor"]
    end

    C10["C10 fn-tools / mcp-tools (role-tools, read-only)"]
    C13[("C13 s3-reports")]
    C14[("C14 s3-traces")]
    C15["C15 fn-notify"]
    C16["C16 fn-approve"]
    C17["C17 fn-remediate (role-remediate, write allow-list)"]
  end

  C11["C11 llm-runtime (Bedrock Claude)"]
  SLK["Slack / SES"]
  C20(("C20 human"))

  ATK -- "H01 API calls" --> C01
  C01 -- "H02 log files ~5 min" --> C02
  C01 -- "H03 API-call events (PATH-LIVE)" --> C03
  C03 -- "H04 TB2" --> C07
  C02 -. "H04b PATH-REPLAY" .-> C07
  C07 <--> C05
  C07 <--> C06
  C07 -- "H05 TB3 ids only" --> C04
  C04 -- "H06" --> C09
  C09 -- "H07 TB4" --> C10
  C10 -- "H08 TB5" --> C02
  C09 -- "H09 TB6" --> C11
  C09 --> C12
  C09 -- "H10 TB7" --> C13
  C09 --> C14
  C13 -- "H11" --> C15
  C15 -- "H12 TB8" --> SLK
  SLK --> C20
  C20 -- "H13 TB9" --> C16
  C16 -- "H14 TB10" --> C17
  C17 -- "H15 write" --> ATK
```

(Last edge is a placeholder for "the sandbox resource being fixed"; later diagrams may split it into `RES-target`.)

---

## 5. Trust boundaries and attacker-controlled text

### 5.1 Boundaries

| ID | Boundary | Trusted side | Untrusted / lower-trust side | Control at the boundary |
|---|---|---|---|---|
| TB0 | Account activity | Your IaC, your roles | Anything an attacker (or Stratus) can do with stolen creds | CloudTrail itself; log file validation `[unverified: feature name `EnableLogFileValidation`]` |
| TB1 | CloudTrail → S3 | Log bucket | Log *contents* | Bucket policy: only CloudTrail may write; agent roles read-only; validation digests |
| TB2 | EventBridge → `fn-gate` | `fn-gate` code | Event **content** | Rule filters on `eventName`/`eventSource` (structural fields), gate never passes strings onward, validates against a pydantic `Case` model |
| TB3 | Queue → `fn-investigate` | harness | `Case` | `Case` holds IDs/timestamps/ARNs-as-hash only; harness refetches facts via tools. Rule: **pass references, not content** |
| TB4 | harness ↔ `fn-tools` | tool server | LLM-chosen arguments (tainted) *and* tool results (tainted) | Server-side: arg schema, time-window cap (≤60 min), result-size cap, rate cap; no tool accepts raw ARN-to-write; IAM read-only. Client-side hooks (W3) are defence-in-depth only |
| TB5 | `fn-tools` ↔ AWS APIs | AWS | — | `role-tools`: read-only, allow-list of actions; deny `iam:PassRole`, `secretsmanager:GetSecretValue`, `s3:GetObject` outside `s3-ct-logs`/`s3-reports` |
| TB6 | harness → LLM provider | Account | Provider | Bedrock = stays in AWS, IAM-authed. Egress boundary of all log data. VPC endpoint optional (not worth ~$7/mo/AZ `[unverified]` in sandbox) |
| TB7 | LLM output → `s3-reports` | Report consumers | LLM output (tainted, may carry injected content) | JSON-schema validation; `cited_event_ids` must exist in the tool results of this run (citation check, deterministic); free-text fields length-capped; `Proposal.action` must be enum from allow-list |
| TB8 | Report → Slack/email | Human | Report text (tainted) | Render as inert plain text/code block; strip URLs, `@channel`/`<!here>`, markdown images; **disable unfurl**. This is also the exfil channel closer |
| TB9 | Human → `fn-approve` | Approval record | Network caller | Slack signing-secret verification or HMAC one-time token (15-min expiry, single use, bound to `proposal_id`+hash of proposal); approver sees raw evidence IDs, not just model prose |
| TB10 | `fn-approve` → `fn-remediate` | Executor | Proposal parameters | Executor re-validates action against allow-list and re-checks target still matches evidence; the LLM's proposal is data, never code |

### 5.2 Where attacker-controlled text enters

All of these are strings an attacker with any AWS credentials can influence. They reach the LLM only via `fn-tools` results (TB4), so `fn-tools` is where typing/sanitising must live.

| ID | Field / source | Attacker control | Max length / note | Reaches |
|---|---|---|---|---|
| AI-01 | `userAgent` | Full (any string) | long | tool result → LLM |
| AI-02 | `requestParameters.*` (bucket names, role/user/policy names, descriptions, tag keys/values) | High: names chosen by attacker at creation | names ≤64 chars, tags ≤256 | LLM |
| AI-03 | `userIdentity.sessionContext.sessionIssuer` / `roleSessionName` | Attacker picks session name on `AssumeRole` | 2–64 chars `[unverified]` | LLM |
| AI-04 | `errorMessage` / `errorCode` | Partial (echoes attacker-supplied values) | | LLM |
| AI-05 | Resource metadata fetched by tools: Lambda description/env var names, EC2 tags, S3 object keys, IAM policy `Sid` and condition strings, role `Description` | Full once attacker can create/tag | | LLM |
| AI-06 | `sourceIPAddress`, `userIdentity.arn` | Low (IP from attacker infra; ARN contains attacker-chosen names) | | LLM |
| AI-07 | Second-order: **LLM report text → human** | Indirect (via AI-01..06) | | Slack/email, human (TB8) |
| AI-08 | Second-order: **`Proposal` target ARN** | Indirect | An injected "fix" pointing at a legitimate prod resource | `fn-remediate` (TB10) |
| AI-09 | Stratus/scenario YAML and replay fixtures | Yours, but treat as untrusted in evals (that is the point of W7) | | harness |

Rule-of-Two position `[unverified: Meta "Agents Rule of Two"; re-read source]`: `harness` has **[A] untrusted input** (AI-01..06) and **[B] sensitive data access** (IAM/CloudTrail metadata). It must not also have **[C] state change or external egress**. Enforced by: no write tools, `role-harness` has only `bedrock:InvokeModel*`, `s3:PutObject` on two buckets, `lambda:InvokeFunctionUrl` on `fn-tools`; no internet egress path other than AWS endpoints. Residual egress: the report itself (closed at TB8) and Bedrock (same trust zone as the account).

---

## 6. Which events trigger an investigation

Principle: **trigger on structural fields (`eventSource`, `eventName`, simple flags), never on free text.** Three tiers.

### Tier 1 — investigate immediately (PATH-LIVE, `eb-trigger-rule`)
Roughly 25 event names to start; the starter list (extend in file 02/05):

| Family | `eventName` |
|---|---|
| Defense evasion | `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`, `DeleteDetector`, `DisableSecurityHub`, `DeleteFlowLogs` |
| Privilege escalation | `AttachUserPolicy`/`AttachRolePolicy`/`PutUserPolicy`/`PutRolePolicy`/`CreatePolicyVersion` (+ `AdministratorAccess` or `Action:*` heuristic), `UpdateAssumeRolePolicy`, `AddUserToGroup` |
| Persistence | `CreateAccessKey` (principal ≠ target), `CreateLoginProfile`, `UpdateLoginProfile`, `CreateUser`, `ImportKeyPair` |
| Credential access | `GetSecretValue` / `GetParameter(WithDecryption)` bursts (needs counter → Tier 2) |
| Exposure | `PutBucketPolicy`, `PutBucketAcl`, `PutPublicAccessBlock`/`DeletePublicAccessBlock`, `AuthorizeSecurityGroupIngress` with 0.0.0.0/0, `ModifySnapshotAttribute`/`ModifyImageAttribute` public |
| Identity | Root `ConsoleLogin`/any root API use; `ConsoleLogin` success without MFA |
| Impact / cost | `RunInstances` in a non-allow-listed region, `DeleteBucket`, `ScheduleKeyDeletion`, `DisableKey` |

### Tier 2 — aggregate then trigger (PATH-REPLAY or `fn-gate` counters)
Recon bursts (≥15 distinct `List*/Describe*/Get*` from one principal in 5 min), `GetSecretValue` ≥5 in 5 min, `AssumeRole` fan-out ≥5 targets in 10 min. Counted in `ddb-dedup` with TTL 15 min.
**Important caveat `[unverified]`:** I believe read-only management events (List/Describe/Get) are *not* delivered to EventBridge, in which case recon detection can only come from S3 log files (≥5 min late, PATH-REPLAY). Check in W1 (Q3). If true, Tier 2 recon is "slow path" and the architecture already supports it.

### Tier 3 — never trigger
- Any event whose principal is `role-tools`, `role-harness`, `role-gate`, `role-notify`, `role-approve`, `role-remediate`, Terraform CI role, `AWSServiceRole*`. **This self-exclusion is mandatory**: the agent's own tool calls generate CloudTrail events; without it you have a feedback loop that burns money. Apply in the EventBridge pattern *and* in `fn-gate` (belt and braces).
- Single `Describe*/List*/Get*`, `GetCallerIdentity`, `Decrypt`/`GenerateDataKey` by services.

---

## 7. Dedup, idempotency and rate limiting

Two keys, two jobs:

| Key | Definition | Store | TTL | Purpose |
|---|---|---|---|---|
| `event_key` | CloudTrail `eventID` | `ddb-dedup` conditional put | 24 h | Drops duplicate deliveries. CloudTrail can deliver the same event more than once and duplicates share `eventID` [verified: https://aws.amazon.com/cloudtrail/faqs/]; EventBridge→Lambda and SQS are at-least-once too (Lambda ESM: "duplicate processing of records can occur" [verified: https://docs.aws.amazon.com/lambda/latest/dg/with-sqs.html]) |
| `incident_key` | `sha256(principal_arn \| technique_family \| floor(event_time / 30 min))` | `ddb-dedup` conditional put | 30 min sliding (extend on hit) | Collapses a burst of related events into one investigation; later events in the window are appended to the open `Case` as extra seed IDs (cap 50) |

Trade-off: 30-min window vs 10-min. 30 min cuts investigations ~2–3× on bursty Stratus runs (my estimate) but delays a *second distinct technique by the same principal*; mitigation: `technique_family` is in the key, so a different family opens a new case. Per-run output keys on `run_id`; `s3-reports` write is conditional (`If-None-Match`/exists check) so a Lambda retry cannot produce two reports `[unverified: S3 conditional writes API]`.

Rate limits (enforced in `fn-gate` against `ddb-budget`, plus infra limits):

| Limit | Value | Behaviour on breach |
|---|---|---|
| Investigations/hour | 20 | Queue stays; excess cases marked `SKIPPED_RATE`, deterministic alert still sent |
| Investigations/day | 60 | same |
| In-flight (`fn-investigate` reserved concurrency) | 2 | SQS buffers |
| LLM spend | $0.50/day, $8/month (counter updated per Converse call from token usage) | Remaining cases get `SKIPPED_BUDGET`: **no-LLM alert** (rule name, event IDs, principal) goes out. Never silent drop |
| Per-run | 15 steps, 150k cumulative input tokens, 9 min wall clock, 6 tool errors | Run ends `PARTIAL` |
| AWS Budgets | $5 / $15 alerts (handoff W1) | Email |

Cost-cap rationale in §8. Every skip path produces a visible artifact; a silent drop is a missed attack.

---

## 8. Failure modes per hop and handling

Report status enum (used by all later files): `COMPLETE`, `PARTIAL`, `FAILED_CLOSED`, `SKIPPED_RATE`, `SKIPPED_BUDGET`, `SKIPPED_DUP`. Rule: **failure never yields a verdict of "benign".** `PARTIAL`/`FAILED_CLOSED` carry severity floor = the Tier-1 rule's default, and say "needs human".

| ID | Hop | Failure | Detection | Handling |
|---|---|---|---|---|
| F-H02-1 | H02 | Log delivery lag (docs: ~5 min typical; tail can be longer, e.g. console-login anecdotes of 10–15 min `[unverified: https://repost.aws/questions/QUdsbji-puTLGizEfUyStfbA/…]`) | Investigator finds no events for window | Tools return `coverage_watermark` (latest log file time per region). Investigator told: absence of events before the watermark is evidence; after it is not. Harness re-queues one delayed retry (SQS delay 5 min) if seed events are missing from S3, max 2 |
| F-H02-2 | H02 | Trail stopped by attacker (`StopLogging`) | Tier-1 rule itself | Is the alert; independent `cw-alarms` on trail status not needed v1 |
| F-H03-1 | H03 | Duplicate / out-of-order events | `event_key` hit | `SKIPPED_DUP`, no cost |
| F-H03-2 | H03 | Event never delivered (EventBridge best-effort, read-only gap) | Nothing fires | PATH-REPLAY nightly reconcile: scan last 24 h of S3 logs through the same gate (cost ≈ pennies) → catches misses |
| F-H04-1 | H04 | `fn-gate` crash/throttle | EventBridge retries (async, default 2 retries `[unverified]`) + target DLQ | `sqs-intake-dlq`-style DLQ on rule target; alarm on depth ≥1 |
| F-H05-1 | H05 | SQS send fails | exception | Gate fails ⇒ EventBridge retry ⇒ DLQ |
| F-H06-1 | H06 | **Lambda 15-min cap** — hard max 900 s [verified: https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html] | harness deadline | Harness self-limits to **540 s** (leave 6 min slack for flush + Lambda teardown). At 480 s it stops calling tools and forces a final "wrap-up" LLM call with 60 s timeout; if that fails it emits `PARTIAL` from collected evidence deterministically. Function timeout set 600 s; SQS visibility timeout set ≥ 6 × function timeout = 3600 s (common AWS guidance, exact multiple `[unverified]`; the Lambda SQS page read this session gave no multiple) so a slow run is not redelivered mid-flight |
| F-H06-2 | H06 | Poison message / repeated crash | `ApproximateReceiveCount` | `maxReceiveCount=2` → `sqs-intake-dlq`; alarm; no-LLM alert sent by DLQ consumer later (v2) |
| F-H07-1 | H07 | `fn-tools` cold start / throttle (LookupEvents is **2 req/s per account per region** [verified: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html]) | tool error | Tools read **S3 log files by prefix** (no 2 rps cap) for windows >5 min old and use `LookupEvents` only for the freshest <10 min (not yet in S3, 90-day retention [verified: same page]). Retry 2× with jitter; 3rd failure counts toward the 6-error cap |
| F-H07-2 | H07 | Huge result (a day of events) | size cap | Server caps window ≤60 min, ≤200 events/call, returns `truncated=true` + `next_cursor`; harness never lets raw results exceed 8k tokens/call |
| F-H08-1 | H08 | Missing permission (AccessDenied) | tool error | Surface as typed `tool_error`; investigator may report "could not verify" – counted toward `PARTIAL` |
| F-H09-1 | H09 | **LLM timeout / throttle** | client timeout 60 s per call; `ThrottlingException` `[unverified name]` | Retry 2× exponential backoff 2 s/6 s with jitter; then fallback model (Haiku-class) once with trimmed context; then `PARTIAL`. Total LLM wall time share ≤ 70% of 540 s budget |
| F-H09-2 | H09 | Malformed output (invalid JSON / tool call) | schema validation | One repair attempt with the validation error; then `PARTIAL` |
| F-H09-3 | H09 | Prompt-injection steers the model | citation check, allow-list enum, eval suite (W7–W8) | Not preventable at this hop, only contained: see TB7/TB8/TB10 |
| F-H10-1 | H10 | **Partial report** (Lambda killed or S3 write fails after LLM done) | missing `s3-reports` object while trace exists | Write order: traces per step (always) → final report. A `fn-notify` timer-less check: `fn-gate` of the next run + 10-min scheduled sweeper (`eb-schedule`) finds `Case`s `IN_PROGRESS` > 12 min with no report → synthesises `FAILED_CLOSED` report from `s3-traces`. Report object is written once, atomically (single PutObject) |
| F-H11-1 | H11 | Notification missed (S3 event lost) | sweeper | Sweeper re-notifies reports lacking `notified=true` tag |
| F-H12-1 | H12 | Slack/SES down | HTTP error | Retry 3× with backoff; fall back to the other channel; unsent reports stay in `s3-reports` and appear in a daily digest |
| F-H13-1 | H13 | Approval replay / forged / stale | token check | Single-use, 15 min expiry, bound to proposal hash; stale proposals (target changed) rejected by TB10 |
| F-H15-1 | H15 | Remediation fails halfway | exception | Executor is idempotent per `proposal_id`; result posted back to thread; no automatic retry beyond 1 |

Hand-wavy-risk callout: F-H10-1's sweeper is the single most important "partial report" mechanism and is **new scope not in your 12-week plan** (≈2 h in W9).

---

## 9. Runtime LLM: Claude on Bedrock vs Gemini

### 9.1 Cost per investigation (explicit assumptions, because prices are `[unverified]`)

Assumed workload (your plan: ≤15 steps; I use the median 10 steps): context grows ~4k→32k tokens over the run, so cumulative **input ≈ 180k tokens** without caching, **output ≈ 5k tokens**.

Illustrative list prices per 1M tokens (in/out) `[unverified — I could not fetch live pricing this session; confirm at https://aws.amazon.com/bedrock/pricing/ and https://ai.google.dev/pricing]`: Sonnet-class $3/$15; Haiku-class $1/$5; Gemini 2.5 Flash $0.30/$2.50.

| Model | Input $ | Output $ | **≈ per run** | With prompt caching (~70% of input as cache reads at ~10% price; caching mechanics `[unverified]`) |
|---|---|---|---|---|
| Sonnet-class (Bedrock) | 0.54 | 0.075 | **≈ $0.62** | ≈ $0.28 |
| Haiku-class (Bedrock) | 0.18 | 0.025 | **≈ $0.21** | ≈ $0.10 |
| Gemini 2.5 Flash | 0.054 | 0.0125 | **≈ $0.07** | ≈ $0.04 |

Consequences (this is the part to take seriously):
1. **Production load is tiny** (a sandbox account, a few Tier-1 events/day): at $0.28–0.62/run, $8/month buys ~13–29 investigations. Fine for a demo, so the $0.50/day cap is the real limit, not the model price.
2. **Evals are the budget killer.** 15 scenarios × pass^3 = 45 runs ≈ $12.6–28 per full eval run on Sonnet-class (uncached/cached). One CI run costs more than your monthly infra budget. Therefore: CI gate uses Haiku-class or replayed recorded tool results with Sonnet only on a nightly/manual job; local dev uses Gemini Flash on synthetic logs (matches your handoff). Budget eval spend separately (suggest $10/month, outside the $20 infra cap — **your call, Q5**).
3. Use two model roles: `llm-extractor` (Haiku-class, no tools, quarantine) and `llm-investigator` (Sonnet-class). The extractor adds ~$0.01–0.03/run.

### 9.2 Comparison

| Criterion | Claude via Bedrock | Gemini (API/Vertex) | Winner |
|---|---|---|---|
| Cost/run (above) | $0.28–0.62 | $0.04–0.07 | Gemini by 5–9× |
| Latency | Per call ~5–15 s for 10–30k-token context with tool use (my estimate, `[unverified]`); 10 steps ≈ 1.5–2.5 min | Flash typically faster (~2–6 s/call, `[unverified]`); 10 steps ≈ 40–90 s | Gemini, but both fit comfortably in 540 s; latency is dominated by 5-min CloudTrail lag, not LLM |
| Data egress | Stays inside AWS account boundary; invocations governed by IAM, loggable in CloudTrail; Bedrock states it doesn't use inputs to train `[unverified: confirm in Bedrock data-protection docs]` | Logs leave AWS to Google; **free tier terms allow use for product improvement `[unverified]`** ⇒ never real account logs on free tier | Bedrock |
| Credentials | IAM role, no long-lived key | API key in SSM, long-lived secret in a security tool, which is a bad look | Bedrock |
| Guardrails / policy | Bedrock Guardrails available (needed for your Jun–Jul 2027 AWS GenAI cert double-dip) `[unverified: coverage for tool-use content]` | Different safety settings; no AWS cert value | Bedrock |
| Tool use / long-horizon reliability | Claude tool-use is strong; you have fewer calibration unknowns than Gemini for multi-step tool loops | Gemini 2.5 Flash is solid on structured extraction (your GLP-1/bill work) but you have no measured security-triage data | Slight Bedrock (unmeasured, weak claim) |
| Access friction / free plan | **Risk:** AWS free plan credits may not cover third-party models on Bedrock; model access/enablement and quotas for new accounts may be low `[unverified]` | Free tier generous | Gemini — **verify in W1, could change the recommendation** |
| Eval/OSS story | Provider-neutral harness (`llm-runtime` interface) lets the OSS kit run both | same | tie |

**Recommendation: Bedrock Claude for the deployed runtime, Gemini Flash for local dev/eval iteration on synthetic data only.** Security (no key, no egress, Guardrails) outweighs a cost gap that is negligible at production volume. The kill criterion: if W1 shows Bedrock Claude on the free plan costs real money beyond the $8/month cap or quota blocks you (e.g., <5 requests/min `[unverified]`), fall back to Gemini on Vertex/API with synthetic-only logs and say so in the README. The harness must define a single `llm-runtime` interface now so this swap costs <1 day.

Model IDs/regions: do not hardcode until confirmed; Bedrock may require cross-region inference profiles `[unverified]` (current Claude 5-family model IDs per the model list: `claude-sonnet-5-5`, `claude-haiku-5-5`; the Bedrock-side IDs may differ, verify in the console).

---

## 10. Latency budget (SLO draft, estimates)

| Segment | PATH-LIVE | PATH-REPLAY |
|---|---|---|
| API call → event visible | seconds–2 min `[unverified]` | ≤5 min typical [verified: https://aws.amazon.com/cloudtrail/faqs/] |
| Gate + queue | <2 s | <2 s |
| Cold start container (Lambda, up to 10 GB image [verified: Lambda quotas page]) | 1–5 s | 1–5 s |
| Investigation | 1.5–4 min | 1.5–4 min |
| Notify | <5 s | <5 s |
| **Total, median target** | **≤ 5 min** | **≤ 10 min** |

Handoff metric "median triage time" = investigation segment only (event-queued → report written). Define it that way in file 05 (evals).

---

## 11. Deviations from / flags against the handoff plan

1. **W9 "EventBridge → Lambda (container) → …" ignores that EventBridge rarely sees read-only events and may split IAM events into us-east-1** `[unverified]`. Region choice (§0 D6) must be made **before W1 Terraform**, not W9.
2. **CloudTrail → S3 → EventBridge hop-chain replaced** by two paths (D1). Your W2 loader work targets PATH-REPLAY and is not wasted.
3. **Lambda split + separate `fn-tools` Lambda** are extra infra not in the plan (+≈6 h across W4/W9). If time-boxed, cut `fn-tools`-as-Lambda first and keep TB4 on stdio, but then say publicly that TB4 is not an IAM boundary.
4. **Sweeper, budget table, reconcile job** are new scope (≈4–5 h total). Worth it: they are your "partial report" and "missed event" answers. Drop the reconcile job first if W9 slips.
5. Plan says "cost per investigation" and "infra < $20/month" as launch metrics; LLM spend for evals is **not** in that budget unless you decide it is (Q5).
6. W3 says "pre/post-tool hooks (block writes…)". With D3/D4 there are no write tools to block at the harness; hooks become *time-window caps, result size caps, tainting/typing*. Rename in file 03.

---

## 12. Interface contracts reserved for later files

| Name | Defined in | Notes |
|---|---|---|
| `Case` | 02 | `case_id, incident_key, seed_event_ids[≤50], window{start,end}, principal_hash, rule_id, tier, path` |
| `Report` | 02/03 | `run_id, status (enum §8), verdict, technique (MITRE ATT&CK id), severity, confidence, cited_event_ids[], coverage_watermark, evidence_summary, proposals[]` |
| `Proposal` | 03 | `proposal_id, action (enum), target, evidence_ids[], hash` |
| `tool_error` | 03 | typed errors from `mcp-tools` |
| Tool names `ct_*`, `iam_*`, `res_*` | 03/04 | reserved only |
| `llm-runtime` interface | 03 | provider-neutral; implementations `bedrock`, `gemini` |
| Eval metrics | 05 | per handoff §4 |
| Threat model rows | 06 | extends AI-01..09 and TB0..TB10 here |

---

## Assumptions
1. Single sandbox AWS account, one trail, one region of interest (`us-east-1`), ≤ a few dozen Tier-1 events/day outside Stratus runs.
2. Python on Lambda container (version undecided; I'd pick 3.12 for dependency maturity `[unverified: confirm current Lambda base-image support and that 3.13 isn't needed]`).
3. Human approver is a single person (you); Slack workspace available.
4. Terraform manages everything including `fn-*` and IAM roles.
5. Token/price figures in §9 are rough planning numbers, not measurements.

## Open questions
- **Q1** Region: OK with `us-east-1` for all of it? (Handoff leaves AWS region blank. Hyderabad latency is irrelevant here; it's all async.)
- **Q2** Python version, and is Slack the primary channel (vs email-only)?
- **Q3** Do you accept making a W1 spike (≈1 h): create a trail, run `ListBuckets`/`CreateUser` and see which events reach EventBridge in which region and how fast? Decides D1/Tier 2.
- **Q4** Is `fn-tools` as a separate Lambda in scope, or stdio-only with the boundary documented as soft?
- **Q5** Do eval runs count against the $20/month cap? If yes, the nightly Sonnet eval is dead and you evaluate on Haiku/Gemini only.
- **Q6** Agent SDK for W4: unchanged, undecided. Nothing here depends on it, since the harness is the from-scratch artifact and the SDK is the comparison.

## Confidence per section
| Section | Confidence | Why |
|---|---|---|
| §0 Decisions | Medium-high | Logic sound; D6 depends on unverified region behaviour |
| §1–3 Names/components/hops | High | Design choices, no external facts beyond Lambda/SQS |
| §4 Diagram | Medium | Mermaid not rendered here; check once on GitHub |
| §5 Boundaries & AI-points | High on structure, medium on field limits | Name-length numbers `[unverified]` |
| §6 Triggers | Medium | Event-name list is standard, but EventBridge delivery of each event is unchecked |
| §7 Dedup/limits | High on mechanism, medium on numbers | Thresholds (30 min, 20/h) are my picks; tune with W5 data |
| §8 Failure modes | High on Lambda/CloudTrail items (verified), medium on Bedrock exception names | |
| §9 LLM | Medium on cost ranking (prices unverified), medium-low on latency numbers | Direction is safe; absolute numbers are not |
| §10 Latency | Low-medium | EventBridge latency unmeasured |

## What I must verify (your checklist, in priority order)
1. **Bedrock on the AWS free plan:** is Claude usable, are third-party model charges credit-eligible, what are default quotas (RPM/TPM) for a new account? Blocks D5 if wrong.
2. **EventBridge "AWS API call via CloudTrail" behaviour:** read-only events delivered? IAM/STS/ConsoleLogin only in us-east-1? Actual latency? (Docs page not reached in my fetch; try the "AWS API call via CloudTrail" page, or the spike in Q3.)
3. **Live Bedrock + Gemini pricing** and prompt-caching discount/minimum-token rules; re-run §9.1 table with real numbers.
4. SQS visibility-timeout guidance for Lambda (I tagged the multiple `[unverified]`) and EventBridge target retry defaults.
5. S3 conditional-write support for exactly-once report write (alternative: DynamoDB `ddb-dedup` lock on `run_id`).
6. Meta "Agents Rule of Two" wording, so §5.2's framing cites the real definition.
7. Render the Mermaid in §4 on GitHub.

Verified this session (primary pages read): CloudTrail ~5-min delivery and duplicate events sharing `eventID` (CloudTrail FAQ); Lambda 900 s timeout, 10 GB image, 1 MB async payload, 250 MB unzipped zip (Lambda quotas page); Lambda SQS at-least-once; `LookupEvents` 2 req/s/region and 90-day window (API reference).
