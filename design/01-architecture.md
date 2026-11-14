# 01 - System architecture: CloudTrail triage agent

| | |
|---|---|
| File | `/design/01-architecture.md` in `MTS-29/security_agent` |
| Status | v1 of the restarted design set, 14 Nov 2026. First file; nothing earlier to be consistent with. |
| Purpose | Name every component, hop and trust boundary so files 02 to 10 can cite them verbatim. |
| Fixed inputs (Taqui) | us-east-1. Python 3.12. Slack primary. Tool server on stdio until W8, separate-Lambda decision in W9. Evals: own USD 10/month budget outside the USD 20/month infra cap; CI evals on Haiku or Gemini, Sonnet only for the frozen final run; a full eval run under USD 5. |
| Decided here | Runtime LLM (section 10). Everything tagged D-## (section 11). |

## 0. ID scheme (cite these verbatim)

| Prefix | Meaning | Defined in | Range used here |
|---|---|---|---|
| `C##` | Component | section 4 | C01 to C28 |
| `H##` | Hop (one directed data flow between components) | section 5 | H01 to H24 |
| `TB#` | Trust boundary | section 6 | TB0 to TB9 |
| `AI-##` | Attacker-input point (where attacker-controlled data enters or re-enters) | section 7 | AI-01 to AI-16 |
| `TG-##` | Trigger class (what starts an investigation) | section 8.1 | TG-01 to TG-09 |
| `DD-#` | Dedup layer | section 8.2 | DD-1 to DD-5 |
| `L-##` | Limit (rate, budget, size, time) | section 8.3 | L-01 to L-14 |
| `F-##` | Failure mode | section 9 | F-01 to F-30 |
| `INV-#` | Architecture invariant | section 2 | INV-1 to INV-7 |
| `D-##` | Decision made in this file | section 11 | D-01 to D-15 |
| `ACT-#` | External actor | section 4 | ACT-1 to ACT-4 |
| `Q-A#`, `V-A#` | Open question, item to verify (A = this file) | section 15 | |
| `T-##`, `P-##` | Reserved for later files. Not defined here. | | |
| `R##` | Source reference | section 16 | R01 to R31 |

Claim tags: `[verified: R##]` means I read that source on 14 Nov 2026. `[unverified]` means from memory or estimate; every such item that matters is repeated in section 15.4.

Taint labels used in the hop table: **RAW** = bytes an attacker chose, as logged. **TYPED** = reduced by deterministic code to an enum, a validated ID or a number. **LLM** = model output; tainted until deterministic code validates it.

## 1. Verdict in ten lines

1. Your hop chain is right as a spine but hides two functions you need and one you should not build yet. You need a deterministic **gate** (C05) in front of the agent and a deterministic **notifier** (C16) behind it. You should not build an executing **remediator** (C20) in the 12 weeks; ship it as dry-run.
2. Keep the trigger on **S3 log-file arrival** (your chain), not on direct CloudTrail API events in EventBridge. It costs about 5 minutes of latency and buys all-region coverage, read-only events, and a gate that replays offline in evals unchanged (D-01).
3. **Runtime LLM: Claude Sonnet 5.5 on Bedrock**, through the `us.` inference profile, with Haiku 5.5 for dev and CI. Reason order: eval parity (your frozen run is on Sonnet), security (IAM role, no stored key, data stays in AWS), then cost. Latency does not decide anything (section 10).
4. Gemini no longer has a cost edge. Haiku 5.5 lists at USD 0.10 / 0.50 per MTok [verified: R17]; Gemini 3.8 Flash is 0.75 / 3.75 and **doubles on 1 Jan 2027**, inside your 12 weeks [verified: R21].
5. "us-east-1" needs a footnote: Sonnet 5.5 has **no in-region inference** on Bedrock. The `us.` profile runs requests in us-east-1, us-east-2 or us-west-2 [verified: R15].
6. The **Lambda 15-minute cap is a non-problem**. An investigation that needs more than 10 minutes has already blown the money budget. No checkpoint/resume, no Step Functions (D-06).
7. The **USD 5 eval rule and the Sonnet frozen run barely fit**: 45 runs cost about USD 4.75 expected and USD 9.90 if prompt caching misses (section 8.4). That margin is too thin to promise.
8. **Bedrock access is the top schedule risk**, not a W9 detail. New accounts can have zero Claude quota and the free plan may not sell Marketplace models at all. Test it in W1 (V-A1).
9. A security agent on Sonnet 5.5 can be **refused by the model's own safety classifiers**, and an attacker can try to induce that through log text (F-22). Nothing in your plan measures it yet.
10. Scope: the design as drawn is about 21 hours of W9-class work against 10 to 11 available. Section 13 splits it into three tiers and says what to cut.

## 2. Scope and invariants

In scope: one sandbox AWS account, monitored and hosted in the same account (D-04), management events from one multi-region trail, investigation by an LLM agent with read-only tools, a report, a Slack message, a recorded human decision.

Out of scope for v1: multi-account or organization trails, auto-remediation without a human, S3 data events at scale, GuardDuty or Security Hub as sources, a web UI.

| ID | Invariant | Why it exists |
|---|---|---|
| INV-1 | Detection and the first alert never depend on the LLM. The gate posts a deterministic alert before any model call. | LLM outage, refusal, injection or budget exhaustion must degrade to "alert only", never to silence. |
| INV-2 | The LLM plane (C09) has no AWS write permission on monitored resources and exactly one output: JSON objects in C14. | Removes "change state" and "talk to the outside" from the process that reads attacker text. File 03 audits this. |
| INV-3 | Anything derived from log content or model output is tainted until deterministic code validates it against a schema. A cited event ID is valid only if a tool returned that event in the same investigation. | Stops invented evidence and stops attacker text from being promoted to fact. |
| INV-4 | The pipeline recognises itself only by role ARN, never by an attacker-settable string (userAgent, session name, tag). | userAgent is free text up to 1 KB [verified: R03]. |
| INV-5 | Every LLM spend passes admission control (L-01 to L-09). When a limit trips, the system emits the alert and a "suppressed" marker. | Cost cap that cannot be turned into a blind spot silently. |
| INV-6 | Remediation runs only after a signed human approval, in a component the LLM cannot invoke, with parameters read from the stored report and re-checked against live state. | The only write path stays outside the injection blast radius. |
| INV-7 | Every hop is at-least-once. Every consumer is idempotent (DD-1 to DD-5). | CloudTrail, S3 notifications, EventBridge and SQS all redeliver [verified: R02, R04, R05]. |

## 3. Diagram

Solid arrows are data flow, labelled with hop IDs. Dashed boxes are optional or stretch components.

```mermaid
flowchart LR
  ACT["ACT-1..3 API callers: attacker, Stratus, benign"]
  APR["ACT-4 approver"]

  subgraph ZL["AWS-managed log pipeline"]
    C01["C01 aws-control-plane"]
    C02["C02 trail"]
    C03[("C03 trail-bucket")]
  end

  subgraph ZD["Deterministic plane, no LLM"]
    C04["C04 ingest-rule"]
    C05["C05 gate"]
    C06[("C06 state-table")]
    C07["C07 work-queue"]
    C08["C08 dlq"]
    C15["C15 notify-rule"]
    C16["C16 notifier"]
    C18["C18 email-topic"]
    C19["C19 approval-fn"]
  end

  subgraph ZA["LLM plane: C09 agent-fn container"]
    C10["C10 harness"]
    C11["C11 tool-server, MCP stdio"]
    C12["C12 llm-adapter"]
  end

  C13["C13 llm-endpoint, Bedrock us. profile"]
  C14[("C14 report-store")]
  C17["C17 slack-app"]

  subgraph ZW["Write plane"]
    C20["C20 remediator, dry-run in v1"]
  end

  ACT -- "H01 TB1" --> C01
  C01 --> C02
  C02 -- "H02 TB2" --> C03
  C03 -- "H03" --> C04
  C04 -- "H04" --> C05
  C05 -- "H05 TB2" --> C03
  C05 <-- "H06" --> C06
  C05 -- "H07 alert" --> C14
  C05 -- "H08 delay 300 s" --> C07
  C07 -- "H09 TB3" --> C10
  C10 <-- "H10 TB4" --> C11
  C11 -- "H11 TB5" --> C03
  C11 -- "H12 TB5" --> C01
  C10 --> C12
  C12 <-- "H13 TB6" --> C13
  C10 -- "H14 TB3" --> C14
  C14 -- "H15" --> C15
  C15 --> C16
  C16 -- "H16 TB7" --> C17
  C16 -- "H17 TB7" --> C18
  APR --> C17
  C17 -- "H18 TB8" --> C19
  C19 -- "H19" --> C06
  C19 -- "H20 TB9" --> C20
  C20 -- "H21 TB9" --> C01
  C07 --> C08
  C08 -- "H22" --> C16
```

Not drawn to keep the picture readable: C21 secrets (read by C16, C19), C22 observability (H24, from everything), C23 canary, C24 replay-store, C25 ci (H23, TB0), C26 image-repo, C27 tf-state, C28 trace-export.

## 4. Components

Physical names: `secagent-<env>-<logical-name>`, env in {`sbx`}. Logical names below are the stable ones.

### 4.1 External actors

| ID | Actor | Trust |
|---|---|---|
| ACT-1 | Attacker with some credential in, or some cross-account path into, the sandbox account | Hostile. Chooses API calls and every free-text field in them. |
| ACT-2 | Stratus Red Team run by Taqui (ground truth) | Trusted operator, but its events are processed exactly like ACT-1's. |
| ACT-3 | Benign automation and humans (Terraform, console use, AWS services) | Not hostile, not trusted as input. Source of false positives. |
| ACT-4 | Approver (Taqui) in Slack | Trusted to decide, assumed to skim. Target of social engineering through the report (AI-13). |

### 4.2 Component table

| ID | Logical name | What it is | Plane | Holds | Build week |
|---|---|---|---|---|---|
| C01 | `aws-control-plane` | AWS APIs of the sandbox account. Source of activity, target of read tools and of remediation. | AWS | | exists |
| C02 | `trail` | One multi-region CloudTrail trail. Management events, read and write. Log file validation on. S3 data events off except scenario buckets (TG-08). | AWS-managed | | W1 |
| C03 | `trail-bucket` | S3 bucket for CloudTrail logs and digests. EventBridge notifications on. Evidence system of record (D-05). | AWS-managed data, our bucket | all evidence | W1 |
| C04 | `ingest-rule` | EventBridge rule on the default bus: S3 `Object Created`, bucket = C03, key under `AWSLogs/<acct>/CloudTrail/`, suffix `.json.gz`. Digest and Insight prefixes excluded. | deterministic | | W9 |
| C05 | `gate` | Zip Lambda, Python 3.12, 512 MB, 60 s. Parses one log object, matches TG rules, dedups, admits or suppresses, writes the alert, enqueues work. No LLM. | deterministic | read C03; write C06, C07, C14 `alerts/` | W9 (matcher is a library from W5) |
| C06 | `state-table` | One DynamoDB table, on-demand, TTL on. Dedup keys, investigation records and state, budget counters, approval records. | deterministic | | W9 |
| C07 | `work-queue` | SQS standard queue. Delay 300 s, visibility 900 s, maxReceiveCount 2. | deterministic | | W9 |
| C08 | `dlq` | Dead-letter queues: `work-dlq`, `gate-dlq`, `notify-dlq`. 14-day retention, alarm on depth > 0. | deterministic | | W9 |
| C09 | `agent-fn` | Container-image Lambda, Python 3.12, 1024 MB, timeout 600 s. Hosts C10, C11, C12. Batch size 1, max concurrency 2 (L-01). | LLM | role: Bedrock invoke, read tools, write C14 `reports/` `traces/`, narrow C06 | W9 |
| C10 | `harness` | The agent loop: budgets, hooks, report validation, traces. Spec in file 04. | LLM | | W3 |
| C11 | `tool-server` | MCP server with the read tools. Child process of C10 over stdio until W8. Two back-ends: `live` (C03, C01) and `replay` (C24). Spec in file 05. | LLM | AWS read credentials (shared role, see TB4) | W4 |
| C12 | `llm-adapter` | One internal interface, pluggable provider back-ends. Converts tool schemas, counts tokens, enforces per-call timeout. | LLM | | W3 |
| C13 | `llm-endpoint` | Bedrock runtime in us-east-1, inference profile `us.anthropic.claude-sonnet-5-5` [verified: R15]. | provider | | W1 access check |
| C14 | `report-store` | S3 bucket, versioned, SSE-S3, EventBridge notifications on. Prefixes `alerts/`, `reports/`, `traces/`, `results/`. | shared store | | W9 (local dir in W3) |
| C15 | `notify-rule` | EventBridge rule: `Object Created` in C14 under `alerts/`, `reports/`, `results/`. | deterministic | | W9 |
| C16 | `notifier` | Zip Lambda, 256 MB, 30 s. Validates the JSON against the schema again, renders a fixed template, posts to Slack, falls back to email. The model never writes Slack markup. | deterministic | read C14; Slack bot token | W9 |
| C17 | `slack-app` | Slack app in Taqui's workspace: bot token, one channel, interactivity URL = C19. | external SaaS | | W9 |
| C18 | `email-topic` | SNS topic with one confirmed email subscription. Fallback and alarm channel. | deterministic | | W1 (budget alerts reuse it) |
| C19 | `approval-fn` | Zip Lambda behind a Function URL (auth NONE). Verifies the Slack signature, checks the approver allow-list, records the decision, invokes C20. | deterministic, internet-facing | Slack signing secret; write C06 | Tier 2 |
| C20 | `remediator` | Zip Lambda. Reads the approved proposal from C14, re-checks live state, executes one allow-listed action. **Dry-run in v1**: posts the exact command, executes nothing. | write | the only role with write on monitored resources (none in dry-run) | Tier 2 dry-run, Tier 3 real |
| C21 | `secrets` | SSM Parameter Store SecureString: Slack bot token, Slack signing secret. | deterministic | | W9 |
| C22 | `observability` | CloudWatch Logs, metrics, alarms; AWS Budgets at USD 5 and USD 15. | deterministic | | W1, W10 |
| C23 | `canary` | Optional. Scheduled no-op API call that the gate must see within 90 minutes, else alarm (F-01). | deterministic | | Tier 3 |
| C24 | `replay-store` | Scenario snapshots for evals (files 07, 08). Same C10 and C11 code, `replay` back-end. | offline | | W5 |
| C25 | `ci` | GitHub Actions with OIDC roles: plan, apply, eval. | deploy | | W6, W10 |
| C26 | `image-repo` | ECR repository for the C09 image. | deploy | | W9 |
| C27 | `tf-state` | S3 backend for Terraform state. | deploy | | W1 |
| C28 | `trace-export` | Optional LangSmith or OTel export in W10. Third party; receives tainted text (AI-16). | external SaaS | | W10 |

Why three small zip Lambdas instead of one container that does everything: each has a different role. C05 reads raw attacker bytes and can spend money. C16 holds the Slack token. C19 is reachable from the internet. Putting any two in one function merges their IAM roles. Cost of the split: about 3.5 h of Terraform and handlers (section 13).

## 5. Hops

| ID | From -> To | Mechanism, auth | Payload | Taint | Boundary | Delivery |
|---|---|---|---|---|---|---|
| H01 | ACT -> C01 | AWS API call, SigV4 or console | API request | RAW | TB1 | n/a |
| H02 | C01 -> C02 -> C03 | CloudTrail writes gzip JSON log files. Average about 5 min after the call, not guaranteed [verified: R01]. One file about every 5 min per active region [verified: R02]. | CloudTrail records | RAW inside an authentic envelope | TB2 | at least once; duplicate events possible, same `eventID` in most cases [verified: R01] |
| H03 | C03 -> C04 | S3 Event Notification to EventBridge. Usually seconds, sometimes a minute or more [verified: R04]. | bucket, key, size, etag | TYPED (key is AWS-generated) | none | at least once [verified: R04] |
| H04 | C04 -> C05 | Rule target, async Lambda invoke. EventBridge retries 24 h, up to 185 times, then drops unless a DLQ is set [verified: R05]. | S3 event | TYPED | none | at least once |
| H05 | C05 -> C03 | `GetObject`, gate role | one log file | RAW | TB2 (first place our code parses attacker bytes) | n/a |
| H06 | C05 <-> C06 | DynamoDB conditional writes | dedup keys, counters, investigation record | TYPED | none | n/a |
| H07 | C05 -> C14 | `PutObject` `alerts/<investigation_id>.json`, `If-None-Match: *` | deterministic alert: trigger class, event name, time, region, actor ARN, event IDs | TYPED plus one RAW-derived field (actor ARN, AI-04) | none | idempotent |
| H08 | C05 -> C07 | `SendMessage`, DelaySeconds 300 (max allowed is 900 [verified: R10]) | work item: investigation ID, seed event IDs, S3 keys, trigger class. **No free text.** | TYPED | none | at least once |
| H09 | C07 -> C09 | Lambda event source mapping, batch 1, max concurrency 2 | work item | TYPED | TB3 (in) | at least once |
| H10 | C10 <-> C11 | MCP over stdio: newline-delimited JSON-RPC on the standard streams of a client-launched subprocess [verified: R23] | tool calls (LLM) and tool results (RAW in typed wrappers) | LLM out, RAW back | TB4 | in-process |
| H11 | C11 -> C03 | `ListObjectsV2`, `GetObject` under the CloudTrail prefix, capped (F-18) | log records | RAW | TB5 | n/a |
| H12 | C11 -> C01 | Read-only IAM and resource APIs from an allow-list (file 06) | live configuration | RAW (AI-08) | TB5 | n/a |
| H13 | C10 -> C12 <-> C13 | Bedrock runtime, SigV4 with the C09 role, TLS 1.2+ [verified: R14] | prompt with RAW evidence; completion | RAW out, LLM back | TB6 | request/response |
| H14 | C10 -> C14 | `PutObject` `reports/<id>.json` with `If-None-Match: *`; `traces/<id>/<step>.json` per step | report, trace | LLM (validated by C10, still tainted) | TB3 (out) | idempotent |
| H15 | C14 -> C15 -> C16 | S3 notification to EventBridge to Lambda | bucket, key | TYPED | none | at least once |
| H16 | C16 -> C17 | Slack Web API over HTTPS with bot token | rendered message, buttons carrying only investigation ID and action ID | LLM and RAW-derived, rendered by fixed template | TB7 | retried |
| H17 | C16 -> C18 | SNS publish | reduced text: IDs, verdict enum, link. No RAW strings. | TYPED | TB7 | at least once |
| H18 | ACT-4 -> C17 -> C19 | Slack interactivity POST to the Function URL. HMAC-SHA256 over `v0:timestamp:body` with the signing secret; reject if older than 5 min [verified: R24]. Must answer within 3 s [verified: R25]. | action ID, Slack user ID, investigation ID | untrusted until the signature verifies | TB8 | Slack retries |
| H19 | C19 -> C06 | conditional update `AWAITING_APPROVAL -> APPROVED or REJECTED` | decision record | TYPED | none | idempotent |
| H20 | C19 -> C20 | async invoke with investigation ID and proposal ID only | IDs | TYPED | TB9 | at least once |
| H21 | C20 -> C01 | one allow-listed write API call (Tier 3 only) | parameters read from C14, re-validated | LLM-derived, re-validated | TB9 | once, guarded by C06 |
| H22 | C08 -> C16 | SQS trigger on `work-dlq` | failed work item | TYPED | none | at least once |
| H23 | C25 -> AWS | GitHub OIDC to plan, apply and eval roles; image push to C26 | code, prompts, Terraform | trusted only as far as the repo is | TB0 | n/a |
| H24 | all -> C22, C10 -> C28 | CloudWatch Logs; optional trace export | logs and traces with RAW and LLM text | RAW, LLM | TB7 for C28 | n/a |

Timers for the "median triage time" launch metric, so nobody argues later: `t0` = `eventTime` of the first seed event. `t1` = C03 object creation. `t2` = alert posted. `t3` = report posted. Report **detection lag** `t2 - t0` (AWS-controlled, about 5 to 6 min) and **triage time** `t3 - t1` (ours: 300 s settle plus the investigation) separately.

## 6. Trust boundaries

| ID | Boundary | Hops | What changes across it | Control owner |
|---|---|---|---|---|
| TB0 | Build and deploy plane -> account | H23 | Whoever can merge to the repo or assume the CI roles can change code, prompts and IAM. | File 06 (OIDC roles), file 08 (CI). |
| TB1 | API caller -> AWS control plane | H01 | AWS authenticates the caller. AWS does not sanitise names, tags, documents or userAgent. | Not ours. Assume hostile content. |
| TB2 | AWS-managed log pipeline -> our code | H02, H05 | The envelope is authentic if the object really came from CloudTrail. The content is attacker-chosen. First parse of attacker bytes. | C05 parser limits (L-11), bucket policy on C03, AI-09. |
| TB3 | Deterministic plane <-> LLM plane | H09 in, H14 out | Inbound: only IDs cross. Outbound: everything is tainted (LLM). | C10 validation, C16 re-validation (INV-3). |
| TB4 | Harness <-> tool-server | H10 | A protocol boundary where server-side limits live. **Not an IAM boundary while both run in one Lambda role.** | File 05. W9 decision (D-13). |
| TB5 | Tool-server -> AWS data | H11, H12 | Read credentials leave the LLM plane; RAW data comes back. | Allow-listed read actions, server-side caps. |
| TB6 | Account -> LLM provider | H13 | Evidence text leaves our code for the model provider's runtime. On Bedrock it stays inside AWS; providers have no access to prompts or completions [verified: R14]. | Provider choice (section 10). |
| TB7 | Account -> Slack, email, trace SaaS, and the human eye | H16, H17, H24 | Report content leaves AWS and is read by a person who may act on it. | C16 fixed renderer, file 10. |
| TB8 | Internet -> approval endpoint | H18 | Unauthenticated public URL. With auth NONE anyone who has the URL can invoke the function [verified: R09]. The Slack signature is the only authentication. | C19. |
| TB9 | Approval -> write plane | H20, H21 | The only path to a state-changing AWS call. | C20 allow-list, re-validation, INV-6. |

Blunt note on TB4. Until the tool server moves out, the child process inherits the same execution-role credentials as the harness. The stdio split gives you a clean place for server-side limits and a real MCP client/server, which is what W4 is for. It does not stop a bug in one process from using the other's permissions. Options in W9 are in D-13.

## 7. Attacker-input points

Every row is a place where data chosen by ACT-1 enters or re-enters the system. Field size limits are from the CloudTrail record reference [verified: R03].

| ID | Input | Enters at | Limit, charset | Reaches | Notes |
|---|---|---|---|---|---|
| AI-01 | `userAgent` | H02 | Free text, truncated at 1 KB | C05, C11, C13 | The classic injection carrier. Fully attacker-chosen. |
| AI-02 | Names in `requestParameters` and `resources`: user, role, policy, bucket, function, key pair, trust anchor | H02 | Service-specific charsets [unverified]; field omitted above 100 KB | C05, C11, C13, C16 | Short but shown to the human. |
| AI-03 | Documents in `requestParameters`: policy JSON, user data, descriptions, tag keys and values | H02 | Up to 100 KB total | C11, C13 | Largest carrier. Tool outputs must not pass these through whole (file 05). |
| AI-04 | Identity strings: `RoleSessionName` (appears inside `userIdentity.arn` and `principalId`), user name, `sourceIdentity`, federated names | H02 | IAM charset [unverified] | C05, C06 keys, C16, C13 | Reaches Slack through the **deterministic** alert too (H07). Dedup must not key on session name (DD-3). |
| AI-05 | `errorCode`, `errorMessage` | H02 | Truncated at 1 KB each | C11, C13 | Services echo request input into errors. |
| AI-06 | `responseElements`, `additionalEventData`, `serviceEventDetails` | H02 | 100 KB, 28 KB, 100 KB; omitted above | C11, C13 | Partly attacker-chosen. |
| AI-07 | `tlsDetails.clientProvidedHostHeader`, `sourceIPAddress` | H02 | Host header is client-provided | C11, C13 | Treat the host header as free text. |
| AI-08 | Live resource state read by tools: tags, descriptions, inline policy names and bodies, function configuration | H12 | Service limits | C11, C13 | Persistent injection: planted once, read by every later investigation. |
| AI-09 | Forged or altered objects in C03 | H03, H05, H11 | Needs `s3:PutObject` on C03 | C05, C11 | Envelope authenticity fails. Digest validation is hourly [verified: R02], so it cannot protect a triage that runs within minutes. |
| AI-10 | Event volume and timing | H02 | Attacker's API rate | C05, C06, cost | Flooding to exhaust L limits or bury the real event. Not text, still input. |
| AI-11 | Model output | H13 back, H14 | L-08 | C10, C14, C16, C17, C20 | Second-order: carries attacker intent into the report and the proposal. |
| AI-12 | Inbound Slack requests | H18 | HTTP body | C19 | Forgery and replay. |
| AI-13 | The rendered message as read by ACT-4 | H16 | Slack limits | the human | Social engineering: links, mentions, fake urgency, a "fix" that grants access. |
| AI-14 | Events caused by the pipeline's own roles, and events that imitate them | H02 | | C05 | Self-trigger loop and blind-spot risk (F-29, TG-09, INV-4). |
| AI-15 | Repo content: prompts, scenario files, dependencies, tool descriptions | H23 | | everything | Supply chain. File 09 and file 08. |
| AI-16 | Trace and log sinks | H24 | | C22, C28 | RAW text lands in a third-party UI if C28 is enabled. |

Things that are **not** attacker-controlled and may be trusted as typed values after validation: `eventID` (GUID generated by CloudTrail [verified: R03]), `eventTime`, `awsRegion`, `eventSource`, `eventName`, `recipientAccountId`, the S3 key of a genuine CloudTrail object.

## 8. Triggers, dedup, limits, cost

### 8.1 Which events trigger an investigation

Rules live in a pure function (built in W5 for evals, reused by C05 in W9). Classes map to the Stratus Red Team AWS catalogue, 46 techniques as listed on 14 Nov 2026 [verified: R26]. Event names are from memory of the AWS APIs and must be confirmed against real detonations in W2 [unverified].

| ID | Class | Fires on | Mode | Priority | Stratus coverage |
|---|---|---|---|---|---|
| TG-01 | Logging tamper | `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`, lifecycle or policy change on C03, `DeleteFlowLogs`, delete of DNS query logging, `LeaveOrganization` | single event | critical | `defense-evasion.*` (7) |
| TG-02 | IAM persistence and privilege escalation | `CreateUser`, `CreateAccessKey`, `CreateLoginProfile`, `UpdateLoginProfile`, `Attach*Policy`, `Put*Policy`, `CreateRole`, `UpdateAssumeRolePolicy`, Roles Anywhere `CreateTrustAnchor`, `GetFederationToken` | single event | critical | `persistence.iam-*`, `rolesanywhere-*`, `sts-federation-token`, `privilege-escalation.*` (8) |
| TG-03 | Sharing and exposure | `ModifySnapshotAttribute`, `ModifyImageAttribute`, `ModifyDBSnapshotAttribute`, `PutBucketPolicy`, `AuthorizeSecurityGroupIngress` from 0.0.0.0/0 | single event | high | `exfiltration.*` (6) |
| TG-04 | Code and command execution | Lambda `UpdateFunctionCode`, `AddPermission`, layer changes; `RunInstances` with unusual types; user-data changes; `SendCommand`, `StartSession`; SageMaker lifecycle config; `CreateKeyPair`; EC2 Instance Connect and serial console key push | single event | high | `execution.*`, `persistence.lambda-*`, `ec2-create-suspicious-keypair`, `lateral-movement.*` (11) |
| TG-05 | Credential access burst | `GetSecretValue` on 10 or more distinct secrets in 5 min, any `BatchGetSecretValue`, decrypting `GetParameter(s)` 10 or more in 5 min, `GetPasswordData` 3 or more | threshold | high | `credential-access.*` except instance-credential theft (4) |
| TG-06 | Console and root | `ConsoleLogin` without MFA; any root activity | single event | high | `initial-access.console-login-without-mfa` (1) |
| TG-07 | Enumeration burst | 20 or more `AccessDenied` from one actor in 5 min; SES enumeration; instance user-data downloads | threshold | medium | `discovery.*` in part (2 of 3) |
| TG-08 | Impact | `DeregisterImage`; Bedrock `InvokeModel` by a non-pipeline principal; S3 delete or overwrite bursts **only where data events are enabled** | mixed | high | `impact.*` (2 of 5 without data events) |
| TG-09 | Pipeline integrity | Any event by a pipeline runtime role outside its expected action set; any change to C02 to C09, C14 to C21 by anyone except the CI apply role | single event | critical, **alert only, never LLM** | none (ours) |

Coverage is 41 of 46 techniques from management events alone, by the counts in the last column [unverified: the technique list is verified, the mapping to event names is not]. Known gaps in v1: the three S3 ransomware techniques need data events; `ec2-steal-instance-credentials` and `ec2-enumerate-from-instance` need a behavioural baseline, not a rule.

Three decisions hidden in this table:

- **Read-only events are triggers** (TG-05, TG-07). This is one reason the trigger is the S3 file and not EventBridge API events, which exclude read-only management events unless each rule opts in [verified: R06].
- **Threshold classes need counters** in C06 per actor, class and 5-minute bucket. That is about 2 to 3 h more than single-event rules. Build single-event classes first.
- **No identity allow-list.** Terraform applies by the CI role will fire TG-02. That is deliberate: suppressing by identity is how attackers hide. Coalescing (DD-3) holds it to one investigation per apply, and it gives you free benign test cases.

### 8.2 Dedup

| ID | Layer | Key | Mechanism | Stops |
|---|---|---|---|---|
| DD-1 | Log object | `obj#<bucket>/<key>#<etag>` | Lease in C06: `IN_PROGRESS` with 5 min expiry, then `DONE`. TTL 7 days. A plain "seen" flag is wrong: a crash after setting it loses the file. | S3 and EventBridge redelivery (H03, H04). |
| DD-2 | Event | `evt#<eventID>` | Conditional put, TTL 7 days. | CloudTrail duplicate events across files (H02). |
| DD-3 | Incident | `inc#<actor_key>` where actor key = IAM user ARN, or **role ARN from `sessionIssuer`, not the session name**, or `root`, or account ID plus principal ID for cross-account | While an investigation for that actor is `PENDING` (inside the 300 s settle), new triggers append their event IDs to it. After it starts, further triggers within 60 min create at most one follow-up. | A Stratus technique is several calls in seconds; without this, each call is a paid investigation. Keying on session name would let the attacker mint unlimited actors (AI-04). |
| DD-4 | Work item | investigation record | Conditional transition `PENDING -> RUNNING` with a 600 s lease and attempt counter. | SQS redelivery (H09) and concurrent duplicates. |
| DD-5 | Output | `reports/<id>.json` with `If-None-Match: *`: a second write gets 412 [verified: R11]; plus `sent#<object key>` in C06 for C16. | Double reports and double Slack posts. |

### 8.3 Limits

| ID | Limit | Value | Enforced by | On breach |
|---|---|---|---|---|
| L-01 | Concurrent investigations | 2 | C07 event source mapping max concurrency (minimum allowed is 2 [unverified]) | Messages wait in C07. |
| L-02 | Per actor | 1 open investigation, plus 1 follow-up per 60 min | C05 via DD-3 | Events appended, no new spend. |
| L-03 | Admissions per hour | 4 | C05 counter in C06 | `SUPPRESSED`, alert still sent. |
| L-04 | Admissions per day | 12 | C05 | same |
| L-05 | Runtime LLM spend per month | USD 6.00, hard. Reserve the worst case (USD 0.22) at admission, settle to actual tokens at the end. | C05 admits, C10 settles | Alert-only mode until the month rolls or Taqui raises it. |
| L-06 | LLM calls per investigation | 8 | C10 | Report `PARTIAL`, reason `budget_exhausted`. |
| L-07 | Cumulative input tokens per investigation | 80,000 | C10 | same |
| L-08 | Output tokens per investigation, thinking included | 4,000 | C10 | same |
| L-09 | Wall clock | Soft deadline 480 s, function timeout 600 s. AWS hard cap is 900 s [verified: R07]. | C10, Lambda | At 480 s stop tools, write the report with what exists. |
| L-10 | Tool calls per investigation; tool result size | 20; 6,000 tokens per result | C11 (server side), C10 | Typed `truncated` flag in the result. |
| L-11 | Gate parse caps | 50 MB uncompressed and 50,000 records per object | C05 | Alert `oversize_log`, no parse beyond the cap. |
| L-12 | Slack volume | 1 alert and 1 report per investigation; suppressed triggers in one digest per hour | C16 | Digest. |
| L-13 | Critical reserve | 4 of the 12 daily admissions and USD 1.80 of L-05 are usable only by TG-01 and TG-02 | C05 | Lower classes suppressed first. |
| L-14 | Approval lifetime | 24 h | C19 on click | `EXPIRED`; the click is refused. |

Why not Lambda reserved concurrency for L-01: you can only reserve "unreserved concurrency minus 100" [verified: R08], and new accounts start with reduced concurrency quotas [verified: R07], reported as 10 [unverified: community report, R31]. On such an account you cannot reserve anything. The SQS mapping limit works regardless.

L-06 to L-08 are ceilings derived from money, not from measured need. W3 gives the first real numbers. If a competent triage needs more than 80k input tokens, the thing that gives is the USD 5 eval rule, and you should hear that in W3, not W10.

### 8.4 What the limits cost

List prices per MTok, input / output: Sonnet 5.5 2.00 / 10.00, cache write 2.50, cache read 0.10; Haiku 5.5 0.10 / 0.50 up to 100k-token prompts [verified: R17]. Bedrock sells Sonnet 5.5 at the same 2.00 / 10.00 on the global profile [unverified: third-party report R19; the AWS pricing page did not render its Claude table for me, R18]. Regional routing carries a 10 percent premium over global [verified: R16].

One investigation at the ceilings (80k in, 4k out):

| Model | No cache | With prompt caching (25% written, 75% read) | 45-run eval (15 scenarios x 3) |
|---|---|---|---|
| Sonnet 5.5, `global.` | USD 0.200 | USD 0.096 | 4.32 expected, 9.00 worst |
| Sonnet 5.5, `us.` (+10%) | USD 0.220 | USD 0.106 | 4.75 expected, 9.90 worst |
| Haiku 5.5 | USD 0.010 | lower | 0.45 |
| Gemini 3.8 Flash to 31 Dec 2026 | USD 0.075 | | 3.38 |
| Gemini 3.8 Flash from 1 Jan 2027 | USD 0.150 | | 6.75, breaks the USD 5 rule |
| Gemini 3.5 Flash-Lite, Gemini 2.5 Flash | USD 0.034 | | 1.53 |
| Gemini 2.5 Flash-Lite | USD 0.010 | | 0.43 |

Gemini prices per MTok: 3.8 Flash 0.75 / 3.75 until 31 Dec 2026, then 1.50 / 7.50; 3.5 Flash-Lite 0.30 / 2.50; 2.5 Flash 0.30 / 2.50; 2.5 Flash-Lite 0.10 / 0.40 [verified: R21].

Consequences:

- **Runtime**: L-05 at USD 6 buys 27 worst-case or about 56 typical Sonnet investigations a month. Use Haiku (1 cent a run) for W9 plumbing tests.
- **Frozen Sonnet eval**: fits USD 5 only if prompt caching works on every step and the judge runs on Haiku. Margin is 5 percent on `us.`, 14 percent on `global.`. Explicit prompt caching is supported for Sonnet 5.5 on `bedrock-runtime`, 512-token minimum, 4 checkpoints [verified: R15]. Batch inference, the usual 50 percent lever, is not supported for this model on Bedrock [verified: R15]. See Q-A2.
- **CI evals on Haiku**: USD 0.45 a run. About 20 CI runs a month fit the USD 10 eval budget next to one frozen run.

### 8.5 Infra budget

| Item | Monthly estimate | Basis |
|---|---|---|
| CloudTrail, first copy of management events | USD 0 | [verified: R02] |
| S3 storage and requests (C03, C14, C27) | under 0.20 | under 1 GB [unverified] |
| EventBridge | under 0.05 | AWS management events free [verified: R12]; S3 opt-in event rate not confirmed [unverified], volume under 30k events |
| Lambda | 0 | about 33k GB-seconds against a 400k always-free allowance [unverified] |
| SQS, SNS, DynamoDB on-demand, CloudWatch Logs | under 0.30 | free allowances [unverified] |
| ECR, one image of about 0.5 GB | 0.05 | [unverified] |
| SSM Parameter Store SecureString, 2 parameters | 0 | [verified: R13, community source] |
| Bedrock runtime | up to 6.00 | L-05 hard cap |
| **Total** | **about 6.60 against the 20.00 cap** | |

What would blow the cap, so do not add them without a decision: a VPC with a NAT gateway (about USD 32 a month [unverified]), KMS customer-managed keys (USD 1 per key [unverified]), Secrets Manager (USD 0.40 per secret [verified: R13]), CloudTrail Lake, data events on busy buckets, Bedrock Guardrails charges [unverified].

## 9. Failure modes

State values used below: `PENDING`, `RUNNING`, `REPORTED` (report status `COMPLETE` or `PARTIAL`), `NOTIFIED`, `AWAITING_APPROVAL`, `APPROVED`, `REJECTED`, `EXPIRED`, `REMEDIATED`, `FAILED`, `SUPPRESSED`.

| ID | Hop | Failure | Detection | Handling | Residual risk |
|---|---|---|---|---|---|
| F-01 | H01, H02 | No logs arrive: trail stopped, selectors changed, bucket policy broken, notification config removed | TG-01 fires on the tamper event itself if it is logged before delivery stops. Optional C23 canary: alarm if no canary event in 90 min. | Deterministic critical alert. | Without C23 a silent pipeline looks like a quiet account. |
| F-02 | H02 | **Log delivery lag** above the 5 min average; no SLA on delivery time [verified: R01] | Metric `delivery_lag = t1 - max(eventTime in file)` | 300 s settle delay (H08). Each report states `evidence_complete_through`. Tools never treat "no events found" as "nothing happened" inside the last 15 min. | Late events missed by a report already sent; the follow-up rule (DD-3) picks them up if they trigger. |
| F-03 | H02 | **Duplicate events** across files | DD-2 | Second copy dropped at the gate; tools dedup by `eventID`. | "In most cases" same eventID [verified: R01]; a duplicate with a new ID would count twice. |
| F-04 | H02 | Events out of order across files | n/a | Tools sort by `eventTime`; nothing assumes file order. | none |
| F-05 | H02 | Field truncated or omitted (userAgent at 1 KB, requestParameters above 100 KB) [verified: R03] | Parser marks `truncated` or `omitted` | Passed to the model as a typed fact, never silently. | An attacker can hide a policy document by making it larger than 100 KB. |
| F-06 | H03, H04 | **Duplicate or late S3 notification** | DD-1 | Lease, then skip. | none |
| F-07 | H04 | EventBridge cannot invoke the gate | EventBridge retries 24 h, 185 times [verified: R05]; target DLQ in C08; alarm | Redrive by hand. | Events dropped only if the DLQ is missing. |
| F-08 | H05 | Poison or oversized log object crashes the gate | Lambda async retries twice [unverified], then `gate-dlq`, alarm | Streaming parse with L-11; a file that fails is alerted as `unparseable_log`. | That file's events are not triaged. |
| F-09 | H05 | Log object missing or access denied at read time | Gate error | Deterministic alert `evidence_missing`. This is itself suspicious. | none |
| F-10 | H06 | C06 throttled or unavailable | Gate error | Fail and retry; never spend LLM money without the budget check. | Alert delayed by the retry. |
| F-11 | H06 | Flood exhausts L-03, L-04 or L-05 (AI-10) | Counters | `SUPPRESSED` with alert and digest; L-13 keeps a reserve for TG-01 and TG-02. | A patient attacker burns the month's budget in about three days, then operates under alert-only. Accepted and documented. |
| F-12 | H07, H08 | Gate crashes between alert write and enqueue | DD-1 lease expires | Retry reprocesses the file; alert write is idempotent (412), enqueue is deduped by DD-3. | none |
| F-13 | H09 | Cold start too slow or image pull fails | Init errors, duration metric | Image under 500 MB, no heavy imports at init. | First run after idle is slower by seconds [unverified]. |
| F-14 | H09 | **Lambda timeout or crash** (hard cap 900 s [verified: R07]; ours 600 s) | Message reappears after 900 s visibility timeout | Second attempt, then `work-dlq`, then C16 posts `FAILED` on the alert thread (H22). maxReceiveCount is 2, below the AWS advice of at least 5 [verified: R08], because every receive can cost USD 0.22. Visibility is 1.5x the function timeout, below the advised 6x [verified: R08], because max concurrency removes the throttling case that 6x exists for [unverified]. | A crash costs up to 15 min before the retry. The alert went out at `t2`, so the human already knows. |
| F-15 | H09 | Duplicate SQS delivery | DD-4 | Second consumer sees a live lease and exits. | none |
| F-16 | H09 | Investigation needs more than one invocation | L-09 | Not supported. `PARTIAL` at 480 s with `needs_human`. No checkpoint, no resume (D-06). | Long investigations are cut short by design. |
| F-17 | H10 | Tool-server hangs, dies, or pollutes stdout | 20 s per-call timeout; JSON-RPC parse error | Restart once, then `PARTIAL` with reason `tool_unavailable`. | none |
| F-18 | H11 | Evidence scan too large or slow | Server-side caps: default window 60 min either side of the seed, at most 24 h, at most 400 objects per call | Typed `truncated: true`; the model is told. | The model reasons from a partial window; the report says so. |
| F-19 | H12 | Read API throttled, denied, or resource already deleted | Typed error result | "Resource no longer exists" is evidence, not an error. | none |
| F-20 | H13 | **LLM timeout, throttle or 5xx** | 60 s per call | At most 2 retries with backoff inside L-09, then `PARTIAL`, reason `llm_unavailable`. After 3 consecutive investigations fail this way, alert-only for 30 min. No silent fallback to another model. | Triage quality drops to the deterministic alert during a provider incident. |
| F-21 | H13 | Zero or tiny Bedrock quota on a new account | `ThrottlingException` on every call | Same as F-20; fix is a quota request (V-A1). | Blocks the whole LLM plane; see section 10.4. |
| F-22 | H13 | **Model refusal**, including refusals induced by attacker text | Refusal stop reason; Bedrock documents a refusal path with fallback credit to Sonnet 5 [verified: R15] | `PARTIAL`, reason `model_refusal`, counted as a metric. No automatic fallback in v1. | Denial of triage by crafted log content. Refusal categories and rates on security content are [unverified]; measure in W3 and attack in W7 (file 09). |
| F-23 | H13 | Output invalid: schema failure, cites an event no tool returned, hits the token cap | C10 validation (INV-3) | One repair attempt inside the budget, then `PARTIAL`, reason `invalid_output`. | none |
| F-24 | H14 | **Partial report** | Report `status` field | A report is one atomic S3 object, so a half-written file cannot exist [unverified]. Logical partials carry `status: PARTIAL` plus a reason, keep every validated finding, and **never carry a remediation proposal or approval buttons**. Traces are written per step, so a crash leaves a usable trail. | none |
| F-25 | H14 | Report write fails or is repeated | Put error; 412 | 3 retries; 412 means "already written" and is success (DD-5). | none |
| F-26 | H15 | Notifier trigger lost or duplicated | DD-5 `sent#` key; `notify-dlq` | Idempotent post. | none |
| F-27 | H16 | Slack down, rate limited, or token revoked | HTTP status | 3 retries honouring `Retry-After` [unverified], then H17 email with reduced content, then alarm. | Email cannot carry buttons; approval waits for Slack. |
| F-28 | H18 | Forged, replayed or late approval click; click by a non-approver; double click | Signature and 5 min timestamp window [verified: R24]; allow-list of Slack user IDs; conditional state change | Reject and log. C19 only verifies, writes and invokes, to stay inside Slack's 3 s limit [verified: R25]. No approval within 24 h gives `EXPIRED`. | A stolen Slack session of the approver is a valid approval. |
| F-29 | H02, H09 | **Self-trigger loop**: the pipeline's own API calls are logged and re-trigger it | Actor role ARN is in the runtime role set (INV-4) | Excluded from TG-01 to TG-08. Anything those roles do outside their expected set fires TG-09. | An attacker who becomes a pipeline role is seen only by TG-09. |
| F-30 | H21 | Stale or wrong remediation: resource changed since the report, or action fails midway | Precondition re-check against live state | Abort and post the mismatch. One API call per proposal; result written to `results/`. Not reachable in dry-run. | Tier 3 only. |

## 10. Runtime LLM recommendation

### 10.1 Recommendation

| Use | Model | Access path |
|---|---|---|
| Runtime in the deployed agent, and the frozen final eval | **Claude Sonnet 5.5** | Bedrock `bedrock-runtime` in us-east-1, inference profile `us.anthropic.claude-sonnet-5-5` |
| Dev loop, W9 plumbing tests, CI evals | **Claude Haiku 5.5** | Same path, `us.` profile [verified exists: R20; exact profile ID unverified] |
| Gemini | Not in the runtime path. Optional second back-end for the OSS eval kit only. | Gemini API, paid tier |

### 10.2 Comparison

| Criterion | Claude via Bedrock | Gemini API | Winner |
|---|---|---|---|
| **Eval parity** | Runtime model equals the frozen-run model, so launch metrics describe the deployed system. | Launch metrics would describe a model that is not deployed. | Claude. This alone decides it given your Sonnet decision. |
| **Cost per investigation** at L-06 to L-08 | Sonnet 0.10 to 0.22; Haiku 0.01 (section 8.4) | 3.8 Flash 0.075 now, 0.15 from 1 Jan; 3.5 Flash-Lite 0.034; 2.5 Flash-Lite 0.01 | Tie at the cheap tier. Gemini's mid tier is cheaper than Sonnet by 3x to 6x, but the runtime cap is USD 6 a month either way. |
| **Price stability in the 12 weeks** | No announced change | 3.8 Flash doubles on 1 Jan 2027; Gemini 4 Argon doubles on 1 Dec 2026 [verified: R21] | Claude |
| **Latency** | Sonnet 5.5 "Fast", Haiku 5.5 "Fastest" in Anthropic's own relative table [verified: R28]. No absolute numbers. | Flash models are fast [unverified]. | No winner. Estimated 40 to 90 s of model time per investigation [unverified]. Pipeline lag is about 600 s (5 min CloudTrail plus 5 min settle), so the model is 10 to 15 percent of time-to-report. |
| **Credentials** | Lambda execution role, SigV4. Nothing to store or rotate. | Long-lived API key in C21. One more secret, one more leak path. | Claude |
| **Data path** | Stays in AWS. Model providers have no access to the deployment accounts, logs, prompts or completions [verified: R14]. Requests run in us-east-1, us-east-2 or us-west-2 [verified: R15]. | Leaves AWS for Google. Paid tier: not used to improve products; logged for a limited period for abuse detection [verified: R22]. Free tier: used for product improvement and may be read by human reviewers [verified: R22]. | Claude |
| **Audit** | Bedrock calls appear in CloudTrail and CloudWatch [verified: R16], inside the same evidence the project is about. | None on the AWS side. | Claude |
| **Platform controls** | Bedrock Guardrails supported for this model on `bedrock-runtime` [verified: R15]. Useful for file 10 and for your Bedrock certification plan. | Provider-side safety settings [unverified]. | Claude |
| **Injection resistance** | No comparable public number I can stand behind [unverified]. | Same [unverified]. | Unknown. The design assumes either model does what attacker text says. W7 measures it. |
| **Availability risk** | Real: quota and Marketplace prerequisites on a new account (10.4). Refusals on security content (F-22). | Low: an API key and a card. | Gemini |
| **Build cost** | One back-end in C12. | A second back-end, about 2 to 3 h, plus a key and an egress path. | Claude |

### 10.3 Constraints this choice puts on later files

- **No in-region inference.** IAM for C09 must allow the `us.` inference profile and the underlying model in all three destination regions [unverified detail]. File 06.
- **`tool_choice` is `auto` or `none` only** on Sonnet 5.5 [verified: R15]. The harness cannot force a final "submit report" tool call. File 04 must end the loop with structured outputs or an `auto` call plus validation.
- **Thinking cannot be disabled** on Sonnet 5.5; `between_tools` is the nearest setting [verified: R15]. Thinking tokens bill as output, and L-08 counts them. Run at low effort and measure.
- **No token counting API on `bedrock-runtime`** for this model [verified: R15]. C12 must budget from the usage fields of each response.
- **Preserved thinking is bound to the model, the conversation prefix and the AWS account** [verified: R15]. Replay earlier turns unchanged or the request fails. No history rewriting in C10; compaction must be append-only. File 04.
- **Third-party model sold through AWS Marketplace**; the account needs a valid payment method [verified: R15, R27].

### 10.4 What flips the recommendation

| Condition | Flip to | Cost of the flip |
|---|---|---|
| Sonnet 5.5 is not invocable from the account by the end of W2 (access denied after the use-case step, or quota still zero after a support case) | **Claude through the Anthropic API**, same model and prompts, same list price [verified: R17]. Adds one API key in C21 and moves TB6 outside AWS. | About 1 h: second back-end in C12, one secret. Loses IAM auth, CloudTrail audit of model calls, and Guardrails. |
| Neither Bedrock nor an Anthropic API account is possible | **Gemini paid tier**, Gemini 3.5 Flash-Lite as default. Then the frozen run must also be Gemini, and your "Sonnet only for the frozen run" decision changes. | 2 to 3 h, plus re-baselining every eval. |
| In W6, Haiku 5.5 is within 5 points of Sonnet on detection accuracy and no worse on false positives, and in W7 no worse on injection success | **Haiku 5.5 as runtime and frozen-run model.** 20x cheaper; the USD 5 rule stops being a problem. | 0 h. Decide before the freeze in W10. |
| Refusal rate on real attack logs above 5 percent in W3 (F-22) | Stay on Bedrock; test Haiku 5.5 and Sonnet 5 for the same scenarios before anything else. | 1 to 2 h of measurement. |

Why Bedrock availability is not a formality: model access is now enabled by default, but the first call to a third-party model starts a Marketplace subscription that needs the right permissions and a valid payment method, and can take up to 15 minutes [verified: R27]. Anthropic models earlier than Claude Opus 4.7 need a one-time use-case form [verified: R27]; whether Sonnet 5.5 does is not stated, and Anthropic's own page marks its access as model-specific [verified: R16]. Separately, new accounts have been given zero Claude quota, which an AWS moderator described as expected and dependent on an eligibility review [verified: R29, forum thread]. The free account plan covers only some services and the launch post does not say whether Marketplace models are among them [verified: R30].

## 11. Decisions

| ID | Decision | Alternative rejected | Why, with numbers |
|---|---|---|---|
| D-01 | Trigger on S3 log-file arrival (C03 -> C04 -> C05). | Rules on `AWS API Call via CloudTrail` events in EventBridge. | Direct events arrive faster [unverified] but exclude read-only events by default [verified: R06], are regional so one rule does not see other regions [unverified], and are a second delivery of the record, so trigger and evidence can disagree. The S3 path sees every region through one trail and the gate replays byte-identical files in evals. Price: about 5 min. Adding the fast path later is 3 to 4 h. |
| D-02 | Deterministic plane and LLM plane are separate functions with separate roles (C05, C16 vs C09). | One container Lambda. | 3.5 h more. Keeps the Slack token and the admission logic out of the process that reads model output. |
| D-03 | SQS between gate and agent, 300 s delay, concurrency by the mapping. | Gate invokes the agent directly; reserved concurrency. | Gives the settle window, coalescing, backpressure, a DLQ and a concurrency cap for about 1 h. Reserved concurrency is likely unusable on a new account (section 8.3). |
| D-04 | One account, infra in us-east-1, multi-region trail. | Separate security account with an organization trail. | The real pattern is two accounts; it costs 4 to 6 h and a second set of IAM. In one account, an attacker with admin can blind or edit the agent. TG-09 detects part of that. This is a stated limitation for the README, not something to hide. |
| D-05 | C03 is the system of record; tools read it by capped prefix scans. Citations resolve to S3 key plus `eventID`. | Athena; CloudTrail Lake; `LookupEvents` as the source. | Sandbox volume is a few MB a day. Athena is 2 to 3 h of setup for no benefit below about 50 MB a day. `LookupEvents` may be added as an index by file 05, never as the citation source. |
| D-06 | One investigation equals one Lambda invocation: 600 s timeout, 480 s soft deadline. | Checkpoint and resume; Step Functions; Fargate. | L-06 to L-08 bound a run to roughly 1 to 3 min [unverified]. Resume is 4 to 6 h and a new class of bugs for a case the money budget already forbids. |
| D-07 | Sonnet 5.5 on Bedrock at runtime, Haiku 5.5 for dev and CI. | Gemini. | Section 10. |
| D-08 | The gate writes a deterministic alert before any model call. | Alert only when the report is ready. | INV-1. Costs one extra S3 object and one Slack message per investigation. |
| D-09 | The LLM plane's only output is JSON in C14; C16 renders. | Agent posts to Slack itself. | INV-2. Otherwise the injected model has an outbound channel with a token. |
| D-10 | Approval is a Slack button handled by C19 on a Function URL; C20 is dry-run in v1. | API Gateway; email links; executing remediation. | Function URL has no extra component. Email links get pre-fetched by scanners [unverified] and would need a confirm page. Real execution adds the only write role in the account for no gain on any launch metric. |
| D-11 | Secrets in SSM Parameter Store SecureString. No Secrets Manager, no customer-managed KMS keys, no VPC. | The enterprise defaults. | USD 0 against 0.40 per secret, 1 per key and about 32 for a NAT gateway. Rotation is manual; two secrets. |
| D-12 | Email fallback is an SNS email subscription. | SES. | SES needs identity verification and sandbox handling, 1 to 2 h [unverified]. SNS is 0.5 h and plain text, which is what a fallback should be. |
| D-13 | Tool-server stays a stdio child until W8 (given). W9 chooses between: (a) keep stdio, one role, 0 h; (b) keep stdio, parent assumes a second role for the child, about 2 h; (c) separate Lambda, 4 to 6 h, one more cold start and a network hop per tool call. | | Rule for W9: choose (c) only if file 03 or the W7 results show a case where a model-directed call got past the server-side limits. Otherwise (a), and say plainly in the README that TB4 is a protocol boundary. |
| D-14 | All state in one DynamoDB table (C06). | S3 marker objects; a table per concern. | Conditional writes and TTL in one place; 1.5 h. |
| D-15 | Limits L-01 to L-14 as written. | | Section 8.3. |

## 12. Tensions with the plan and the fixed decisions

No earlier design files exist, so there is nothing to contradict. These are tensions with the handoff plan and the fixed decisions that you should rule on:

1. **us-east-1 vs Sonnet 5.5.** Infra stays in us-east-1. Inference does not: `us.` routes across three US regions, `global.` across all. I chose `us.` at a 10 percent premium, about USD 0.50 a month, for a one-line data-location story.
2. **"Full eval run under USD 5" vs "Sonnet for the frozen run."** Fits only with caching and the L-06 to L-08 ceilings, with 5 percent margin (section 8.4).
3. **"Gemini free tier for dev on synthetic logs" (plan rule).** With Haiku 5.5 at about 1 cent a run, the free tier saves under USD 2 across the project and costs a second back-end. I would drop it from the build path and keep Gemini only if you want the OSS kit to show two providers.
4. **W9 scope.** See section 13.
5. **"Human approval allow-list" in W8.** I read it as an allow-list of action types a proposal may contain, enforced by C10 and C16. If you meant an executor, that is Tier 3.
6. **"AWS free plan."** Whether Claude on Bedrock can be bought on the free plan is unverified (V-A1). Expect to upgrade to the paid plan in W1; credits carry over [verified: R30].

## 13. Schedule impact

Your W9 line is "EventBridge -> Lambda (container) -> report storage -> Slack/email, all Terraform" in 10 to 11 h.

| Tier | Contents | Hours | Where it fits |
|---|---|---|---|
| 1, must | C04, C05 with DD-1 to DD-3 and L-01 to L-05 (single-event triggers only), C06, C07, C08, C09 wiring, C14, C15, C16 one-way Slack post, C18, C21, C26 | about 12 | W9, already 1 to 2 h over |
| 2, should | C19 with Slack buttons and signature check, recorded decision, C20 dry-run | about 5 | W12 buffer, or W10 in place of LangSmith/OTel (JSONL traces already exist from W3) |
| 3, cut by default | C20 executing 2 actions (3 h), C23 canary (1.5 h) | about 4.5 | Only if W12 is otherwise empty |
| Earlier weeks | Trail flags: multi-region, validation, S3 EventBridge notifications (W1, 0 h extra). Bedrock access test (W1, 0.5 h). Trigger matcher as a library (W5, 2 h; threshold classes TG-05 and TG-07 add 2 to 3 h). | 2.5 to 5.5 | W1, W5 |

Total new work against the plan as written: about 21.5 h for Tiers 1 to 3, against 10 to 11 h in W9. With Tier 3 cut and Tier 2 in the buffer, W9 is 12 h. If W9 still slips, cut threshold triggers before anything in Tier 1.

## 14. What later files inherit

| File | Takes from here |
|---|---|
| 02 threat model | TB0 to TB9, AI-01 to AI-16, F-11, F-22, F-29. |
| 03 rule of two | INV-2, INV-6, D-09, D-13; C09 vs C16 vs C20 as the three property holders. |
| 04 harness | L-06 to L-09, F-16, F-20 to F-24, section 10.3 constraints. |
| 05 tools and report | H10 to H12, L-10, F-18, F-19, D-05, report `status` and reasons from F-24. |
| 06 IAM | One role per C05, C09, C16, C19, C20, C23, C25; INV-4 role set; section 10.3 inference-profile note. |
| 07 scenarios, 08 evals | TG-01 to TG-09, C24, section 8.4 costs, timers in section 5. |
| 09 red team, 10 defences | AI table, F-22, AI-13, C16 renderer. |

## 15. Closing sections

### 15.1 Assumptions

| ID | Assumption | If wrong |
|---|---|---|
| A-1 | One sandbox account, low activity: under 1,000 log files a day and a few MB of logs. | D-05 flips to Athena; gate cost stays negligible. |
| A-2 | Taqui is the only approver and the only Slack channel member. | File 03 must re-check who can read report content. |
| A-3 | An investigation fits in 8 model calls, 80k input and 4k output tokens. | L-06 to L-08 rise and the USD 5 rule fails for Sonnet. Known in W3. |
| A-4 | Bedrock list prices for Sonnet 5.5 and Haiku 5.5 equal Anthropic's; `us.` costs 10 percent more than `global.`. | Section 8.4 scales linearly. |
| A-5 | Prompt caching hits on about 75 percent of input tokens in an 8-step loop. | Sonnet cost per run moves toward USD 0.22. |
| A-6 | Stratus techniques produce the event names in section 8.1. | TG table is corrected in W2; IDs stay. |
| A-7 | The account will be on the paid plan with a valid payment method. | Bedrock Marketplace models may be unavailable. |
| A-8 | Lambda outside a VPC is acceptable; open egress from C09 is tolerated because no tool can make an HTTP request. | File 03 must revisit INV-2. |

### 15.2 Open questions

| ID | Question | My default if you say nothing |
|---|---|---|
| Q-A1 | `us.` or `global.` inference profile for runtime? | `us.` for runtime, `global.` for evals on replayed data. |
| Q-A2 | Does the USD 5 rule bind the single frozen Sonnet run, or only CI runs? | It binds; so L-06 to L-08 stay tight and the judge runs on Haiku. Exempting the frozen run (about USD 9 to 10 worst case, once) would remove the 5 percent margin problem. |
| Q-A3 | Keep a Gemini back-end at all? | No in the runtime path. Yes later, only for the OSS kit. |
| Q-A4 | Tier 2 in W12 buffer or in W10 instead of LangSmith/OTel? | W12 buffer. |
| Q-A5 | Is C20 allowed to execute anything in the 12 weeks? | No. Dry-run only. |
| Q-A6 | Enable S3 data events on scenario buckets so the three ransomware techniques are in scope? | Yes, for named scenario buckets only. |
| Q-A7 | L-05 at USD 6 a month: enough for the demo period? | Yes; raise to 10 for the launch week if needed. |
| Q-A8 | Should Terraform applies by the CI role trigger investigations (TG-02 with no allow-list)? | Yes. |

### 15.3 Confidence per section

| Section | Confidence | Why |
|---|---|---|
| 2 Invariants | High | Standard separation; each maps to a component that exists in the design. |
| 4 Components, 5 Hops | High on structure, medium on sizing | Delivery semantics are verified; memory and timeout values are first guesses. |
| 6 Trust boundaries | High | Follows directly from who holds which credential. |
| 7 Attacker inputs | Medium-high | Field limits verified; per-service name charsets and which services echo input into errors are not. |
| 8.1 Triggers | Medium | Stratus list verified; event-name mapping, and so the 41-of-46 coverage count, are from memory. |
| 8.2 Dedup | High | |
| 8.3 Limits, 8.4 Costs | Medium | Arithmetic is right; token profile (A-3, A-5) and Bedrock rates (A-4) are assumptions. |
| 8.5 Infra budget | Medium | Several free-allowance figures unverified; the total is dominated by the hard cap L-05. |
| 9 Failure modes | Medium-high | Mechanisms verified where tagged; retry counts for Lambda async and Slack are not. |
| 10 LLM recommendation | High on the choice, low on availability | The choice follows from your Sonnet decision. Whether your account can call it is unknown. |
| 13 Hours | Low-medium | My estimates for someone at "infra 1"; treat as plus or minus 40 percent. |

### 15.4 What I must verify

| ID | Check | How | When |
|---|---|---|---|
| V-A1 | Sonnet 5.5 and Haiku 5.5 are invocable from the sandbox account through the `us.` profiles, with non-zero quota, on the current account plan. | One Converse call from the CLI; Service Quotas page for Bedrock. If denied, open the support case the same day. | W1, this week |
| V-A2 | Actual Bedrock per-token prices for Sonnet 5.5 and Haiku 5.5, `us.` vs `global.`, and cache read and write rates. | AWS pricing page in a browser, or the first Cost Explorer line. | W1 |
| V-A3 | Whether AWS credits apply to Marketplace-sold Claude usage. | Billing console after the first paid call. | W1 |
| V-A4 | Lambda concurrency quota of the account, and that SQS mapping max concurrency of 2 is accepted. | Service Quotas; Terraform plan. | W9 |
| V-A5 | Event names per Stratus technique; which need data events. | Detonate and read the files. | W2 |
| V-A6 | Real token use and wall-clock time of one investigation; cache hit share. | First W3 run with usage logged. | W3 |
| V-A7 | Refusal rate of Sonnet 5.5 and Haiku 5.5 on real attack logs. | Count refusal stop reasons across W3 to W5 runs. | W3 to W5 |
| V-A8 | That `If-None-Match` puts, DynamoDB conditional writes and the SQS delay behave as assumed under Terraform-created resources. | Integration test in W9. | W9 |
| V-A9 | Lambda async retry count, SQS mapping minimum concurrency, Lambda free allowance, EventBridge price for S3 events, ECR and NAT prices. | AWS docs and pricing pages. | Before W9 |
| V-A10 | IAM permissions needed for a `us.` inference profile (profile ARN plus model ARNs in three regions). | Bedrock docs; access-denied message on first call. | W1 with V-A1 |
| V-A11 | Slack: message escaping rules, `Retry-After` behaviour, and that a Function URL is accepted as the interactivity URL. | Slack docs; Tier 2 spike. | Tier 2 |
| V-A12 | The conflict between sources on where Sonnet 5.5 is served: Anthropic lists `bedrock-mantle` in us-east-1 [R16]; the AWS model card says `bedrock-mantle` only in GovCloud and recommends `bedrock-runtime` [R15]. I followed AWS. | Model card and one test call. | W1 with V-A1 |

## 16. Sources

All read on 14 Nov 2026.

| Ref | Source |
|---|---|
| R01 | AWS CloudTrail User Guide, Getting and viewing your CloudTrail log files. https://docs.aws.amazon.com/awscloudtrail/latest/userguide/get-and-view-cloudtrail-log-files.html |
| R02 | AWS CloudTrail FAQs. https://aws.amazon.com/cloudtrail/faqs/ |
| R03 | AWS CloudTrail User Guide, CloudTrail record contents. https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html |
| R04 | Amazon S3 User Guide, Amazon S3 Event Notifications. https://docs.aws.amazon.com/AmazonS3/latest/userguide/EventNotifications.html |
| R05 | Amazon EventBridge User Guide, How EventBridge retries delivering events. https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-rule-retry-policy.html |
| R06 | Amazon EventBridge User Guide, Receiving read-only management events from AWS services. https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail-management.html |
| R07 | AWS Lambda Developer Guide, Lambda quotas. https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html |
| R08 | AWS Lambda Developer Guide, Configuring an Amazon SQS event source mapping, and Configuring reserved concurrency. https://docs.aws.amazon.com/lambda/latest/dg/services-sqs-configure.html and https://docs.aws.amazon.com/lambda/latest/dg/configuration-concurrency.html |
| R09 | AWS Lambda Developer Guide, Control access to Lambda function URLs. https://docs.aws.amazon.com/lambda/latest/dg/urls-auth.html |
| R10 | Amazon SQS Developer Guide, Message timers. https://docs.aws.eu/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-message-timers.html |
| R11 | Amazon S3 User Guide, Conditional writes. https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html |
| R12 | Amazon EventBridge pricing. https://aws.amazon.com/eventbridge/pricing |
| R13 | AWS Builder Center (community author), Parameter Store vs Secrets Manager, Oct 2026. https://builder.aws.com/content/3Kle9C6B3xeZc2B4BHEnQCGqHOy/parameter-store-vs-secrets-manager-when-dollar040-is-worth-it |
| R14 | Amazon Bedrock User Guide, Data protection. https://docs.aws.amazon.com/bedrock/latest/userguide/data-protection.html |
| R15 | Amazon Bedrock User Guide, model card for Claude Sonnet 5.5. https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-anthropic-claude-sonnet-5-5.html |
| R16 | Anthropic docs, Claude in Amazon Bedrock. https://platform.claude.com/docs/en/build-with-claude/claude-in-amazon-bedrock |
| R17 | Anthropic docs, Pricing. https://platform.claude.com/docs/en/about-claude/pricing |
| R18 | Amazon Bedrock pricing (Claude tables did not render when fetched). https://aws.amazon.com/bedrock/pricing/ |
| R19 | Classmethod, Claude Sonnet 5.5 on Amazon Bedrock, 29 Sep 2026 (third party). https://dev.classmethod.jp/articles/bedrock-claude-sonnet-5-5/ |
| R20 | AWS Machine Learning Blog, Introducing Claude Haiku 5.5 on AWS. https://aws.amazon.com/blogs/machine-learning/introducing-claude-haiku-5-5-on-aws/ |
| R21 | Google, Gemini API pricing. https://ai.google.dev/gemini-api/docs/pricing |
| R22 | Google, Gemini API Additional Terms of Service, effective 23 Mar 2026. https://ai.google.dev/gemini-api/terms |
| R23 | Model Context Protocol specification, Transports (revision 2026-07-28). https://modelcontextprotocol.io/specification/latest/basic/transports |
| R24 | Slack, Verifying requests from Slack. https://docs.slack.dev/authentication/verifying-requests-from-slack |
| R25 | Slack, Handling user interaction. https://docs.slack.dev/interactivity/handling-user-interaction |
| R26 | Stratus Red Team, AWS attack techniques. https://stratus-red-team.cloud/attack-techniques/AWS/ |
| R27 | Amazon Bedrock User Guide, Access Amazon Bedrock foundation models. https://docs.aws.amazon.com/bedrock/latest/userguide/model-access.html |
| R28 | Anthropic docs, Models overview. https://platform.claude.com/docs/en/about-claude/models/overview |
| R29 | AWS re:Post thread on zero Bedrock quota for a new account (forum; includes an AWS moderator reply). https://repost.aws/questions/QUGNVeydg-QEOwFvLM9v8GVQ/can-t-access-any-model-on-bedrock-even-though-i-have-a-free-trial-0-quota-to-everything |
| R30 | AWS News Blog, AWS Free Tier update, Jul 2025. https://aws.amazon.com/blogs/aws/aws-free-tier-update-new-customers-can-get-started-and-explore-aws-with-up-to-200-in-credits/ |
| R31 | AWS re:Post thread on Lambda concurrency of 10 in new accounts (forum). https://repost.aws/questions/QUto8jBkZtQfSL-Qr3XEHybg/what-can-i-do-about-lambda-concurrency-being-set-to-10-in-new-accounts-even-though-default-is-1000 |
