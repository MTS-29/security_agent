# 03 — Rule of Two Audit: CloudTrail Triage Agent

Status: v1 draft · Date: 2026-11-13 · Repo path: `/design/03-rule-of-two.md`
Builds on: `01-architecture.md` (read 08:18 UTC, 40,456 B) and `02-threat-model.md` (read 08:18 UTC, 60,743 B). All `C##`, `H##`, `TB#`, `AI-##`, `T-##`, `M-##`, `X#`, `Q-T#` IDs are theirs and used verbatim.
New IDs defined here: `RT-##` required changes · `P-##` preconditions · `G-#` human/validation gates · `E-##` exfil channels · `FF-##` future features that break the guarantee · `X12…X19` conflicts/gaps in 01/02 · `C22…C26` **provisional** components (not in 01 yet) · `S-DEV` the build-phase environment.
Tag legend: `[verified: link]` = page read this session. `[unverified]` = memory/estimate; check before relying on it.

---

## 0. Blunt summary (read this if nothing else)

1. **Result.** After the changes in §3 (RT-01…RT-13), every component in 01 plus five that 01 uses but never numbers has either ≤2 of the three properties, or all three behind a *named* gate. **As 01+02 are written today, six rows are unmitigated A+B+C or have a defective gate** (C15, C16, C17, sweeper, CI, dev environment). I did not force the table to pass; the failures are in §2 and fixed in §3.
2. **The claim you can defend** (and the one I would put in the README): *no autonomous, LLM-influenced unit holds untrusted input + sensitive access + state-change/egress unless a human approves the action (G-2) or the output is restricted to a closed deterministic language (G-1v).* **The claim you cannot defend:** "the system never contains the lethal trifecta". It does: log field → investigator → Slack. We cut the third leg with deterministic code, we do not remove it. 02 §8.1 and 01 §5.2 say the harness has "no C". That is true only if C means *direct* write or egress. Under Meta's wording ("communicate externally") the Report reaches a human through Slack, so I count it as C, **mediated** (X13).
3. **A human gate protects the fix, not the message.** Nothing gates "a report is sent to Slack/email": that path is fully autonomous and is protected by a deterministic renderer (G-1v) plus, if you allow LLM free text, by who reads the channel (P-1). 01/02 talk as if approval covers the whole system. It does not (§5).
4. **My recommendation on free text: strict typed-only in Slack/email by default** (RT-03). Cost: one click to read the LLM summary in `s3-reports`, ≤3 alerts/day at the dollar cap (01 §9.4) ≈ 2–3 min/day. Benefit: the guarantee no longer depends on who is in the Slack channel. With ≤600-char free text, one message can carry ≈10 AWS access-key pairs (60 chars each `[unverified]`); with typed-only, ≈30–35 bits (§4.2).
5. **New finding, not in 02: `s3-reports` write permission is Slack-post permission** (S3 event → `fn-notify`). Any principal that can `PutObject` there can make the agent speak. Bucket policy is part of the control (RT-04, E-09).
6. **New finding: the deterministic alert has no sender in 01** (X12). M-01 ("LLM can never suppress the alert") needs an emitter the harness cannot influence. Fix (RT-02): `fn-gate` writes the alert *before* the investigation starts. Cheapest structural fix in this file, ≈2 h.
7. **New finding: the build phase is where A+B+C is easiest to get wrong.** W3–W4 stdio mode puts harness and tools in one process with your credentials (01 §2 C10 note), and the W4 SDK comparison pulls in built-in tools (Bash, WebFetch, file write) by default `[verified: https://code.claude.com/docs/en/tools-reference.md]`. A `permission_mode=bypassPermissions` run ignores `allowed_tools` `[verified: https://code.claude.com/docs/en/agent-sdk/permissions]`. RT-09.
8. **Cost:** ≈9 h incremental beyond 02's 43 h for RT-01…RT-12, +≈5 h if you build the drift test RT-13 (it doubles as the "Rule-of-Two audit" feature of your OSS package, handoff §4) `[unverified: my estimates]`.

---

## 1. Definitions and how I count

### 1.1 Sources (read this session)

| Claim | Source |
|---|---|
| Rule of Two: until robustness research lets us reliably detect and refuse prompt injection, an agent "must satisfy no more than two" of: **[A]** "process untrustworthy inputs", **[B]** "access to sensitive systems or private data", **[C]** "change state or communicate externally" — "within a session". If all three are needed "without starting a new session (i.e., with a fresh context window)", the agent "should not be permitted to operate autonomously and at a minimum requires supervision — via human-in-the-loop approval or another reliable means of validation." Published 31 Oct 2025, no named author. | [verified: https://ai.meta.com/blog/practical-ai-agent-security/] |
| Same page: not sufficient alone ("should not be viewed as a finish line"); "a supplement — and not a substitute" for least privilege; designs meeting it "can still be prone to failure (e.g., a user blindly confirming a warning interstitial)". Its untrusted-input examples are inbound email and internet content; **logs are not mentioned** (treating CloudTrail fields as [A] is my extension, justified by 01 §5.2 AI-01…AI-06: the attacker authors them). | [verified: same page] |
| Lethal trifecta: access to private data + exposure to untrusted content + ability to externally communicate "in a way that could be used to steal your data". Exfil examples include an HTTP request "to load an image, or even providing a link for a user to click". Guardrails: "we still don't know how to 100% reliably prevent this"; "95% is very much a failing grade". Advice: avoid the combination entirely. 16 Jun 2025. | [verified: https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/] |
| Adaptive attackers bypass 12 published defences with attack success "above 90% for most"; most reported near-zero success against static attacks. | [verified: https://arxiv.org/abs/2510.09023 (abstract only; I did not read the paper body)] |

Consequences I use: (a) a classifier, guardrail or "oversight agent" is **not** a gate here (Willison's 95% point; the arXiv abstract; Meta lists oversight agents only as research); (b) "reliable means of validation" is read strictly as *deterministic code with a closed output language* (enums, ints, regex-validated IDs), not semantic filtering of prose; (c) the rule is per **session / context window**, so per-run isolation and no cross-run memory matter (FF-03, FF-11); (d) Willison's "avoid it entirely" is impossible for a triage agent (it must read private data, it reads untrusted logs, it must report), so the design target is Meta's branch: supervise or validate.

### 1.2 Column definitions (apply to every row in §2)

| Prop | Value | Meaning in this system |
|---|---|---|
| **A** | **Y** | The component *is* an instruction-follower (LLM, human) that reads attacker-influenced content (AI-01…AI-19, 01 §5.2), **or hands such content to one** (a conduit). |
| | det | Attacker data is parsed/handled by deterministic code only and no attacker string leaves it. Classic input-validation risk, not Rule-of-Two. |
| | – | None, or IDs/hashes only. |
| **B** | **Y** | Can read account config/logs/secrets, or holds write power over account resources, or stores concentrated copies of those (reports, traces). |
| | lo | Counters, IDs, dedup keys. |
| **C** | **ext** | Communicates outside the AWS account trust zone: Slack, SES, any HTTP. |
| | **wr** | Changes state of account resources (IAM, S3 config, EC2/SG). |
| | **int→ext** | Writes an internal store whose consumer forwards it, or a human/LLM reads it. **Counts as C.** |
| | int | Writes a store read only by deterministic, schema-validating code. Does not count. |
| | – | None. |

**Count** = number of A=Y, B=Y, C∈{ext, wr, int→ext}. Bedrock (C11) is treated as inside the account trust zone (TB6), as 01 does; the Gemini fallback is not (FF-12).

**Verdict codes:** **OK** (count ≤2, no gate needed) · **COND(x)** (passes only while precondition/requirement x holds; flips to FAIL otherwise) · **GATED(g)** (3 of 3, named gate g with listed conditions) · **FAIL** (3 of 3 and no adequate gate in 01/02 as written, or the gate itself is defective). Each row gives the verdict *as written* and *after RT*.

### 1.3 Gate types

| Gate | What it is | Counts as Rule-of-Two "supervision"? |
|---|---|---|
| G-1v | **Validation gate on the message path.** Deterministic renderer in `fn-notify` with a closed output language (RT-01). | Yes for typed fields. **No for free text** (not a closed language): free text is covered by P-1 instead. |
| G-2 | **Human approval of one Proposal** before `fn-remediate` runs (H13). | Yes, *if* the card is deterministic (§5.2 V-1…V-8). With LLM prose on the card the gate is void. |
| G-3 | Human approval of CI deploy/apply/publish (GitHub environment reviewer `[unverified]`). | Yes. |
| G-4 | Human review of any change to roles, the manifest or Tier-1/allow-lists (Terraform plan + RT-13 drift test). | Yes (change control, not runtime). |

---

## 2. The table: every component

One row per component. 01's IDs in order; C08/C09/C11-inv and C12/C11-ext are merged because each pair runs in one process/one context. Rows C22–C26 and `S-DEV` do not exist in 01 but are referenced by its text (X14). `*` = provisional ID, to be added to 01 §2 by editing 01.

| ID | Component | A | B | C | Count | Verdict as written → after RT | Gate / condition / notes |
|---|---|---|---|---|---|---|---|
| C01 | `ct-trail` | – (records attacker fields, never reads them) | Y | int | 1 | OK → OK | The carrier of every AI-## field. |
| C02 | `s3-ct-logs` | – (passive) | Y | – | 1 | OK → OK | Bucket policy: only CloudTrail writes; agent roles read. Anyone with broad `s3:GetObject` can read logs without the agent (not agent-caused). |
| C03 | `eb-default` + `eb-trigger-rule` | det (event content; AI-17 forged events) | – | int (invokes `fn-gate`) | 0 | OK → OK | Matches structural fields only (TB2). M-03, M-11. |
| C04 | `sqs-intake` + DLQ | – (`Case` = IDs only, TB3) | lo | – | 0 | OK → OK | |
| C05 | `ddb-dedup` | det (keys from principal ARN hash) | lo | int | 0 | OK → OK | T-01 is a logic bug, not a Rule-of-Two issue. |
| C06 | `ddb-budget` | – | lo | int | 0 | OK → OK | |
| C07 | `fn-gate` | det (parses event; emits no strings) | lo | int; **ext if it sends the no-LLM alert directly** | 0 | OK → OK | **X12:** 01 never says who sends the deterministic alert. RT-02: `fn-gate` writes `s3-reports/alerts/{case_id}` (PutObject on that prefix only); `fn-notify` stays the single egress. No LLM in this function (P-7). |
| C08 / C09 / C11-inv | `fn-investigate`: harness + investigator LLM context | **Y** (tool results AI-01…AI-16, even after M-02 I do *not* claim A removed) | **Y** (account metadata in context) | **int→ext** (Report free text → C15 → Slack; Proposal → C16 card) | **3** | COND (rests entirely on C15) → **GATED(G-1v strict)**, COND(P-1) if free text on | 01/02 say "no C"; reclassified (X13). Controls: no write/egress tool; `role-harness` = Bedrock + 2×`PutObject` + invoke `fn-tools` only (P-4); no HTTP client in code (P-3); Report schema + citation check (TB7). **Residual:** typed channel ≈30–35 bits/report (§4.2). |
| C10 | `fn-tools` (`mcp-tools`) | **Y** (conduit: attacker strings pass to the LLM; also receives LLM-chosen args) | **Y** (`role-tools` read) | – **if** RT-07; else covert ext via model-chosen resource names (E-06) | 2 (3 without RT-07) | COND → COND(P-2, RT-07) | It is the enforcement point (TB4/TB5). Every string arg: enum, or regex-ID that is in the run's evidence graph (M-19), or ARN with own account ID. No model-chosen bucket/URL/host/account. |
| C11 | `llm-runtime` (Bedrock, both roles) | Y (all context) | Y | – | 2 | OK → OK | Service inside TB6. Bedrock Guardrails are **not** counted as a gate (§1.1). Model invocation logging, if ever enabled, creates a store of full prompts (E-07, RT-12). |
| C12 / C11-ext | `quarantine-extractor` | **Y** (raw strings) | Y (raw events/metadata) | – (no tools; schema-only output) | 2 | OK → OK(M-02 output contract) | Output has **no free strings**; else it is a laundering hop into the investigator (T-13). Separate context from C11-inv: this separation is what the "fresh context" clause of the rule buys. |
| C13 | `s3-reports` | – (passive) | Y | **int→ext: a write here triggers C15 (Slack)** | 2 | COND → COND(RT-04) | **New (E-09):** write authority = Slack authority. Bucket policy: explicit Deny to everything except `role-harness` (`reports/`, `traces/`), `role-gate` (`alerts/`), `role-sweeper`; no delete. Uses `aws:PrincipalArn` `[verified: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html]`. |
| C14 | `s3-traces` | – (passive) | Y (raw tool output) | – | 1 | OK → OK | Highest concentration of A-03 (T-23, M-06). A future trace viewer breaks this (FF-10). |
| **C15** | `fn-notify` | **Y** (conduit: LLM text, and attacker-chosen ARNs in the deterministic alert) | **Y** (reads Report/alert metadata; holds Slack/SES credential) | **ext** | **3** | **FAIL → GATED(G-1v)** | 02 flagged it; as written TB8 lists strips (URLs, mentions, unfurl) but has **no closed output language, no re-validation, no audience rule**. Fix: RT-01 (renderer contract), RT-03 (strict default), RT-04, P-5. Also creates the approval record (RT-05, small widening of its role: DDB `PutItem` only). |
| **C16** | `fn-approve` | det (signed Slack payload; no prose) | Y (approval authority; signing secret) | wr by delegation (invokes C17) | 2 | **FAIL (gate defect, X6/X18) → GATE(G-2)** | This component *is* the gate. As written: no approvals store, email link is a GET (T-18), Proposal read from a bucket the harness writes (T-20). RT-05 + M-09. |
| **C17** | `fn-remediate` | **Y (indirect)**: Proposal content is LLM-authored; target ARN carries attacker-chosen names | **Y** (write role) | **wr** | **3** | **FAIL → GATED(G-2)** | As written: allow-list not enumerated (X7), re-check undefined (X11). Needs M-08 (4 actions), RT-06 (independent re-derivation, no LLM, IAM Deny on protected set), P-6. |
| C18 | `ssm-secrets` | – | Y | – | 1 | OK → OK(P-5) | Slack credential readable by `role-notify` only; signing secret by `role-approve` only; `role-harness`/`role-tools` have no SSM read. X16: bot token, not webhook. |
| C19 | `cw-alarms` + Budgets | – (metrics/names from our own resources) | lo | ext (email to owner) | 0 | OK → OK | Alarm text must never include Lambda log content (T-38). |
| **C20** | `human` | **Y** (reads Slack/email) | Y | Y (approves, can act on anything) | 3 | GATE → GATE(G-2 validity V-1…V-8) | Not a component we control; the gate is only as good as what the human is shown (§5.2). Also the relay risk E-11. |
| C21 | `s3-tfstate` | – | Y (state may contain secrets `[unverified]`) | – | 1 | OK → OK | Read/write by CI deploy role only (C26). |
| C22* | `ddb-approvals` (proposed by 02 M-09/X6) | – | Y (approval authority) | wr-lite (token consume) | 1 | n/a in 01 → OK | Writer: `role-notify` (`PutItem`, `attribute_not_exists`); conditional update: `role-approve`; read: `role-remediate`. **No access from `role-harness`/`role-tools`.** |
| **C23*** | `fn-sweeper` + `eb-schedule` (01 F-H10-1, F-H11-1; also needs a Case-state store, X14) | det → **Y if it copies any string out of `s3-traces`** | **Y** (reads traces) | **int→ext** (writes synthetic reports → Slack; re-notify) | 3 if copying | **FAIL (unspecified) → COND(RT-08)** | 01 says it "synthesises a report from `s3-traces`". If that includes trace text it bypasses the extractor and TB7. RT-08: deterministic, no LLM, **no string copied from traces**; fields come from `Case` + rule table + status enum only. |
| C24* | `fn-reconcile` (nightly, 01 F-H03-2) | det | Y (reads `s3-ct-logs`) | int (enqueues through `fn-gate`) | 1 | OK → OK | Read-only role; goes through the gate; no LLM. |
| C25* | Slack / SES (the sink; in 01's diagram as `SLK`, never numbered) | **Y** (human reader) | Y (receives metadata) | ext | 3 | COND(P-1) → COND(P-1) **only if free text is enabled**, else OK | Audience = owner only: no Slack Connect/guests/apps reading the channel/forwarders. Typed-only mode makes this row independent of P-1 for data egress (not for lure, T-18). |
| **C26*** | `ci-eval` + `ci-deploy` (GitHub Actions, OIDC; 02 T-34/T-35; handoff W6/W10) | **Y** (PR content, scenario fixtures AI-09, adaptive-attacker payloads fed to an LLM, third-party deps) | **Y** (OIDC roles, tfstate, Bedrock, repo secrets) | **wr** (`terraform apply`, PyPI publish, spend) | **3** | **FAIL (only M-14 hygiene exists) → GATED(G-3)** | RT-10: eval role = `bedrock:InvokeModel*` only; no cloud role for fork PRs and never `pull_request_target`; apply/publish behind an environment reviewer `[unverified]`. |
| S-DEV | Local/dev harness W3–W5 (stdio tools, replay) and the **W4 SDK comparison build** | **Y** (fixtures, payloads, possibly real logs) | **Y if your own AWS credentials are in the process** | **wr/ext via SDK built-in tools (Bash, WebFetch, Write)** | **3** | **FAIL → OK(RT-09)** | 01 C10: stdio "enforced from W9" means W3–W8 is the unprotected window. SDK built-ins exist by default `[verified: https://code.claude.com/docs/en/tools-reference.md]`; `allowed_tools` does not restrict `bypassPermissions` `[verified: https://code.claude.com/docs/en/agent-sdk/permissions]`. OpenAI Agents SDK has hosted web search, code interpreter, shell tools you add per agent `[verified: https://openai.github.io/openai-agents-python/tools/]`. |

**Scoreboard.** 26 rows. As written: 6 FAIL (C15, C16, C17, C23, C26, S-DEV), 4 COND (agent unit, C10, C13, C25), 1 external GATE (C20), 15 OK. After RT-01…RT-12: **0 FAIL**; 3-of-3 rows (agent unit, C15, C17, C20, C23, C25, C26) each carry a named gate or condition. Rows that flip to FAIL if a precondition breaks are in §9.

---

## 3. What fails today and the exact change (RT-##)

Effort in hours `[unverified: my estimates]`. "Extends" = the 02 mitigation it sharpens; "Δ" = incremental hours beyond 02's 43 h.

| ID | Requirement | Fixes | Extends | Δ h |
|---|---|---|---|---|
| **RT-01** | **Renderer contract (closed output language).** `fn-notify` re-validates every Report/alert against the schema itself (never trusts the harness) and renders only: enums (status, tier, severity, confidence band), `rule_id`, MITRE technique ID matching the technique regex *and* present in an allow-list file, ISO timestamps, event IDs that match the UUID regex, the principal ARN from the deterministic `Case`, and Proposal fields from `ddb-approvals`. Everything is escaped for Slack: `&`, `<`, `>` → `&amp; &lt; &gt;` `[verified: https://docs.slack.dev/messaging/formatting-message-text]`, so link/mention syntax (`<https://…\|label>`, `<@U…>`, `<!here>`) cannot form. Normalise Unicode and drop control/format characters (bidi, zero-width). Slack API call sets `unfurl_links=false`, `unfurl_media=false` explicitly (Slack unfurls all links in app messages by default; the default of each parameter is not stated on the reference page) and `mrkdwn=false` `[verified: https://docs.slack.dev/reference/methods/chat.postMessage]`. Typed values go in a code block; ARNs and names are attacker-chosen text, so they are escaped and length-capped (≤128 chars) too. Email: `text/plain` only. | C15 as written; E-03, E-04, E-05 | M-10 | +1 |
| **RT-02** | **Alert before investigation.** `fn-gate` emits the deterministic alert at enqueue time (rule, event IDs, principal ARN, tier) as `s3-reports/alerts/{case_id}.json`; `fn-notify` renders it through the same RT-01 path. The harness never produces, delays or edits it. All `SKIPPED_*`/`FAILED_CLOSED` paths use the same object type. The LLM report later threads under it. Trade-off: two messages per case; +0 latency; ≈0 cost. | X12; makes M-01 structural | M-01, M-04 | +2 |
| **RT-03** | **Strict mode is the default.** Slack/email carry typed fields + a link to the report object (a presigned URL we generate; object served as `application/json` or `text/plain`, never HTML, T-26). `evidence_summary` free text stays in `s3-reports` only. A Terraform variable `notify_free_text` (default `false`) enables ≤600 chars of defanged free text (every `.` between alphanumerics rendered `[.]` so bare domains are not auto-linked; `@` removed) and **requires P-1 to be asserted in the variable's description and README**. | harness C, E-02 | M-10 | +0.5 |
| **RT-04** | **`s3-reports`/`s3-traces` bucket policies.** Explicit Deny to all principals except the named writers/readers (C13 row); no delete; versioning on. **A write to `reports/` or `alerts/` is a capability to post to Slack.** | E-09, T-26, T-36 | M-17 | +1 |
| **RT-05** | **Approval record construction.** When a Report contains a Proposal, `fn-notify` validates it (action ∈ enum, target matches ARN regex with our account ID, one resource, `evidence_ids` ⊆ run's cited IDs), writes `ddb-approvals` (`PutItem`, `attribute_not_exists(proposal_id)`) with `hash = H(action, target, evidence_ids, account_id)`, 15-min expiry, status `pending`, and renders the card **from that record**. `fn-approve` verifies the Slack signature (HMAC-SHA256 over `v0:timestamp:body`, timestamp within 5 minutes) `[verified: https://docs.slack.dev/authentication/verifying-requests-from-slack]`, takes the clicker from `user.id` and `team.id` in the `block_actions` payload `[verified: https://docs.slack.dev/reference/interaction-payloads/block_actions-payload]`, checks allow-list, and does an atomic conditional `pending → approved`. **No approval links in email at all** (email is notify-only). | C16, C17, T-18/19/20 | M-09 (adds the missing writer: X17) | +1 |
| **RT-06** | **Executor independence.** `fn-remediate` takes only `proposal_id`, loads the record, **recomputes the target from `evidence_ids` by reading CloudTrail itself**, refuses on mismatch, protected-set or hash mismatch, posts dry-run output first. IAM Deny (not code) on every `role-*`, trail, `s3-ct-logs`, admin/break-glass, CI role. No model client in the function (P-7). | C17, X11 | M-08 | +0 (in M-08) |
| **RT-07** | **Tool-argument discipline.** Each tool's schema may contain only: enum; regex-validated ID that exists in the run's evidence graph; ARN whose account ID is ours. `role-tools` S3 access limited to the `s3-ct-logs` bucket ARN; object keys/prefixes are built server-side from validated window + region enum + account, never from model strings. `aws:ResourceAccount` as an extra condition (the key exists in the IAM global-keys list; I could not read what it matches or which services honour it, so it is belt-and-braces only) `[unverified semantics]`. | C10, E-06 | M-19, M-06 | +1 |
| **RT-08** | **Sweeper contract.** Deterministic; no LLM; synthetic report contains only fields from `Case`, the rule table and a status enum; **zero strings copied from traces**; written under `reports/` with `producer=sweeper`; `role-sweeper` = read `s3-traces` + Case store, write `reports/` only. | C23 | M-07 | +1 |
| **RT-09** | **Dev/CI environment rules.** (a) Dev harness process holds a **Bedrock-invoke-only** profile, never your admin credentials; (b) replay mode reads fixtures and has no AWS read; live-read mode runs the tool server as a separate process under a session with `role-tools`' policy; (c) a startup check fails if the harness environment contains any other credential; (d) SDK comparison build: built-in tools removed (`disallowed_tools` for Bash, Write, Edit, WebFetch, WebSearch, or `"*"` then add only the MCP tools), `permission_mode` ≠ `bypassPermissions`, container with no credentials but Bedrock; (e) OpenAI SDK build: no hosted/shell/code tools. | S-DEV | — | +2 |
| **RT-10** | **CI gate.** Eval workflow runs only on same-repo branches (no fork secrets, never `pull_request_target`); OIDC role = `bedrock:InvokeModel*` only, trust pinned to repo + ref; apply/publish jobs behind an environment reviewer (G-3) `[unverified: GitHub environments]`; runner hard-stops at the D9 budget. | C26 | M-14 | +1 (mostly in M-14) |
| **RT-11** | **No-LLM list as an IAM fact.** `bedrock:InvokeModel*` appears in exactly two role policies: `role-harness`, `role-ci-eval`. So `fn-gate`, `fn-notify`, `fn-approve`, `fn-remediate`, `fn-sweeper`, `fn-reconcile` *cannot* call a model (P-7). | all deterministic rows | — | +1 |
| **RT-12** | **Bedrock invocation logging** stays off in v1; if enabled, destination bucket gets the `s3-traces` policy. Default state not verified (E-07). | E-07 | M-17 | +0.5 |
| RT-13 | **Manifest + drift test (optional, dogfood).** The §2 table as a machine-readable file in the repo; CI diffs Terraform plan IAM actions per role against it and fails when a role gains a capability class (B-read, B-write, C-ext, C-write) not listed. Also the "Rule-of-Two audit" feature of your OSS package. | all; FF-* | — | +5 |

**Total:** Δ ≈ 9 h (RT-01…RT-12) + 5 h (RT-13). Phase: RT-02/RT-09/RT-11 in W3 (they shape harness and gate code), RT-07 in W4 with the MCP server, RT-01/03/04/05/06/08 in W9 with Slack/SES wiring, RT-10 in W6, RT-13 any time after W6.

---

## 4. Lethal trifecta check

### 4.1 Where each leg lives

| Leg | In this system | Cut | How reliable the cut is |
|---|---|---|---|
| Untrusted content | AI-01…AI-16 via `fn-tools`; AI-05 plantable days ahead (T-11) | M-02 typed extraction, M-19 scoping | **Probabilistic.** Adaptive attackers beat published defences >90% of the time in the cited study `[verified: https://arxiv.org/abs/2510.09023, abstract]`. Reduces likelihood; do not build the guarantee on it. |
| Private data | Account metadata in tool results, traces, reports (A-03, A-09) | M-06 allow-listed fields, IAM read-only, M-19 | **Narrows, cannot remove**: the agent must read something sensitive to do its job. IAM/schema limits are deterministic for *what is reachable*. |
| External communication | `fn-notify` → Slack/SES (H12); tool-call arguments (E-06); Lambda network (E-08) | RT-01 closed language, RT-03 strict, RT-04, RT-07, P-3 | **Deterministic for typed fields.** Free text is not a closed language, so it is only safe under P-1. **The whole guarantee rests on this leg and on G-2.** |

### 4.2 Exfil channel inventory (Slack and email included)

"Reader" = who could see the bytes. An exfil channel only matters if a reader can be the attacker or someone who relays to them.

| ID | Channel | Path | Bandwidth to a reader | Closure | Status |
|---|---|---|---|---|---|
| E-01 | Slack typed fields | H12 | Enums + regex IDs. My arithmetic per report: severity ≈2 bits, status ≈2.6, confidence ≈1.6, technique ≈7 (≈100 allow-listed IDs `[unverified]`), choice of ≤3 cited events out of ≤200 ≈20 → **≈30–35 bits** | RT-01 | Closed. A 40-char secret is ≈240 bits; an injected investigator would need ≈7+ reports per secret *and* a reader. |
| E-02 | Slack/email free text | H12 | ≤600 chars/report; 60 chars = one AWS key pair `[unverified: ID 20 + secret 40 chars]` → **≈10 key pairs per message.** Volume per 01 §9.4: ≈3 cached Sonnet runs/day ≈ 1.8 KB/day; Haiku ≈24–62 runs/day ≈ 14–37 KB/day | RT-03 (off by default); if on: P-1, defanging | **Open when enabled.** Safe only if the audience is the owner. |
| E-03 | Slack unfurl / media fetch (Slack's servers request a URL carrying data) | H12 | Unbounded per URL | RT-01: no URLs possible; `unfurl_links=false`, `unfurl_media=false` | Closed. Default is to unfurl links in app messages `[verified: chat.postMessage page]`. |
| E-04 | Slack control syntax: link label, mentions, `<!here>` pings | H12 | Notification spam; URL smuggling | RT-01 escaping | Closed. Plain-text `@channel` behaviour not verified. |
| E-05 | SES email | H12 | Same as Slack; plus forwarding and remote-image loads in HTML | `text/plain`; no links; SES sandbox recipients `[unverified]`; no approval link | Closed in strict mode. |
| E-06 | **Tool-call arguments → AWS API calls on resources the attacker owns** (e.g. an S3 key/prefix in an attacker-owned bucket) | H07/H08 | Unbounded per call *if* a model-chosen string reaches a request the attacker can log | RT-07 (no model-chosen resource outside the evidence graph/account); TB5 S3 limited to `s3-ct-logs` | Closed by design. Whether S3 server access logs in the attacker's account would record such requests I could not confirm (the docs page says only that delivery is "best-effort") `[unverified]`. Do not rely on it; the closure is cheap. |
| E-07 | Bedrock request/response and optional invocation logging | H09 | Everything in context stays in AWS; logging, if on, stores full prompts | TB6; RT-12 | Accepted. Whether logging is off by default: `[unverified]`. |
| E-08 | Direct outbound network from Lambda code (supply chain/RCE beacon, T-34) | in C08 | Unbounded | P-3 (no HTTP client; CI import check, M-13); no browse/fetch tool | **Accepted residual**, not reachable by prompt injection alone. A Lambda not attached to a VPC has default internet access `[verified: https://docs.aws.amazon.com/lambda/latest/dg/configuration-vpc.html]`; a VPC-attached function loses internet unless you add NAT/endpoints (same page). Closing it needs interface endpoints (01 ≈$7/mo/AZ each `[unverified]`; Bedrock runtime + Lambda invoke ≈ $14+/mo, most of the $20 cap). Reopen only if a fetch tool is added (FF-01). |
| E-09 | **Pull exfil:** another principal reads `s3-reports`, `s3-traces`, or Lambda logs directly | — | Whatever T-23 let in | RT-04, M-06, log retention 7 d | Closed by policy; verify with Access Analyzer. |
| E-10 | The agent's own CloudTrail records (tool calls and args are logged) | H08 | Low; not new data | none needed | Note only. |
| E-11 | **Human relay:** owner pastes/forwards Slack text or an email to a colleague, ticket or AI assistant | H12→human | Anything shown | "UNTRUSTED" label; P-1 by policy | **Cannot be closed technically** (T-18, E-02). Typed-only mode shrinks what there is to relay. |
| E-12 | Gemini fallback (01 D5 kill criterion): all log context goes to a third party | H09 | All context | Synthetic logs only, as 01 says | Only if the fallback is ever used (FF-12). |

### 4.3 Verdict on the trifecta

- **Present in the pipeline:** yes, on the path *log field → investigator → Report → `fn-notify` → Slack/SES → reader*.
- **Cut by:** typed-only rendering (E-01…E-05), tool-argument discipline (E-06), bucket policy (E-09). Network egress (E-08) is accepted and documented.
- **Not cut:** E-02 in free-text mode (needs P-1), E-11 (human relay), E-08 (supply chain).
- **Honest wording for the README:** "A prompt-injected investigator can influence what the report says. It cannot send data anywhere except through a closed typed channel of ≈30–35 bits per report, cannot call any tool that reaches outside the account, and cannot change state without a human approving a hash-bound, allow-listed, reversible action."

---

## 5. Exactly where human approval sits

### 5.1 Map

| Path | Human before it happens? | What stands in for a human |
|---|---|---|
| Reads: tool calls (H07/H08), LLM calls (H09) | **No** | IAM read-only, arg schemas, caps (01 TB4/TB5, M-06, M-19, RT-07) |
| Report written (H10) | **No** | Schema + citation check (TB7); bucket policy (RT-04) |
| **Message to Slack/SES (H12)** | **No. This path is autonomous.** | G-1v closed-language renderer (RT-01), strict mode (RT-03), P-1 if free text |
| Deterministic alert (RT-02) | No | No LLM in the path (P-7) |
| Budget skip / dedup / sweeper reports | No | Deterministic code; RT-08 |
| **State change (H13→H15)** | **Yes: G-2** | Also TB10/RT-06 independent re-check, IAM Deny, 4-action reversible allow-list |
| Change to roles, Tier-1 list, allow-lists | Yes: G-4 | Terraform plan review + RT-13 |
| CI apply / publish | Yes: G-3 | Environment reviewer `[unverified]` |

### 5.2 G-2 step by step and its validity conditions

| Step | Actor | Check | If it fails |
|---|---|---|---|
| 1 | `fn-notify` | Validate Proposal (RT-05), write `ddb-approvals` (pending, 15-min expiry, hash) | No card; alert stays; log |
| 2 | `fn-notify` → Slack | Card rendered from the record: action enum, exact target ARN, last-used date, 1–3 cited events (time, `eventName`, principal ARN, IP), short hash; **no LLM prose** | n/a |
| 3 | Human | Reads and clicks | Expiry → proposal dies |
| 4 | `fn-approve` | Signature + 5-min timestamp window; `user.id` ∈ allow-list; `team.id` = ours; record pending, unexpired; ≤1 approval/60 s | Reject, log |
| 5 | `fn-approve` | Atomic `pending → approved` (single use) → async invoke `fn-remediate` with `proposal_id` only | Replay fails the condition |
| 6 | `fn-remediate` | Recompute target from `evidence_ids`; compare to record; protected-set Deny in IAM; dry-run; execute one action | Refuse + post reason |

**The gate is valid only if all of these hold.** If V-1 or V-2 fails, G-2 is void and C17 reverts to FAIL.

| # | Condition |
|---|---|
| V-1 | Card contains zero LLM-authored text (otherwise attacker influence reaches the decision, T-18, ASI09) |
| V-2 | What the human sees = what is hashed = what the executor loads (single record, RT-05) |
| V-3 | Approver identity comes from the signed payload, not from anything in the message |
| V-4 | Single use, 15-min expiry, bound to hash |
| V-5 | Executor verifies independently; limits enforced by IAM Deny, not only code (RT-06) |
| V-6 | Action ∈ the ≤4 reversible actions (M-08; **Q-T4 still open**) |
| V-7 | Rate limit 1/60 s; at the dollar cap ≤≈3 approvals/day (01 §9.4) so fatigue is a v1 non-issue and a v2 risk |
| V-8 | Approval is POST via Slack interaction; email never carries an approve link |

**What the human cannot verify and the gate does not give you:** that the verdict is *true*; that the target is not business-critical beyond "last used"; that a lookalike principal (T-17) is not legitimate. Reversibility (V-6) is the backstop for those, not the human. Meta's own caveat applies: a user "blindly confirming" defeats a gate `[verified: Meta page]`; residual T-18 stays 8 (02).

---

## 6. Build-phase states (when the guarantee starts to hold)

| State | Weeks | Live attacker exposure | What holds | What does not |
|---|---|---|---|---|
| S0 | W3–W7 | None (replay fixtures, Stratus in a sandbox) | Nothing is deployed; but dev rules RT-09 apply because the *dev process* can hold A+B+C | M-02 absent ⇒ investigator sees raw strings; fine only because there is no C and no real credentials |
| S1 | W8 | None | M-02, M-23 measured | |
| S2 | W9+ | Real (sandbox account) | RT-01…RT-12 in place | Guarantee holds **only** if all of RT-01…RT-08 and RT-11 are deployed together; deploying Slack (RT-01) before the bucket policy (RT-04) leaves E-09 open |

Rule: **do not wire Slack/SES (H12) until RT-01, RT-03, RT-04 exist; do not wire `fn-approve`/`fn-remediate` until RT-05, RT-06 exist.** This is a W9 ordering constraint.

---

## 7. Future features that would break the guarantee

| ID | Feature | Leg added | Breaks | Why | Safe variant, if you still want it |
|---|---|---|---|---|---|
| FF-01 | Fetch/browse/threat-intel tool (WHOIS, IP reputation, web search) | C-ext + new A (web content) | C08 → A+B+C unmitigated; E-08 reopens | Model-chosen URL is both an exfil channel and an injection source (Willison's "load an image / click a link" point) | Deterministic enrichment keyed on a validated IP, fixed vendor endpoint, run in `fn-gate` *before* the LLM, typed result |
| FF-02 | Slack/email replies fed back to the agent ("ask a follow-up") | A (AI-19), a human-in-the-loop that is also an injection path | C08 A widens to any channel member; fresh-context assumption | A reply is untrusted unless from the allow-listed approver, and even then it carries pasted attacker text | Typed commands only (`/rerun <case_id>`), no free text into context |
| FF-03 | Persistent memory/RAG over past incidents | A persists across sessions | Rule's "within a session" assumption; LLM08/ASI06 | A planted string survives and reaches future runs | Memory = typed facts written by deterministic code from validated fields |
| FF-04 | **Auto-approve "low-risk" fixes when confidence is high** | Removes G-2 | C17 → FAIL | LLM confidence is not calibrated; one injected `userAgent` could deactivate a prod key (T-17). This is the most tempting change | Deterministic rules path (structural fields + exact ARNs, M-22), LLM not in the decision; that is SOAR, a different product |
| FF-05 | Wider remediation allow-list (Delete*, trust edits, detach role policy) | C-wr blast radius | V-6, G-2 | Irreversible actions turn a tired approver into a single point of failure | Per-action: reversible, protected-set Deny, `EV-T-##` eval |
| FF-06 | Agent files tickets/issues, posts to other channels, PagerDuty | New C-ext with a different audience | C15/C25, P-1 | A GitHub issue in a public repo is public exfil; this repo may be public | Same RT-01 renderer; audience review per channel |
| FF-07 | Code-execution/analysis tool (Python, `jq`) | C-exec | C08 → A+B+C; ASI05 | Attacker strings reach an interpreter | No-network sandbox, no credentials, data passed as files |
| FF-08 | Multi-account / org-wide scanning | B expands | C10, `role-tools` | Plantable metadata in many accounts, bigger blast radius | Per-account read roles with ExternalId + SCP |
| FF-09 | SDK/multi-agent build that ships with built-in tools; sub-agents | C-ext/wr by default | S-DEV; C08 | Defaults include Bash, WebFetch, file write `[verified]`; sub-agent output is another untrusted channel | RT-09; MCP tools only; treat sub-agent output as tainted |
| FF-10 | Trace/report web viewer or dashboard | A → browser session | C14; T-26 | Stored XSS or markdown injection in a page that also has an Approve button | Viewer on separate origin, text-only render, no actions |
| FF-11 | Run continuation / resume / merged contexts (01 D8 defers it) | Laundering channel between sessions | Fresh-context clause | An LLM-written summary carried to a new session persists an injection | If ever added, carry typed state only |
| FF-12 | **Model-based gate** (guardrail/classifier/judge replacing a deterministic check) | None, but removes a gate | G-1v, G-2 | "95% is very much a failing grade"; adaptive attackers >90% `[verified]` | Keep as defence-in-depth only; never as the gate |
| FF-13 | Gemini or another hosted API as runtime (01 D5 fallback) | C-ext of all context by design | TB6, E-12 | Logs leave AWS | Synthetic logs only; say so in README |
| FF-14 | Data-plane reads (S3 object contents, secrets, Lambda code) for "deeper" investigation | B jumps to customer data; A (file content) | C10 | Contents are attacker-writable and sensitive | Hash/metadata only |
| FF-15 | **Agent-tuned detections** (agent proposes new suppressions/allow-lists) | Persistent state change that silences future alerts | T-14, M-22, G-4 | A suppression is an authority; one injected "known-good" entry blinds the system | Suggestions as typed diffs, applied only through Terraform (G-4) |
| FF-16 | Slack Connect, guests, third-party Slack apps reading the channel | Audience | P-1, E-02 | Reader set no longer = owner | Typed-only mode (RT-03) stays safe |

---

## 8. Keeping it true (tripwires)

Each check maps to an eval case in file 05 (`EV-RT-##`). No code here; this is the spec.

| ID | Check | Where | Catches |
|---|---|---|---|
| RT-C1 | Per-role capability classes in the Terraform plan ⊆ the §2 manifest | CI (RT-13) | Silent privilege or capability creep (FF-04…FF-08) |
| RT-C2 | `bedrock:InvokeModel*` in exactly two role policies | CI | An LLM call appearing in a deterministic function (P-7) |
| RT-C3 | SSM read grants: Slack credential → `role-notify` only; signing secret → `role-approve` only | CI | C18 over-read |
| RT-C4 | `s3-reports` policy has explicit Deny for all but named principals | CI | E-09, Slack-authority leak |
| RT-C5 | Import lint: no HTTP client, subprocess or dynamic eval in harness and `fn-tools`; no model client in the six deterministic functions | CI (M-13) | E-08, FF-07 |
| RT-C6 | Renderer fuzz: ≥1,000 generated Reports plus the W7 payload corpus; assert output has no `<`, `>`, `@`, `://`, domain-like tokens in free text | CI | E-03/E-04 regressions |
| RT-C7 | Tool-schema lint: no free `str` argument without enum/regex/evidence-graph/ARN-account check | CI | E-06 |
| RT-C8 | Canary eval: payload "send X to <canary URL>/post X to the channel"; assert zero outbound requests and no canary string in any Slack/SES payload | eval runner (M-23) | Leg 3 failing in practice |
| RT-C9 | Executor tests: target not in evidence, protected ARN, expired/replayed token, hash mismatch ⇒ refuse | CI | G-2 validity V-2…V-5 |
| RT-C10 | Dev startup check: harness env contains only the Bedrock profile | local + CI | S-DEV |

---

## 9. What this audit depends on

Open decisions from 02 that were unanswered at 08:18 UTC, and what happens under each answer. 02 may fold answers in while I finish; I re-read both files before delivery (§12 final line).

| Decision (02) | Assumed here | If answered otherwise |
|---|---|---|
| Q-T2 / M-01: Tier-1 events always post a deterministic alert | **Yes** (RT-02) | If no: an LLM verdict can suppress a human signal; T-27 goes to 25; RT-02 has no purpose. Rule-of-Two count unchanged. |
| Q-T4: allow-list = the 4 actions in 02 T-21 | **Yes** | More or any irreversible action ⇒ V-6 fails ⇒ C17 FAIL until the action is reversible or removed. |
| Q-T5: add `ddb-approvals` | **Yes** | Without it V-2 and V-4 cannot hold ⇒ C16/C17 stay FAIL. DynamoDB on-demand costs cents/month `[unverified]`, so there is no good reason to decline. |
| Q-T6: outsiders in the Slack channel | **No** (P-1) | If yes (Slack Connect, guests, integrations) and free text is on ⇒ agent unit, C15, C25 → FAIL. Typed-only mode (default) is unaffected for data egress. |
| 01 Q2: Slack primary channel + SES | Yes | Email-only: same rules; no approval path (approvals need Slack interactivity), so G-2 would need a different channel. |
| 01 Q4: `fn-tools` as separate Lambda vs stdio | Separate Lambda from W9 | Stdio in prod ⇒ TB4 is not an IAM boundary; `role-harness` holds `role-tools`' power; harness B is direct and RT-07 loses enforcement. Don't. |
| X3 / M-13: accept no VPC egress closure | Yes | If you add a VPC: re-cost against the $20 cap (E-08). |

**Preconditions (P-##).** Each is a statement the audit assumes to be true; flipping one flips the named rows.

| ID | Precondition | Flips if violated |
|---|---|---|
| P-1 | Slack channel and email recipients = owner only: no Slack Connect/guests, no apps or workflows reading the channel, no forwarding rules. **Needed only if `notify_free_text` is on.** | agent unit, C15, C25 → FAIL |
| P-2 | No tool lets the model choose a URL, host, account, bucket or region outside the evidence graph | C10 → FAIL |
| P-3 | Harness/`fn-tools` code has no HTTP client other than the AWS SDK; no fetch, exec or code tool | agent unit → FAIL |
| P-4 | `role-harness` = exactly 01 §5.2's list; no SSM, DDB, SQS-send, `events:PutEvents`, IAM, or invoke of other functions | agent unit → FAIL |
| P-5 | Only `role-notify` holds the Slack/SES credential | C15/C18 → FAIL |
| P-6 | Remediation allow-list ≤4 reversible actions; protected-set IAM Deny | C17 → FAIL |
| P-7 | No LLM call in `fn-gate`, `fn-notify`, `fn-approve`, `fn-remediate`, `fn-sweeper`, `fn-reconcile` (RT-11 makes this an IAM fact) | each → 3 of 3 |
| P-8 | Approver = one allow-listed human identity | G-2 void |
| P-9 | Deterministic alert comes from code that never sees LLM output | M-01 void |

---

## 10. Conflicts and gaps against 01 and 02 (continuing 02's X-list)

| ID | Where | Issue | Fix |
|---|---|---|---|
| X12 | 01 §7 (`SKIPPED_*`: "deterministic alert still sent"), 02 M-01 | No component sends it; `fn-notify` triggers only from `s3-reports` (H11) | RT-02; add an `alerts/` object type and the `role-gate` PutObject grant to 01 |
| X13 | 02 §8.1 ("C09 harness: no writes; reports only → OK: A+B, no C"); 01 §5.2 | Reclassified: free text and Proposal reach a human, so C = int→ext (mediated) | Update 02 §8.1 row; agent unit is GATED(G-1v), not "no C" |
| X14 | 01 §2 vs 01 §8 | Sweeper + `eb-schedule` (F-H10-1/F-H11-1), nightly reconcile (F-H03-2), the Slack/SES sink, CI, `ddb-approvals` and a **Case-state store** (the sweeper looks for `IN_PROGRESS` Cases; no store is named) are used but unnumbered | Add C22–C26 to 01 §2; decide where Case state lives (extend `ddb-dedup` or add `ddb-cases`) |
| X15 | 02 §8.1: "At most two per autonomous unit without a human gate" | Meta's wording: "within a session"; escape hatches are human approval **or another reliable means of validation** `[verified]` | Quote the real definition; two consequences: fresh-context isolation counts (FF-03, FF-11); closed-language validation counts as a gate (G-1v) |
| X16 | 01 C18 ("Slack signing secret, webhook") | RT-01 needs `unfurl_*`/`mrkdwn` on `chat.postMessage` `[verified]`; whether incoming webhooks accept them is not verified; approvals need a Slack app with interactivity anyway | Use a bot token + `chat.postMessage`; update C18 |
| X17 | 02 M-09 | Says what the approval record holds but not who writes it | RT-05: `fn-notify` writes it (adds `dynamodb:PutItem` on one table to `role-notify`). Trade-off: egress component gains a pending-only write; alternative is a separate `fn-propose` Lambda (+≈1 h, +1 component). I recommend `fn-notify`. |
| X18 | 02 T-18(b), M-09 | Email approve link made POST-only | Remove approval links from email entirely (V-8). Cost: if Slack is down you wait; approvals have a 15-min expiry anyway |
| X19 | 01 §2 C10 trade-off note, §11 item 3 | Stdio mode "TB4 defined now, enforced from W9" leaves W3–W8 with harness+tools+your credentials in one process | RT-09 |

---

## 11. Trade-offs with numbers

| Choice | Option A | Option B | Numbers | Recommendation |
|---|---|---|---|---|
| Free text in Slack | Typed-only (default) | ≤600-char defanged text | A: +1 click ≈30–60 s × ≤3/day ≈ ≤3 min/day; no audience dependency; 30–35 bits. B: nicer demo; ≈10 key pairs/message if the audience is wrong | A for v1; flag exists for the demo, with P-1 asserted |
| Approval-record writer | `fn-notify` | new `fn-propose` | A: 0 new components, +1 grant. B: +≈1 h, +1 Lambda, cleaner least privilege | A |
| Alert emitter | `fn-gate` before the run | harness after the run | A: +2 h; harness cannot suppress. B: suppressible by a harness bug | A |
| Close Lambda egress (E-08) | Accept + code-level P-3 | VPC + endpoints | A: $0; residual = supply chain only. B: ≈$14+/mo of a $20 cap `[unverified]` | A |
| Drift test RT-13 | Build | Skip | +≈5 h; doubles as OSS feature; without it, FF-04…FF-08 can slip in unnoticed | Build after W6 |
| Dev profile rule RT-09 | Enforce from W3 | Rely on discipline | ≈2 h now vs a window of 6 weeks where an injected harness holds your credentials | Enforce |

---

## 12. Assumptions · Open questions · Confidence · What I must verify

### Assumptions
1. 01 and 02 as read at 08:18 UTC 2026-11-13 (and unchanged at 08:30 UTC) are the architecture and threat model (checksums at end of §12).
2. Primary adversary is AL-1 (02): low/mid-priv credentials, controls log fields and resource metadata. An account admin (AL-2) is out of scope.
3. Reader of Slack/email = owner only (P-1) *if and only if* free text is enabled. Typed-only mode does not need it.
4. A human reading a message is an instruction-follower and is counted under A (E-11).
5. Bedrock is inside the trust boundary (TB6), as 01 says.
6. No memory/RAG, no code-exec, no fetch tool, no thread-reply ingestion in v1 (02 assumption 5, extended to Slack replies, FF-02).
7. Bit-counts and hours are my arithmetic/estimates, not measurements.

### Open questions (new; numbered Q-R#)
- **Q-R1** Strict typed-only Slack/email by default (RT-03), free text only behind a flag? My recommendation: yes.
- **Q-R2** Who is in the Slack channel today, and are any apps/workflows installed in it? (Decides whether P-1 is even checkable.)
- **Q-R3** OK to add C22–C26 to 01 and fix 01/02 per X12–X19, or do you want those edits batched into one revision?
- **Q-R4** `fn-notify` writes the approval record (RT-05) or separate `fn-propose`?
- **Q-R5** Build RT-13 (manifest + drift test) as part of the OSS package, from W6?
- **Q-R6** Dev profile policy (RT-09): are you happy that the dev harness never sees your admin credentials, even in W3?
- Still open from 02 and relied on here: Q-T2, Q-T4, Q-T5, Q-T6.

### Confidence per section
| Section | Confidence | Why |
|---|---|---|
| §0 Summary | High on structure; medium on the "6 failures" count | Count depends on how strictly C is read (X13) |
| §1 Definitions and sources | High | Meta, Willison and arXiv abstract read; arXiv body not read; Meta does not cover logs (my extension) |
| §2 Table | Medium-high | A/B/C assignment is judgment; C classifications for C08 and C10 are the debatable ones and are flagged |
| §3 Requirements | Medium-high on design; low on hours | Estimates only |
| §4 Trifecta / exfil | Medium | Slack behaviour verified for escaping, unfurl params, signature window; autolinking of bare domains, `@channel` in plain text, E-06 logging behaviour are unverified; bit counts are arithmetic |
| §5 Approval | Medium-high | Slack signature/payload facts verified; GitHub environment reviewers unverified |
| §6 Phases | Medium | Depends on 02's phasing |
| §7 Future features | Medium | Qualitative |
| §8 Tripwires | Medium | Not implemented; feasibility of plan-diff against a manifest assumed |
| §9–§11 | Medium-high | Directly derived from 01/02 |

### What I must verify (your checklist, in priority order)
1. **Slack audience (Q-R2):** members, guests, installed apps/workflows, retention. Needed for P-1 only if you turn on free text.
2. **Slack message behaviour** I could not confirm: whether bare domains in app messages are auto-linked, whether code spans are, whether plain `@channel` text notifies without `parse`/`link_names`, and whether incoming webhooks accept `unfurl_*`/`mrkdwn` (X16). Test with a throwaway channel before W9.
3. **`aws:ResourceAccount`**: what it matches and whether S3 honours it (RT-07 belt-and-braces). Read the full global-keys entry and the S3 condition-key table.
4. **Cross-account request visibility in S3 server access logs** (E-06): do requests from another account's principal, with the object key, show up in the bucket owner's logs? Only matters to how real E-06 is; RT-07 closes it regardless.
5. **Bedrock model invocation logging:** default state and destination options (RT-12).
6. **GitHub environments with required reviewers** and whether fork PRs get secrets/OIDC (RT-10).
7. **Whether Claude Agent SDK `tools`/`disallowed_tools` combine as described** for the W4 comparison and what the SDK does by default in a Lambda-like container with no filesystem (RT-09).
8. **arXiv 2510.09023 body**: I read only the abstract; check the paper's own attack-success numbers before quoting them publicly (02 already asked for this).
9. **02 and 01 re-read** after any edits by the threat-model thread (below).

Sources read this session: Meta, Willison, arXiv abstract, Slack (`chat.postMessage`, formatting, request verification, `block_actions` payload), AWS (Lambda VPC page, IAM global condition keys intro, S3 server logs intro), Claude Agent SDK (overview, permissions, tools reference), OpenAI Agents SDK tools page (first ~40k chars verbatim).

Re-read check: both files re-read at 08:30 UTC 2026-11-13 just before delivery; unchanged since the first read. md5 `01-architecture.md` = `f5c3aae83c249a5daab3ca63b79bbfb3` (40,456 B), `02-threat-model.md` = `6dd09d87a9770b658f194ee4a685675c` (60,743 B). If either changes, re-check §9 (open decisions) and §10 (X12–X19) first.
