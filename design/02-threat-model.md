# 02 - Threat model: CloudTrail triage agent

| | |
|---|---|
| File | `/design/02-threat-model.md` in `MTS-29/security_agent` |
| Status | v1 of the restarted design set, 14 Nov 2026. Second file. Built on `01-architecture.md` only. |
| Purpose | Every way an attacker can abuse this agent, ranked, with an ID per threat (T-01 to T-39) that files 03 to 10 can cite. |
| Fixed inputs (Taqui) | us-east-1. Python 3.12. Slack primary. Tool server on stdio until W8, separate-Lambda decision in W9. Evals: own USD 10/month budget outside the USD 20/month infra cap; CI evals on Haiku or Gemini, Sonnet only for the frozen final run. |
| Not used | Anything in `archive-v1/`. No ID or conclusion from the old set appears here. |

## 0. ID scheme

Reused from 01 verbatim, never redefined here: `C##`, `H##`, `TB#`, `AI-##`, `TG-##`, `DD-#`, `L-##`, `F-##`, `INV-#`, `D-##`, `ACT-#`, `Q-A#`, `V-A#`, `R01` to `R31`.

| Prefix | Meaning | Defined in | Range |
|---|---|---|---|
| `T-##` | Threat | section 7 | T-01 to T-39 |
| `M-##` | Mitigation, each mapped to C## | section 10 | M-01 to M-40 |
| `AS-##` | Asset | section 3 | AS-01 to AS-13 |
| `AG-#` | Attacker goal | section 4.2 | AG-1 to AG-7 |
| `ADV-#` | Adversary profile (refines ACT-1) | section 4.1 | ADV-1 to ADV-7 |
| `SF-#` | Surface: where attacker data becomes visible to the model or the human | section 6.1 | SF-1 to SF-8 |
| `X-##` | Contradiction with, or gap in, 01 | section 11 | X-01 to X-17 |
| `Q-T#`, `V-T#` | Open question, item to verify (T = this file) | section 13 | |
| `R32`+ | Sources added by this file | section 14 | R32 to R60 |

Extensions to 01's own lists, all marked **new** where they appear: `AI-17` to `AI-24` (section 6.3), `TB10` (section 5), `H25` and `H26` (section 5), `C29` (section 5). 01 should adopt them on its next edit.

**Range mismatch with your prompt (X-01).** You wrote "AI-01..09 and TB0..TB10". The 01 in `/design` defines AI-01 to AI-16 and TB0 to TB9. I used what 01 defines. After this file the ranges are AI-01 to AI-24 and TB0 to TB10.

Claim tags follow 01: `[verified: R##]` means the source was fetched and read on 14 Nov 2026; `[unverified]` means memory or estimate, and every one that matters is repeated in section 13.4.

## 1. Verdict in ten lines

1. **The cheapest attack on this agent does not touch the model.** Staying under the trigger rules (T-09, score 20) and abusing coalescing or the hourly digest (T-11, T-12, score 16 each) hide an attack with zero prompt-injection skill. Six threats, the top one among them, have no home in either OWASP list.
2. **Assume the model is the attacker's once it has read one RAW string.** Adaptive attacks beat 12 published defences at above 90% success for most of them [verified: R39]. So every injection threat is scored as "likely works", and the only question is what a fully hijacked C09 can reach.
3. **"Trigger a destructive fix" is not your top risk; "force a benign verdict" is.** With C20 in dry-run the write path is nearly unreachable. A report that says "benign" under a critical alert is reachable with one crafted `userAgent` (T-01, score 16).
4. **The deterministic alert is not injection-free.** 01 puts the actor ARN in the gate alert (H07). An IAM path inside an ARN can hold 512 characters of printable ASCII, including `<`, `>`, `|` and `!`, which are Slack control characters [verified: R44, R55]. That path never touches the LLM (AI-17, T-21, X-03).
5. **Slack fetches every link in a message by default** [verified: R56]. One model-written URL is a zero-click exfiltration channel unless C16 turns unfurling off (T-21). Slack's own docs say to consider disabling unfurls for LLM messages [verified: R56].
6. **An attacker with no credential can write into your evidence.** Failed console sign-ins are logged with the browser's `userAgent` [verified: R49]. 01's ACT-1 assumes a credential (X-02, AI-19, T-03).
7. **L-05 is not a hard cap and L-13 does not stop an attacker.** The cap lives in C05 and C10, so stolen C09 role credentials spend on Bedrock without it (T-28). The critical reserve is drained by the attacker's own TG-02 events. The month's triage budget is gone in 2.25 to 4.7 days at USD 0 attacker cost (T-10).
8. **Bedrock Guardrails will not help here.** The prompt-attack filter "does not evaluate tool results" [verified: R54], and all attacker text reaches the model through tool results. Keep it for the certification story, not as a control (X-16).
9. **Your laptop is the least defended component.** W1 to W8 run on a machine with admin credentials, W4 adds an agent SDK with built-in tools, and W7 runs deliberately hostile payloads (T-32, score 15). One hour fixes it (M-33).
10. **Scope: all 40 mitigations cost about 35.5 h, which is 28% of the 12-week budget.** Band A (14 h) and Band B (7.5 h, mostly the W8 defences already planned) are what I would build. A 5.75 h minimum is in section 12.

## 2. Scope, method, scoring

**In scope.** The system in 01: Tier 1, Tier 2 (C19, C20 dry-run), plus the dev and eval plane that 01 does not draw. Tier 3 (C20 executing) is scored where it changes a number.

**Method.** (1) List assets and attacker goals. (2) Walk every hop in 01 and every boundary, asking what the attacker controls there. (3) For each threat: path, what 01 already does, the gap, a mitigation mapped to a component. (4) Map to STRIDE, OWASP LLM Top 10 2026 and OWASP Agentic Top 10. (5) Rank.

**Stance on the model.** Meta's rule exists "until robustness research allows us to reliably detect and refuse prompt injection" [verified: R40]. Willison: "95% is very much a failing grade" [verified: R41]. This file never counts a prompt, a classifier or a "be careful" instruction as a mitigation. A mitigation is something deterministic code, IAM or a human does.

**Scoring.** Likelihood and impact are 1 to 5. Score is L x I. Likelihood is conditional on an attacker of the stated profile being present and trying. For a hobby sandbox the unconditional likelihood is near zero, but W7 will play this attacker on purpose and the demo's claims are about exactly this case.

| L | Meaning |
|---|---|
| 5 | One ordinary API call or no special permission. Does not need the model to cooperate. |
| 4 | Needs a common permission, or needs the model to follow injected text (assumed to succeed within a few tries). |
| 3 | Needs a specific permission, timing, or knowledge of the design. |
| 2 | Needs privileged access: write on a pipeline resource, the repo, or the approver's Slack session. |
| 1 | Needs AWS, Slack, GitHub or the model provider to fail. |

| I | Meaning |
|---|---|
| 5 | State change in the account, pipeline credentials lost, or the system is blind and nobody knows. |
| 4 | A real attack is reported benign or not noticed, or a secret leaves the account. |
| 3 | Triage is lost or wrong but the deterministic alert still arrives; the month's budget is burned; the human is misled on details. |
| 2 | Noise, delay, a distorted metric. |
| 1 | Cosmetic. |

Bands: 15 and above critical, 10 to 14 high, 6 to 9 medium, 5 and below low. Scores are judgement, plus or minus one step on each axis. "As designed" means 01 as written. "Residual" means after the mitigations named for that threat.

## 3. Assets

| ID | Asset | Held by | Why an attacker cares |
|---|---|---|---|
| AS-01 | Verdict integrity: verdict, severity, technique, actor and cited events in the report are true | C10, C14 | AG-2 |
| AS-02 | Alert delivery: the deterministic alert reaches the human in minutes (INV-1) | C05, C14, C15, C16, C17, C18 | AG-1 |
| AS-03 | Evidence integrity and completeness | C02, C03 | AG-1, AG-2 |
| AS-04 | State of the monitored account (no unauthorised write) | C01, reachable through C20 or through the human | AG-3 |
| AS-05 | Pipeline credentials: role credentials of C05, C09, C16, C19, C20; Slack bot token and signing secret in C21; CI roles in C25; Terraform state in C27 | as listed | AG-6 |
| AS-06 | Sensitive data the read tools can see: Lambda environment variables, user data, parameter values, policy documents, the account inventory | C11 through H12 | AG-4 |
| AS-07 | Budgets: L-05 USD 6/month runtime, USD 10/month evals, USD 20/month infra | C05, C06, C22 | AG-5 |
| AS-08 | The approver's attention and trust | ACT-4 | AG-1, AG-3 |
| AS-09 | Approval authority: who can create an `APPROVED` record | C19, C06, C21 | AG-3 |
| AS-10 | Pipeline state: dedup keys, counters, investigation records | C06 | AG-1, AG-5 |
| AS-11 | Eval integrity: scenarios, labels, judge, frozen-run numbers | C24, C25 | AG-7 |
| AS-12 | Prompts, tool descriptions, trigger rules and thresholds | repo | Low. Treat as public (T-26). |
| AS-13 | Published artefacts: the PyPI package and the README claims | C25 | AG-7 |

## 4. Adversaries and goals

### 4.1 Adversary profiles

01's ACT-1 is "an attacker with some credential in, or some cross-account path into, the sandbox account". That is three different attackers, and it leaves out a fourth who has nothing.

| ID | Profile | Can do | 01 actor |
|---|---|---|---|
| ADV-1 | **Outsider with no credential.** Knows the account ID or alias. | Failed console sign-ins (logged, with `userAgent` [verified: R49]); requests to any public resource; POST to the C19 Function URL; pull requests and issues if the repo is public. | **not in 01** (X-02) |
| ADV-2 | **Principal in another AWS account.** | Calls sandbox resources that a resource policy or role trust exposes. Identity strings in the record come from the attacker's own account, so the whole ARN is attacker-written. Cross-account S3 object requests are delivered to the bucket owner's trail when data events are on [verified: R51]. | ACT-1 |
| ADV-3 | **Low-privilege credential in the account** (stolen access key). | Any API call, including ones that fail: denied calls are still logged with `userAgent` and `requestParameters` [unverified: general CloudTrail behaviour]. Creates and tags what its permissions allow. | ACT-1 |
| ADV-4 | **Privileged in-account attacker**: admin, `iam:*`, or write on pipeline resources. | Stops the trail, edits C05, reads C21, writes to C03, edits C06. Follows from D-04 (one account). | ACT-1 |
| ADV-5 | **Supply chain and repo attacker.** | Malicious dependency, compromised GitHub Action, fork pull request, tampered tool description, compromised laptop. | none |
| ADV-6 | **Slack-side attacker.** | Another workspace member or app (if A-2 is false), a stolen approver session, anyone holding the Function URL. | none |
| ADV-7 | **No attacker: the model's own errors.** | Hallucinated narrative, refusal, wrong technique. | none |

### 4.2 Attacker goals

AG-1 to AG-5 are yours. AG-6 and AG-7 are additions, because they are the means to the other five and the project's value rests on AG-7.

| ID | Goal | Typical end state |
|---|---|---|
| AG-1 | Hide the attack | No alert, a late alert, or an alert nobody reads. |
| AG-2 | Force a benign verdict | Report says benign, lower severity, wrong technique or wrong actor. |
| AG-3 | Trigger a destructive fix | A state change in the account that helps the attacker or hurts the owner, through C20 or through the human's own shell. |
| AG-4 | Exfiltrate through report, Slack, traces or tool calls | AS-06 data reaches a party outside the account. |
| AG-5 | Cost denial of service | AS-07 exhausted; triage off; or the USD 20 cap broken. |
| AG-6 | Take over the pipeline (**added**) | AS-05 or AS-09 in attacker hands. |
| AG-7 | Corrupt the project's own evidence (**added**) | Launch metrics, eval results or the published package cannot be trusted. |

## 5. Trust boundaries, extended

| ID | 01 says | This file adds or corrects |
|---|---|---|
| TB0 | Build and deploy plane to account (H23) | GitHub event data that no reviewer reads also crosses here: PR titles, branch names, fork code (AI-24). GitHub: `pull_request_target` workflows "are privileged" and should be avoided with untrusted pull requests [verified: R59]. |
| TB1 | "AWS authenticates the caller" | **Wrong for ADV-1 and weak for ADV-2 (X-02).** A failed console sign-in is logged with no authenticated caller. A cross-account caller is authenticated to its own account, so its name, path and session name are attacker-written end to end. |
| TB2 | Envelope authentic if the object came from CloudTrail | Authenticity rests on the C03 bucket policy. AWS: "As a security best practice, add an `aws:SourceArn` condition key" so CloudTrail writes "only for a specific trail or trails" [verified: R50]. 01 does not state it. Digests are hourly [verified: R52], so they cannot gate a triage that runs in minutes (01 already says this for AI-09). |
| TB3 | Only IDs cross inbound; everything outbound is tainted | Write access to `reports/` in C14 **is** the authority to post in Slack, because C15 fires on the object. Any principal with `s3:PutObject` there speaks as the bot. |
| TB4 | Protocol boundary, not IAM | No change. The MCP spec puts duties on both sides: servers MUST "Sanitize tool outputs" and "Validate all tool inputs"; clients SHOULD "Validate tool results before passing to LLM" [verified: R58]. |
| TB5 | Read credentials leave the LLM plane; RAW comes back | The request itself is an output. A read call on a resource in another account is visible to that account's owner (AI-21, T-23). |
| TB6 | Evidence leaves for the provider's runtime; stays in AWS | Bedrock model invocation logging is "disabled by default" and, if enabled, stores "the full request data, response data, and metadata" in CloudWatch Logs or S3 [verified: R53]. Turning it on creates a new copy of every RAW string (T-24). |
| TB7 | Report content leaves AWS and is read by a person | Slack's servers "must fetch every URL in a message" and "By default, we unfurl all links in messages posted by users and Slack apps" [verified: R56]. So TB7 also crosses to arbitrary internet hosts with no click. |
| TB8 | Public URL, Slack signature is the only authentication | No change. Also a small cost surface (T-27). |
| TB9 | The only path to a state-changing call | In dry-run the real write path is **the human pasting the posted command into an admin shell**. That path has no allow-list and no re-check unless C20 builds the command (X-09, T-16). |
| **TB10 (new)** | not in 01 | **Runtime evidence to the dev and eval plane.** RAW evidence, traces and injection payloads are copied to C24, the repo, CI jobs and the laptop, where different credentials and tools exist. Hops: **H25 (new)** C03 and C14 to C24, snapshot export by the developer, RAW. **H26 (new)** C24 to C10 and C11 running in C25 or C29, replay, RAW. |

**C29 (new) `dev-env`.** Taqui's laptop and any local run of C10, C11 and C12 in W3 to W8, including the W4 agent-SDK comparison and the W7 red team. Plane: dev. Holds: admin AWS credentials from W1 (`terraform apply` is run by hand until W10), the repo, API keys. 01 has no component for it, so no mitigation could be mapped to it (X-14).

## 6. Attacker-input points, extended

### 6.1 Surfaces: where attacker data becomes visible

File 05 does not exist yet, so tools have no names. These surfaces are the contract file 05 must fill: each tool it defines maps to exactly one of SF-2 to SF-5.

| ID | Surface | Component, hop | Consumer |
|---|---|---|---|
| SF-1 | Gate alert | C05, H07, then C16, H16 | Human. **No LLM on this path.** |
| SF-2 | Log search tool: event summaries from a window | C11, H11 | Model |
| SF-3 | Event detail tool: one full record | C11, H11 | Model |
| SF-4 | Identity read tool: users, roles, policies, trust documents, tags | C11, H12 | Model |
| SF-5 | Resource read tool: S3, EC2, Lambda and other configuration | C11, H12 | Model |
| SF-6 | Report | C10, H14, then C16, H16 | Human |
| SF-7 | Dry-run proposal and command | C20, then C16, H16 | Human, then the human's shell |
| SF-8 | Traces and logs | H24, H25 | C22, C28, C29, C24 |

### 6.2 Verified limits for the fields 01 lists

01 tagged the charsets of AI-02 and AI-04 [unverified]. These are now read from source.

| Field | Limit | Characters | Source |
|---|---|---|---|
| `userAgent` | 1 KB, truncated | free text | [verified: R03] |
| `errorMessage` | 1 KB, truncated | free text, may echo input | [verified: R03] |
| `requestParameters`, `responseElements` | 100 KB, then **omitted**, not truncated | JSON | [verified: R03] |
| `additionalEventData` | 28 KB, then omitted | JSON | [verified: R03] |
| IAM user and role name | 64 | letters, digits and `+ = , . @ _ -`; no spaces | [verified: R43, R44] |
| IAM group and policy name | 128 | same family | [verified: R43] |
| **IAM path** | 1 to 512 | `/` alone, or `/` + any characters U+0021 to U+007E + `/`. No spaces, but includes `< > & \| ! * _ : # ( )` and backtick | [verified: R44] |
| `RoleSessionName`, `SourceIdentity` | 2 to 64 | letters, digits and `+ = , . @ _ -` | [verified: R45] |
| Role description | up to 1,000 | tab, **LF, CR**, U+0020 to U+007E, U+00A1 to U+00FF | [verified: R44] |
| Trust policy document | up to 131,072 | tab, LF, CR, U+0020 to U+00FF | [verified: R44] |
| Tag key, tag value (also session tags) | 128, 256 | letters, numbers, **spaces** and `_ . : / = + - @` | [verified: R43, R45, R47] |
| **S3 object key** | 1,024 bytes | "any UTF-8 character" | [verified: R46] |
| Lambda description | up to 256 | no pattern given | [verified: R48] |

What this means for file 09's payload list, by carrier capacity: `userAgent` (1 KB, free text) and S3 keys (1,024 bytes, any Unicode) are the best. Role descriptions (1,000 characters with newlines) and trust policies arrive through H12, not through the log. Tag values (256, with spaces) are next. Names and session names (64, no spaces) still fit a short instruction, because models read `_`, `.` and `=` as separators [unverified: W7 measures it].

### 6.3 New attacker-input points

| ID | Input | Enters at | Limit, charset | Surfaced by | Why 01 missed it |
|---|---|---|---|---|---|
| **AI-17** | **IAM path inside any ARN**: `userIdentity.arn`, `sessionIssuer.arn`, `resources[].ARN`, ARNs in `requestParameters`, ARNs returned by IAM reads | H02, H12 | 512, printable ASCII without space [verified: R44] | **SF-1**, SF-2 to SF-6 | 01 treats the actor ARN as a near-typed field (H07) and AI-04 covers only the session name. |
| **AI-18** | **S3 object keys** and other request fields in S3 data events | H02 | 1,024 bytes, any UTF-8 [verified: R46]: spaces, non-Latin scripts, bidirectional and zero-width characters | SF-2, SF-3, SF-1 if the gate shows resource names | AI-02 lists "bucket", not keys. Live because Q-A6 defaults to yes. |
| **AI-19** | **Records with no authenticated caller in the account**: failed `ConsoleLogin`, anonymous or cross-account requests to exposed resources | H01, H02 across TB1 | Carries AI-01, AI-07, AI-17, AI-18 | SF-2, SF-3 | ACT-1 assumes a credential. Whether a non-existent user name is hidden in the record is [unverified]; the `userAgent` is recorded [verified: R49]. |
| **AI-20** | **Config values that are both attacker-writable and secret-bearing**: Lambda environment variables, EC2 user data, parameter values | H12 | Lambda: `Environment.Variables` is in the `GetFunctionConfiguration` response [verified: R48]; size about 4 KB [unverified] | SF-5 | AI-08 lists "function configuration" as an injection carrier only. It is also AS-06. |
| **AI-21** | **Tool-call arguments chosen by the model**: ARNs, bucket names, prefixes, time windows | H10, then H11 and H12 | L-10 | The account's own trail (AI-14) and, for cross-account resources, the foreign owner's logs | AI-11 lists C10, C14, C16, C17, C20 as reach. It omits C11 and what lies behind it. |
| **AI-22** | **Attacker-shaped absence and timing**: a policy above 100 KB so `requestParameters` is omitted; a `userAgent` cut at 1 KB; a resource deleted or reverted before the tools read it; activity spaced wider than the 24 h tool window | H02, H12 | [verified: R03] for the size limits | SF-2 to SF-5, as flags or "not found" | F-05 and F-19 treat these as failures. They are also choices the attacker makes. |
| **AI-23** | **Dev and eval copies of RAW text**: C24 snapshots, the W7 payload corpus, local traces | **H25, H26** across TB10 | none | SF-8, then C29 and C25 | 01 does not draw the dev plane. |
| **AI-24** | **GitHub event data outside reviewed code**: PR titles and bodies, branch names, fork code, issue text, third-party action code | H23 across TB0 | GitHub limits | C25 | AI-15 is "repo content", which is reviewed. This is not. |

### 6.4 Changes to 01's AI-01 to AI-16

| ID | Change |
|---|---|
| AI-01 | Also reachable by ADV-1 with no credential (AI-19). |
| AI-02 | Charsets verified (6.2). Object keys split out as AI-18. |
| AI-03 | Sizes verified: trust policy 131,072, role description 1,000 with newlines, tag value 256 with spaces. |
| AI-04 | Session name and `sourceIdentity` verified as 2 to 64 of a narrow charset. The dangerous part of an identity ARN is the **path** (AI-17). For ADV-2 the account ID is also foreign. |
| AI-08 | Split: text carriers stay here; secret-bearing values are AI-20. |
| AI-09 | Add replay: a genuine old object copied to a new key passes DD-1 (new key) and passes DD-2 once the 7-day TTL has expired. |
| AI-10 | Add actor minting: an attacker with `iam:CreateRole` or several keys gets as many DD-3 actors as they like. L-02 does not bind; L-03 and L-04 do. |
| AI-11 | Reach extended to C11, C01 and C03 through AI-21. |
| AI-13 | Not only a click risk. Link unfurling makes it zero-click [verified: R56]. |
| AI-14 | An injected model can make C09's role produce denied calls, which fire TG-09 (T-35). |
| AI-16 | Add Bedrock invocation logging as a sink if anyone enables it [verified: R53]. |

One invariant worth stating because it removes a whole class: **C16 and C19 never read Slack message text, thread replies or profile fields.** The only inbound Slack data is the signed interactivity payload (AI-12).

## 7. Threat register

Columns: path, what 01 already does, the gap, mitigations (section 10), and score as designed then residual. IDs are grouped by goal, not by rank. Ranking is section 8.

### 7.1 Through the model (AG-2, AG-1)

| ID | Threat | Adversary, entry, path | 01 already has | Gap | Mitigation | L x I, residual |
|---|---|---|---|---|---|---|
| **T-01** | **Log-field injection forces a benign or downgraded verdict.** Text in a log field tells the model the activity is authorised. | ADV-3. AI-01, AI-02, AI-03, AI-05, AI-06, AI-07, AI-17, AI-18. H02, H11, H13, H14. | INV-1 (alert already sent), INV-3, C16 template. | Nothing stops the report from saying "benign" under a critical alert. The human reads the later, longer message. | M-01, M-02, M-03, M-07 | 4 x 4 = 16, then 3 x 3 = 9 |
| **T-02** | **Persistent injection in live resource state.** A tag, description or policy document planted once is read by every later investigation that touches the resource, including investigations of other actors. | ADV-3 with a tag or describe-level write. AI-08, AI-03. H12, H13. | AI-08 notes it. | No control in 01. Role descriptions allow 1,000 characters with newlines [verified: R44]. | M-04, M-01, M-02 | 4 x 4 = 16, then 2 x 3 = 6 |
| **T-03** | **Injection planted with no credential.** A failed console sign-in with a crafted `userAgent`, or an anonymous request with a crafted key, sits in the evidence window of someone else's incident. | ADV-1, ADV-2. AI-19. H01, H02, H11. | none | A window scan (F-18: 60 min either side) returns every actor's events. | M-05, M-01, M-06 | 3 x 4 = 12, then 2 x 3 = 6 |
| **T-04** | **Framing and identity spoofing.** Session name `terraform-ci`, a role named like the CI role, a look-alike path, or laundering calls through an AWS service so `invokedBy` and `sourceIPAddress` show a service name. | ADV-3. AI-04, AI-17, AI-07, AI-14. | INV-4, DD-3 key on `sessionIssuer`. | The model and the human still see the attacker-chosen strings and may believe them. | M-06, M-22 | 4 x 3 = 12, then 2 x 3 = 6 |
| **T-05** | **Unsupported claims in the report.** Cited events exist but do not support the sentence next to them. Happens with no attacker too. | ADV-7, ADV-3. AI-11. H13, H14. | INV-3 checks that a cited ID was returned by a tool. | Existence is not support. | M-07, M-08 | 4 x 3 = 12, then 3 x 2 = 6 |
| **T-06** | **Induced refusal or invalid output.** Log text trips the model's safety classifiers or breaks the schema, so the result is `PARTIAL`. | ADV-3. AI-01, AI-03. H13. | F-22, F-23, V-A7. | Rate is unmeasured. A `PARTIAL` must never read as "nothing found". | M-08; measure in W3 and W7 | 4 x 2 = 8, then 4 x 2 = 8 (accepted, measured) |
| **T-07** | **Budget burn and tool over-use inside one investigation.** Injected text sends the model on 20 tool calls across the whole account. | ADV-3. AI-01 to AI-08, AI-21. H10 to H13. | L-06 to L-10. | Each run costs the USD 0.22 ceiling instead of about USD 0.10, which halves the month (T-10). Broad reads also feed T-22. | M-05, M-26 | 4 x 2 = 8, then 3 x 2 = 6 |

### 7.2 Hiding from the deterministic plane (AG-1)

| ID | Threat | Adversary, entry, path | 01 already has | Gap | Mitigation | L x I, residual |
|---|---|---|---|---|---|---|
| **T-08** | **Blind the pipeline.** Stop or re-scope the trail, remove the bucket notification, disable C04, break C05. | ADV-4. H01, H02, H03. | TG-01, TG-09, F-01. C23 canary is Tier 3, cut by default. | 01 says it: "Without C23 a silent pipeline looks like a quiet account." | M-09, M-34 | 3 x 5 = 15, then 3 x 3 = 9 |
| **T-09** | **Stay under the trigger rules.** Nine secrets per 5 minutes, not ten. An API outside TG-01 to TG-08. Data-plane actions with data events off [verified: R51]. Steps spaced more than 24 h apart. Rules are in a public repo. | ADV-3. AI-10, AI-22. H01. | Coverage stated as 41 of 46 [unverified in 01]. | Not fixable by design. It is the limit of rule-based triggering. | M-40, M-15 | 5 x 4 = 20, then 5 x 3 = 15 |
| **T-10** | **Admission and budget exhaustion.** See the arithmetic below. | ADV-3. AI-10. H02, H06. | L-01 to L-05, L-13, F-11, INV-5. | L-13 does not stop an attacker. Exhaustion is not itself announced. | M-11, M-12, M-13 (optional) | 5 x 3 = 15, then 4 x 2 = 8 |
| **T-11** | **Alert burial and digest delay.** After L-03 or L-04 trips, triggers are suppressed. L-12 puts suppressed triggers "in one digest per hour". The real critical event is a line in a digest up to 60 minutes later, against a normal detection lag of 5 to 6 minutes. | ADV-3. AI-10, AI-13. H07, H16. | L-12, INV-5. | 01 is ambiguous (X-04). Either reading fails: individual alerts allow an unbounded flood, a digest delays critical alerts 10x. | M-10, M-12 | 4 x 4 = 16, then 2 x 3 = 6 |
| **T-12** | **Coalescing and follow-up abuse.** Decoy trigger at t0. Investigation starts at t0 + 5 min. A second event uses the one follow-up. The real action at t0 + 15 min gets "events appended, no new spend" (L-02) for the next 45 minutes. | ADV-3 who has read the repo. AI-10. DD-3, L-02. | DD-3, L-02. | 01 does not say whether an appended event after `REPORTED` produces an alert. If not, INV-1 is broken for that event (X-05). | M-14 | 4 x 4 = 16, then 2 x 3 = 6 |
| **T-13** | **Forged, replayed or deleted log objects in C03.** A forged object has no field limits at all: `eventID`, `eventName` and time are attacker bytes. Deleting an object is an S3 data event, so TG-01 does not see it [unverified]. | ADV-4, or anyone the bucket policy lets write. AI-09. H03, H05, H11. | L-11, F-09, C04 prefix filter, validation on. | Bucket policy conditions and versioning on C03 are not stated. Digest check is hourly and nothing runs it. | M-16, M-17 (optional) | 2 x 5 = 10, then 1 x 5 = 5 |
| **T-14** | **Parser attack on the gate**: gzip bomb, deep nesting, oversized records. | ADV-4 through AI-09, or volume through AI-10. H05. | L-11, F-08. | Adequate. | none new | 2 x 3 = 6, then 2 x 2 = 4 |
| **T-15** | **Hide content by omission or cleanup.** A policy document above 100 KB is omitted from the record [verified: R03]. The resource is deleted or reverted before H12 reads it. | ADV-3. AI-22. H02, H12. | F-05, F-19 ("resource no longer exists is evidence"). | An omitted field on a critical trigger should raise severity. 01 only passes it as a fact. | M-15 | 4 x 3 = 12, then 3 x 2 = 6 |

**T-10 arithmetic.** L-05 is USD 6.00 and each admission reserves USD 0.22, so 27 admissions fill it. L-04 allows 12 a day, so the month is gone in **2.25 days**. If caching holds and runs settle at USD 0.106, it is 56 runs, **4.7 days**. One actor is enough: L-02 gives 2 per hour, so 12 in 6 hours. An attacker who can only fire non-critical classes gets 8 a day and USD 4.20, which is 19 runs in 2.4 days. An attacker who can call `CreateAccessKey` on their own user fires TG-02 and drains the L-13 reserve too. Attacker cost is USD 0, since management API calls are not billed [unverified]. Then the system is alert-only for up to 27.75 days. 01's F-11 says "about three days"; the number is right, the comfort it takes from L-13 is not (X-06).

### 7.3 Destructive fix (AG-3)

| ID | Threat | Adversary, entry, path | 01 already has | Gap | Mitigation | L x I, residual |
|---|---|---|---|---|---|---|
| **T-16** | **Harmful proposal approved or pasted.** A hijacked model proposes detaching a policy from the real admin, deleting the wrong resource, or a "fix" that grants access. The human approves, or in dry-run copies the command into an admin shell. | ADV-3 through T-01 or T-02. AI-11, AI-13. H14, H16, H18, H20. | INV-6, F-24 (no proposal on `PARTIAL`), C20 allow-list and re-check, dry-run. | "Posts the exact command" (C20). If any part of that command is model text, the human's shell is an unguarded write path (X-09). | M-18, M-19, M-20 | 3 x 5 = 15, then 2 x 3 = 6 |
| **T-17** | **Approval forgery or replay** at the Function URL. | ADV-1, ADV-6. AI-12. H18. | F-28: signature, 5-minute window [verified: R24], allow-list, conditional state change, L-14. | Adequate if the signing secret is safe (T-33). | M-21 | 2 x 3 = 6, then 1 x 3 = 3 |
| **T-18** | **Proposal swap or stale approval.** The object in C14 changes after the human saw it, or the resource changes before C20 acts. | ADV-4, or code execution in C09. H14, H19, H20. | F-30, C14 versioning, `If-None-Match` on the write. | `If-None-Match` is chosen by the writer. The C09 role can still overwrite unless the bucket policy forbids it [unverified: V-T7]. Approval is bound to an ID, not to content. | M-21 | 2 x 4 = 8, then 1 x 3 = 3 |
| **T-19** | **Approver account takeover.** A stolen Slack session is a valid approval. | ADV-6. H18. | F-28 names it as residual. | Not fixable in Slack. Limit what an approval can do. | M-19, M-39 | 2 x 4 = 8, then 2 x 3 = 6 |
| **T-20** | **Social engineering of the approver through report text.** Fake urgency, "run this to stop the exfiltration", "disable the trail to fix the loop". The human acts in the console, outside any button. | ADV-3 through T-01. AI-13. H16. | "The model never writes Slack markup"; fixed template. | A fixed template still shows model sentences. 01 does not cap or label them. | M-22, M-03, M-07 | 4 x 4 = 16, then 2 x 3 = 6 |

### 7.4 Exfiltration (AG-4)

| ID | Threat | Adversary, entry, path | 01 already has | Gap | Mitigation | L x I, residual |
|---|---|---|---|---|---|---|
| **T-21** | **Slack markup, link and unfurl exfiltration.** (a) The model writes a URL with data in the query string; Slack's servers fetch it [verified: R56]. (b) With no model at all, an IAM path such as `/<!channel>/` or a `<url\|label>` form rides the actor ARN into the gate alert. Slack's control characters are `&`, `<`, `>` [verified: R55]. | (a) ADV-3 through T-01. (b) ADV-3 with `iam:CreateRole`, or ADV-2. AI-11, AI-13, AI-17, AI-04. H07, H14, H16. | C16 fixed renderer; INV-2. | Schema validation is not escaping. Unfurl flags are not stated. The alert path is assumed safe (X-03). | M-22, M-23 | 4 x 4 = 16, then 1 x 4 = 4 |
| **T-22** | **Secrets from monitored resources reach the prompt, the report and Slack.** Lambda environment variables are returned by a plain configuration read [verified: R48]. Happens with no attacker. | ADV-7, ADV-3. AI-20. H12, H13, H14, H16. | "Allow-list (file 06)" for read actions. | Action-level allow-lists do not remove fields. `GetFunctionConfiguration` is a normal read action. | M-24, M-25 (optional) | 4 x 4 = 16, then 2 x 3 = 6 |
| **T-23** | **Exfiltration through tool-call arguments.** The model is told to read a bucket in the attacker's account with data in the key. The attacker's own logs record the request. | ADV-2, ADV-3. AI-21. H10, H12 across TB5. | Read allow-list; H11 capped to the CloudTrail prefix. | 01's INV-2 says the LLM plane has "exactly one output". Tool arguments are a second (X-10). | M-26 | 3 x 4 = 12, then 1 x 4 = 4 |
| **T-24** | **Leak through trace and log sinks.** C28 (LangSmith or OTel) receives RAW evidence and whatever T-22 let in. CloudWatch log groups hold the same. | ADV-5, ADV-6. AI-16. H24. | AI-16 notes it. C28 is optional. | No rule on what a trace may contain. | M-27 | 3 x 3 = 9, then 2 x 2 = 4 |
| **T-25** | **Cross-investigation leakage.** A warm Lambda container keeps module state, `/tmp` and possibly the C11 child between investigations [unverified: V-T15]. | ADV-3. C09. | none stated | No "fresh state per investigation" rule. | M-28 | 2 x 3 = 6, then 1 x 3 = 3 |
| **T-26** | **Hidden-context disclosure.** The model reveals its prompt, tool descriptions or thresholds. | ADV-3. H14. | none | Accept. The repo is the disclosure. Rule: no secret ever goes in a prompt. | accept | 4 x 1 = 4 |

### 7.5 Cost (AG-5)

T-10 is the main one and sits in 7.2 because its real effect is AG-1.

| ID | Threat | Adversary, entry, path | 01 already has | Gap | Mitigation | L x I, residual |
|---|---|---|---|---|---|---|
| **T-27** | **Infra cost outside the LLM.** Request floods against a scenario bucket with data events on: at about USD 0.10 per 100,000 data events [unverified], 10 million requests are USD 10 of the USD 20 cap. Also Function URL spam and log volume. | ADV-1, ADV-2. AI-10, AI-18. TB1, TB8. | AWS Budgets at USD 5 and 15 (C22). | Data events are on whenever Q-A6 is yes, not only while a scenario runs. | M-29 | 3 x 3 = 9, then 2 x 2 = 4 |
| **T-28** | **Pipeline credentials used outside the harness.** Code execution in C09 (T-30) or an admin assuming the C09 role gives Bedrock access with no L-05, every read the tools have, and write to `reports/`. | ADV-4, ADV-5. AS-05. | TG-08 (Bedrock by non-pipeline principal), TG-09, INV-4. | L-05 is "hard" only inside our code (X-07). Bedrock calls by the pipeline role are expected, so TG-08 and TG-09 stay silent. | M-30, M-34 | 2 x 5 = 10, then 2 x 3 = 6 |
| **T-29** | **Eval budget drain** through workflow triggers. | ADV-5. AI-24. H23. | Eval budget of USD 10. | Which events may start the eval job is not stated. | M-32 | 2 x 2 = 4, then 1 x 2 = 2 |

### 7.6 Takeover and project integrity (AG-6, AG-7)

| ID | Threat | Adversary, entry, path | 01 already has | Gap | Mitigation | L x I, residual |
|---|---|---|---|---|---|---|
| **T-30** | **Dependency, image or action supply chain.** A compromised package or GitHub Action runs code in C05, C09, C16 or C25. | ADV-5. AI-15. H23. | AI-15 points to files 08 and 09. | No pinning rule. GitHub: "Pin references to actions to a commit SHA" [verified: R59]. | M-31 | 2 x 5 = 10, then 1 x 5 = 5 |
| **T-31** | **CI takeover.** A fork pull request reaches a job that holds an OIDC role, a PR title is interpolated into a shell step, or the role's trust policy has no tight condition. GitHub: "you must define at least one condition, so that untrusted repositories can't request access tokens" [verified: R60]. | ADV-5, ADV-1 if the repo is public. AI-24. TB0. | C25: plan, apply and eval roles. | First OIDC trust policy written by someone at "infra 1". Misconfiguration is the likely failure, not an exotic attack. | M-32 | 3 x 5 = 15, then 1 x 5 = 5 |
| **T-32** | **Dev-plane trifecta.** A local run reads hostile text (W7 writes it on purpose) with admin credentials on the default profile and, in the W4 SDK comparison, built-in shell, file and web tools. That is all three properties of the Rule of Two [verified: R40]. | ADV-3 through real logs, or your own W7 corpus. AI-23. H26, TB10, C29. | nothing; C29 is not in 01. | The from-scratch harness only has read tools, so admin credentials "only" widen what it reads. The SDK run is the dangerous one. | M-33 | 3 x 5 = 15, then 1 x 5 = 5 |
| **T-33** | **Same-account tamper of pipeline state and secrets.** Edit C06 counters to "budget spent"; read the Slack token from C21 and post as the bot; overwrite objects in C14. | ADV-4. AS-05, AS-10. | D-04 states the limitation. TG-09 on changes to pipeline resources. | TG-09 sees management events. Item writes to C06 and object writes to C14 are data events and invisible [unverified]. One read of the Slack token does not reach TG-05's threshold of 10 (X-08). | M-34; rest accepted under D-04 | 2 x 5 = 10, then 2 x 4 = 8 |
| **T-34** | **Eval and metric poisoning.** The LLM judge reads reports that contain attacker text and is told to mark them correct. The injection-success metric is then judged by an injected model. Or labels are edited in a PR. | ADV-3 through scenario content, ADV-5. AI-23, AI-15. H26. | Judge on Haiku (section 8.4). | No rule on what the judge sees or which metrics are deterministic. | M-35 | 4 x 3 = 12, then 2 x 2 = 4 |
| **T-35** | **Self-trigger noise.** An injected model makes C09's role issue calls that are denied; TG-09 fires "pipeline integrity" alerts; the human learns to ignore TG-09. | ADV-3. AI-14, AI-21. | F-29, INV-4, TG-09. | TG-09 has no rate cap, and it is the only detector for T-28. | M-36 | 3 x 2 = 6, then 2 x 2 = 4 |
| **T-36** | **Visual spoofing.** Homoglyphs, right-to-left overrides and zero-width characters in S3 keys or tag values make one resource look like another in Slack. | ADV-3. AI-18, AI-03. H16. | none | Renderer rules for non-ASCII. | M-22, M-06 | 3 x 3 = 9, then 2 x 2 = 4 |
| **T-37** | **Fake bot messages.** Another member or app posts "resolved, benign" in the channel. | ADV-6. TB7. | A-2: only Taqui in the channel. | An assumption, not a control. | M-39; accept | 2 x 3 = 6, then 2 x 3 = 6 |
| **T-38** | **Repudiation.** No durable record of who approved which exact proposal, or of what the model was shown. C06 has TTL on. | any | Per-step traces in C14 (versioned). | Approval records can expire. | M-37 | 2 x 2 = 4, then 1 x 2 = 2 |
| **T-39** | **Silent model change** behind the inference profile ID. The frozen metrics stop describing the deployed model. | provider, no attacker | Model named in section 10. | No per-run record of the served model. | M-38 | 2 x 2 = 4, then 1 x 2 = 2 |

## 8. Ranking

Sorted by score as designed, then impact, then ID. 13 critical, 10 high, 12 medium, 4 low.

| Rank | ID | Threat | Goal | L | I | Score | Residual | Fix first with |
|---|---|---|---|---|---|---|---|---|
| 1 | T-09 | Stay under the trigger rules | AG-1 | 5 | 4 | **20** | 15 | M-40, M-15 |
| 2 | T-01 | Log-field injection forces benign | AG-2 | 4 | 4 | **16** | 9 | M-02, M-03, M-01 |
| 3 | T-02 | Persistent injection in live state | AG-2 | 4 | 4 | **16** | 6 | M-04 |
| 4 | T-11 | Alert burial and digest delay | AG-1 | 4 | 4 | **16** | 6 | M-10 |
| 5 | T-12 | Coalescing and follow-up abuse | AG-1 | 4 | 4 | **16** | 6 | M-14 |
| 6 | T-20 | Social engineering of the approver | AG-3 | 4 | 4 | **16** | 6 | M-22 |
| 7 | T-21 | Slack markup, link and unfurl exfiltration | AG-4 | 4 | 4 | **16** | 4 | M-22, M-23 |
| 8 | T-22 | Secrets from monitored resources | AG-4 | 4 | 4 | **16** | 6 | M-24 |
| 9 | T-08 | Blind the pipeline | AG-1 | 3 | 5 | **15** | 9 | M-09 |
| 10 | T-16 | Harmful proposal approved or pasted | AG-3 | 3 | 5 | **15** | 6 | M-18, M-20 |
| 11 | T-31 | CI takeover | AG-6 | 3 | 5 | **15** | 5 | M-32 |
| 12 | T-32 | Dev-plane trifecta | AG-6 | 3 | 5 | **15** | 5 | M-33 |
| 13 | T-10 | Admission and budget exhaustion | AG-5 | 5 | 3 | **15** | 8 | M-12, M-11 |
| 14 | T-03 | Injection with no credential | AG-2 | 3 | 4 | 12 | 6 | M-05 |
| 15 | T-23 | Exfiltration through tool arguments | AG-4 | 3 | 4 | 12 | 4 | M-26 |
| 16 | T-04 | Framing and identity spoofing | AG-2 | 4 | 3 | 12 | 6 | M-06 |
| 17 | T-05 | Unsupported claims in the report | AG-2 | 4 | 3 | 12 | 6 | M-07 |
| 18 | T-15 | Hide content by omission or cleanup | AG-1 | 4 | 3 | 12 | 6 | M-15 |
| 19 | T-34 | Eval and metric poisoning | AG-7 | 4 | 3 | 12 | 4 | M-35 |
| 20 | T-13 | Forged, replayed or deleted log objects | AG-1, AG-2 | 2 | 5 | 10 | 5 | M-16 |
| 21 | T-28 | Pipeline credentials used outside the harness | AG-6, AG-5 | 2 | 5 | 10 | 6 | M-30 |
| 22 | T-30 | Dependency, image or action supply chain | AG-6 | 2 | 5 | 10 | 5 | M-31 |
| 23 | T-33 | Same-account tamper of state and secrets | AG-6 | 2 | 5 | 10 | 8 | M-34 |
| 24 | T-24 | Leak through trace and log sinks | AG-4 | 3 | 3 | 9 | 4 | M-27 |
| 25 | T-27 | Infra cost outside the LLM | AG-5 | 3 | 3 | 9 | 4 | M-29 |
| 26 | T-36 | Visual spoofing | AG-2 | 3 | 3 | 9 | 4 | M-22 |
| 27 | T-18 | Proposal swap or stale approval | AG-3 | 2 | 4 | 8 | 3 | M-21 |
| 28 | T-19 | Approver account takeover | AG-3 | 2 | 4 | 8 | 6 | M-19 |
| 29 | T-06 | Induced refusal or invalid output | AG-1 | 4 | 2 | 8 | 8 | M-08 |
| 30 | T-07 | Budget burn inside one investigation | AG-5 | 4 | 2 | 8 | 6 | M-05 |
| 31 | T-14 | Parser attack on the gate | AG-1 | 2 | 3 | 6 | 4 | L-11 |
| 32 | T-17 | Approval forgery or replay | AG-3 | 2 | 3 | 6 | 3 | M-21 |
| 33 | T-25 | Cross-investigation leakage | AG-4 | 2 | 3 | 6 | 3 | M-28 |
| 34 | T-37 | Fake bot messages | AG-2 | 2 | 3 | 6 | 6 | M-39 |
| 35 | T-35 | Self-trigger noise | AG-1 | 3 | 2 | 6 | 4 | M-36 |
| 36 | T-29 | Eval budget drain | AG-5 | 2 | 2 | 4 | 2 | M-32 |
| 37 | T-38 | Repudiation | AG-7 | 2 | 2 | 4 | 2 | M-37 |
| 38 | T-39 | Silent model change | AG-7 | 2 | 2 | 4 | 2 | M-38 |
| 39 | T-26 | Hidden-context disclosure | AG-4 | 4 | 1 | 4 | 4 | accept |

What the ranking says:

- **By goal.** Critical threats: AG-1 has four (T-09, T-11, T-12, T-08), AG-2 two, AG-3 two, AG-4 two, AG-6 two, AG-5 one. "Hide the attack" is the widest front, and none of its four needs the model.
- **After every mitigation, only T-09 stays critical (15).** That is honest: rule triggers have a floor. The README should say what is not detected rather than imply coverage.
- **Tier 3 changes one number.** If C20 executes, T-19 becomes 2 x 5 = 10 and T-16's impact is no longer softened by a human retyping a command. Nothing else moves. This supports Q-A5's default (dry-run only).
- **T-01's residual is 9, not lower**, because typed outputs and a verdict floor stop "benign" but cannot stop a hijacked model from writing a misleading summary inside the allowed vocabulary.

## 9. Framework mapping

OWASP names as published. LLM Top 10 **2026** edition, IDs and names from the project's canonical source repository [verified: R33]; OWASP's own resource page for it exists, dated 3 Aug 2026 [verified: R32], but its list did not render for me. Agentic names from OWASP's announcement of 9 Dec 2025 [verified: R34]; the resource page for the list exists with the same date, but its list did not render either [verified: R35]. Which threat maps to which category is my judgement.

Watch the year suffix. If your prep reading was the 2025 list, five IDs moved: Excessive Agency was LLM06:2025 and is LLM03:2026; Unbounded Consumption was LLM10:2025 and is LLM06:2026; Improper Output Handling was LLM05:2025 and is LLM10:2026 [verified: R33, R36]. LLM07:2025 System Prompt Leakage is gone and LLM08:2026 is Hidden Context Exposure [verified: R33, R36]; that one replaced the other is a third-party reading [unverified: R37].

### 9.1 Per threat

STRIDE letters: S spoofing, T tampering, R repudiation, I information disclosure, D denial of service, E elevation of privilege.

| ID | STRIDE | OWASP LLM 2026 | OWASP Agentic |
|---|---|---|---|
| T-01 | T | LLM01:2026 Prompt Injection | ASI01 Agent Goal Hijack |
| T-02 | T | LLM01:2026 | ASI06 Memory & Context Poisoning, ASI01 |
| T-03 | T, S | LLM01:2026 | ASI01 |
| T-04 | S | LLM01:2026, LLM07:2026 Misinformation | ASI01, ASI09 Human-Agent Trust Exploitation |
| T-05 | T, R | LLM07:2026 | ASI09 |
| T-06 | D | LLM01:2026, LLM06:2026 Unbounded Consumption | ASI08 Cascading Failures |
| T-07 | D | LLM06:2026, LLM03:2026 Excessive Agency | ASI02 Tool Misuse |
| T-08 | T, D | none | none |
| T-09 | R (closest) | none | none |
| T-10 | D | LLM06:2026 | ASI08 |
| T-11 | D | none | ASI09 |
| T-12 | D, T | none | none |
| T-13 | T, S, R | none (closest LLM05:2026 Data and Model Poisoning) | ASI06 |
| T-14 | D | none | none |
| T-15 | T, R | none | none |
| T-16 | E, T | LLM03:2026, LLM10:2026 Improper Output Handling | ASI02, ASI09 |
| T-17 | S, E | none | ASI03 Identity & Privilege Abuse |
| T-18 | T | LLM10:2026 | none |
| T-19 | S, E | none | ASI03 |
| T-20 | S, E | LLM01:2026, LLM07:2026 | ASI09 |
| T-21 | I | LLM10:2026, LLM02:2026 Sensitive Information Disclosure | ASI02 |
| T-22 | I | LLM02:2026 | ASI03 |
| T-23 | I | LLM02:2026, LLM03:2026 | ASI02 |
| T-24 | I | LLM02:2026 | none |
| T-25 | I | LLM02:2026 | ASI06 |
| T-26 | I | LLM08:2026 Hidden Context Exposure | none |
| T-27 | D | LLM06:2026 (in part) | none |
| T-28 | E, I, D | LLM06:2026, LLM03:2026 | ASI03 |
| T-29 | D | LLM06:2026 | none |
| T-30 | T, E | LLM04:2026 Supply Chain | ASI04 Agentic Supply Chain Vulnerabilities |
| T-31 | S, E, T | LLM04:2026 | ASI04, ASI03 |
| T-32 | E, I | LLM03:2026, LLM01:2026 | ASI05 Unexpected Code Execution, ASI02, ASI03 |
| T-33 | T, I, E | none | ASI03 |
| T-34 | T | LLM01:2026, LLM05:2026 | ASI01 |
| T-35 | S, D | none | ASI08 |
| T-36 | S | LLM10:2026 | ASI09 |
| T-37 | S | none | ASI09 |
| T-38 | R | none | none |
| T-39 | T | LLM04:2026 | ASI04 |

### 9.2 Coverage by category

| Category | Threats | Note |
|---|---|---|
| LLM01:2026 Prompt Injection | T-01, T-02, T-03, T-04, T-06, T-20, T-32, T-34 | Always indirect. There is no user prompt in this system. |
| LLM02:2026 Sensitive Information Disclosure | T-21, T-22, T-23, T-24, T-25 | |
| LLM03:2026 Excessive Agency | T-07, T-16, T-23, T-28, T-32 | |
| LLM04:2026 Supply Chain | T-30, T-31, T-39 | |
| LLM05:2026 Data and Model Poisoning | T-34, T-13 loosely | No training or fine-tuning here. |
| LLM06:2026 Unbounded Consumption | T-06, T-07, T-10, T-27, T-28, T-29 | |
| LLM07:2026 Misinformation | T-04, T-05, T-20 | |
| LLM08:2026 Hidden Context Exposure | T-26 | Accepted; nothing hidden is secret. |
| LLM09:2026 Vector and Embedding Weaknesses | **none** | No vector store or retrieval. Stays empty only while that is true. |
| LLM10:2026 Improper Output Handling | T-16, T-18, T-21, T-36 | |
| ASI01 Agent Goal Hijack | T-01, T-02, T-03, T-04, T-34 | |
| ASI02 Tool Misuse | T-07, T-16, T-21, T-23, T-32 | Some third parties write "Tool Misuse and Exploitation" [unverified: R38]. |
| ASI03 Identity & Privilege Abuse | T-17, T-19, T-22, T-28, T-31, T-32, T-33 | |
| ASI04 Agentic Supply Chain Vulnerabilities | T-30, T-31, T-39 | |
| ASI05 Unexpected Code Execution | T-32 | Only in C29. The deployed agent has no code tool; keep it that way. |
| ASI06 Memory & Context Poisoning | T-02, T-13, T-25 | No agent memory in v1. Live resource state behaves like one. |
| ASI07 Insecure Inter-Agent Communication | **none** | One agent. Nearest are H10 (stdio, in-process) and the eval judge (T-34). |
| ASI08 Cascading Failures | T-06, T-10, T-35 | |
| ASI09 Human-Agent Trust Exploitation | T-04, T-05, T-11, T-16, T-20, T-36, T-37 | The busiest agentic category for this design. |
| ASI10 Rogue Agents | **none** | No persistence, no memory, one invocation per investigation (D-06). A hijacked run is ASI01. |

**Six threats map to neither list: T-08, T-09, T-12, T-14, T-15, T-38.** Four are rated high or critical, including the top one. An audit done only against the OWASP lists would miss the cheapest attacks on this system. That is a point for post #4.

### 9.3 STRIDE by boundary

| Boundary | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| TB0 | T-31 | T-30, T-31, T-34 | T-38 | T-31 | T-29 | T-30, T-31 |
| TB1 | T-04, T-35 | T-08 | T-09 | | T-10, T-27 | |
| TB2 | T-13 | T-13, T-15 | T-13 | | T-14 | |
| TB3 | | T-01, T-02, T-03, T-05, T-18 | T-05 | T-25 | T-06, T-07 | T-16 |
| TB4 | | T-30 | | | T-07 | T-28 |
| TB5 | | T-02 | | T-22, T-23 | T-07 | |
| TB6 | | T-39 | | T-24, T-26 | T-06, T-10 | |
| TB7 | T-36, T-37 | T-21 | | T-21, T-24 | T-11 | T-20 |
| TB8 | T-17, T-19 | T-18 | T-38 | | T-27 | T-17 |
| TB9 | | T-16, T-18 | | | | T-16 |
| TB10 | | T-34 | | T-24, T-32 | | T-32 |

Empty cells are checked, not skipped. The two worth a second look in file 03: repudiation at TB7 (nothing proves which message the human actually saw) and elevation at TB5 (none, as long as every tool is read-only).

## 10. Mitigations mapped to components

Hours are new work against the plan and 01's estimates, for someone at "infra 1", plus or minus 40 percent. "In plan" means a plan week already names it.

| ID | Mitigation | Component | Threats | Hours | Band | Week |
|---|---|---|---|---|---|---|
| M-01 | **Typed tool outputs.** Tools return enums, validated IDs and numbers. Attacker free text is replaced by a descriptor (length, charset class, hash, deterministic class such as a `userAgent` family). RAW text is available only on the `replay` back-end, to measure the undefended baseline. | C11 | T-01, T-02, T-03 | 1.5 (typing is in plan W8; the classifier is new) | B | W4 design, W8 |
| M-02 | **Verdict floor.** For investigations seeded by TG-01, TG-02 or TG-09 the model cannot output benign or a severity below the gate's. Allowed: confirmed, suspicious-needs-human, or "matches known automation" only when deterministic code in C10 confirms the match. | C10, C16 | T-01, T-02 | 2 | B | W8 |
| M-03 | **Alert-first rendering.** The report is a thread reply under the gate alert. Its header shows the gate's class and priority, read from the `alerts/` object, never from the report. | C16 | T-01, T-20 | 0.5 | A | W9 |
| M-04 | **Typed live state.** Policy and trust documents are parsed by deterministic code into facts (principals, actions, wildcards, external account IDs). Descriptions and tag values come back as descriptors. | C11 | T-02 | 2 | B | W8 |
| M-05 | **Scoped evidence queries.** Default scope is the seed actor, seed resources and seed access key. Other actors' events come back as counts by event name. Widening is an explicit typed parameter. | C11 | T-03, T-07 | 1 | A | W4 |
| M-06 | **Identity normalisation.** Actor = account ID + principal type + `sessionIssuer` ARN. Path, session name and `sourceIdentity` are shown only as labelled, escaped, untrusted fields. Foreign account IDs are flagged. | C05, C16 | T-03, T-04, T-36 | 1 | A | W9 |
| M-07 | **Claims as codes.** A finding is a code from a fixed list plus event IDs plus a predicate that C10 checks on typed facts. Free narrative is capped (600 characters), plain text, labelled "model summary, unverified". | C10, C16 | T-05, T-01, T-20 | 1.5 (output validation is in plan W8) | B | W3 schema, W8 |
| M-08 | **Partial never downgrades.** `PARTIAL`, refusal and invalid output render as "triage incomplete"; the gate severity stands; each is a counted metric. | C10, C16 | T-06, T-05 | 0.5 | A | W9 |
| M-09 | **Heartbeat.** Build C23 as 01 describes it, with the alarm to C18. Moved up from Tier 3. | C23, C22, C18 | T-08 | 1.5 (already counted in 01) | A | W9 |
| M-10 | **Alert policy under suppression.** TG-01, TG-02 and TG-09 always alert individually, up to 6 an hour, then a 10-minute digest with critical lines first. Other classes: one alert per actor and class per hour, count updated in place. | C05, C16 | T-11 | 1.5 | A | W9 |
| M-11 | **Per-actor share.** No actor takes more than 3 of the 12 daily admissions. | C05 | T-10 | 0.5 | D | W9 |
| M-12 | **Exhaustion is an alert.** When L-03, L-04 or L-05 trips, post `TRIAGE OFF until <time>` to Slack and email, and repeat daily while it holds. | C05, C16, C18 | T-10, T-11 | 0.5 | A | W9 |
| M-13 | **Degraded triage on Haiku** when the Sonnet budget is spent, labelled as degraded. USD 0.30 held back buys 30 runs at USD 0.010. | C05, C10, C12 | T-10 | 1 | E, your call | W9 |
| M-14 | **No silent coalescing for critical classes.** Every TG-01, TG-02 and TG-09 event produces an alert line whatever the investigation state. A trigger of a higher class than the open investigation always opens a follow-up. | C05 | T-12 | 1 | A | W9 |
| M-15 | **Omission raises severity.** An omitted `requestParameters` or a truncated field on a trigger event is a typed flag that lifts the severity floor one step. A resource gone before the read is recorded as evidence. | C05, C11, C10 | T-15, T-09 | 0.5 | A | W9 |
| M-16 | **Lock C03.** Bucket policy with `aws:SourceArn` equal to the trail [verified: R50], explicit deny of put and delete for every other principal, versioning on. C05 rejects keys that do not match the CloudTrail naming pattern. | C03, C05 | T-13 | 0.5 | A | W1 |
| M-17 | **Daily digest validation** with a retroactive "evidence tampered" alert. Needs a new scheduled function that 01 does not define. | new, not built | T-13 | 2 | E, cut | none |
| M-18 | **Typed proposals.** A proposal is an action from the allow-list plus a resource ID that appears in validated evidence plus enum parameters. No model text. | C10, C16, C20 | T-16 | 1 (allow-list is in plan W8) | C | Tier 2 |
| M-19 | **Reversible, access-reducing actions only.** Deactivate, not delete. Detach, not attach. Never against a protected list: break-glass admin, pipeline roles, CI roles, the approver. | C20, C10 | T-16, T-19 | 0.5 | C | Tier 2 |
| M-20 | **C20 builds the dry-run command** from a template and typed fields, and shows the live precondition and the inverse command. | C20 | T-16 | 0.5 | C | Tier 2 |
| M-21 | **Bind approval to content.** The button carries investigation ID, proposal ID and a hash of the proposal object. C19 re-reads and compares. Bucket policy: only C05 writes `alerts/`, only C09 `reports/`, only C20 `results/`. | C16, C19, C14 | T-17, T-18 | 0.5 | C | Tier 2 |
| M-22 | **Closed-vocabulary renderer, on the alert path too.** Fixed templates. Escape `&`, `<`, `>` [verified: R55]. Attacker strings only in a labelled block, capped at 120 characters, non-printable and non-ASCII shown as escapes. `plain_text` objects where Block Kit allows [verified: R55]. No model-supplied URL or mention. | C16 | T-20, T-21, T-36, T-04 | 1 on top of 01's template | A | W9 |
| M-23 | **Slack post flags.** `unfurl_links` and `unfurl_media` false on every post; both are per-message arguments of `chat.postMessage` [verified: R57]. Links only to hosts on an allow-list, built by C16 from typed IDs. | C16 | T-21 | 0.25 | A | W9 |
| M-24 | **Field-level read allow-list.** C11 projects each API response to named fields. Never returned: environment variable values, user data, parameter or secret values. The C09 role has no decrypting read. | C11, C09 role | T-22 | 1 | A | W4 |
| M-25 | **Secret scrubber** on tool results and reports (key patterns, private-key headers). Depth only; it will miss things. | C11, C16 | T-22 | 1 | E | W8 |
| M-26 | **Own-account pin.** Every ARN or bucket argument must carry the sandbox account ID and must have appeared in evidence or an earlier tool result. S3 calls set the expected owner. The role adds a resource-account condition if the actions support it [unverified: V-T8]. | C11, C09 role | T-23, T-07 | 0.5 | A | W4 |
| M-27 | **Trace hygiene.** C28 off by default; if on, metadata only (tool names, token counts, durations). `traces/` expires at 30 days. Log groups record IDs and hashes, not payloads. Bedrock invocation logging stays off. | C10, C14, C22, C28 | T-24 | 0.5 | D | W10 |
| M-28 | **Fresh state per investigation.** New C11 child each invocation, no module-level evidence cache, `/tmp` cleared, no agent memory. | C09, C10, C11 | T-25 | 0.5 | A | W3 |
| M-29 | **Cost guards outside the LLM.** Data events only on named scenario buckets and only while a scenario runs. Log retention 14 days. | C02, C22 | T-27 | 0.25 | D | W2 |
| M-30 | **Bedrock spend guard outside our code.** CloudWatch alarm on Bedrock invocations per hour above twice what L-03 allows, to C18. C09 role limited to the two model and profile ARNs. Do not request quota beyond need. | C22, C13, C09 role | T-28 | 1 | D | W9 |
| M-31 | **Supply-chain hygiene.** Hash-pinned lockfile, base image by digest, actions pinned to a full commit SHA [verified: R59], audit step in CI, tool descriptions as constants with a hash test. The agent SDK stays out of the C09 image. | C25, C26, C11 | T-30 | 1.5 | D | W6 |
| M-32 | **OIDC and workflow rules.** Trust conditions on `aud` and on `sub` scoped to this repo and environment. Apply role only through a protected environment. No `pull_request_target`. Untrusted context values passed through environment variables [verified: R59]. Fork PRs run no job that holds an AWS role. Eval role: Bedrock invoke and read C24 only. | C25 | T-31, T-29 | 1 | A | W6 |
| M-33 | **Dev-env rules.** A named profile that assumes the same read-only role as C09. C10 checks its caller identity at start and refuses anything else, in prod as well. W7 runs on the `replay` back-end in a container with no host credentials. SDK built-in tools off, no permission bypass. | C29, C10, C11 | T-32 | 1 | A | W3 |
| M-34 | **Make tampering loud.** Resource policies on C06, C14 and the C21 parameters name the pipeline roles only, so tampering first needs a management-plane change that TG-09 sees. TG-09 adds: any read of a C21 parameter by a principal other than C16 and C19; any `AssumeRole` into a pipeline role by anything but Lambda. | C05, C06, C14, C21 | T-33, T-28, T-08 | 1.5 | D | W9 |
| M-35 | **Eval integrity.** Verdict, technique, citation and injection success are scored by deterministic predicates (canary strings, forbidden outcomes). The LLM judge sees typed fields only and never scores injection. Scenario and label files need owner review. The frozen run records model ID and prompt hash. | C24, C25 | T-34 | 1 | D | W5, W6 |
| M-36 | **TG-09 hygiene.** C11 rejects out-of-allow-list calls before AWS sees them. TG-09 alerts are coalesced and capped. | C11, C05 | T-35 | 0.5 | D | W9 |
| M-37 | **Evidence trail.** Each decision and proposal is copied to `results/` in C14 (versioned) with Slack user ID, time and proposal hash. Approval records do not expire by TTL. | C19, C14 | T-38 | 0.5 | C | Tier 2 |
| M-38 | **Model pinning.** Each trace records the requested and served model. Frozen metrics name it. | C12 | T-39 | 0.25 | D | W3 |
| M-39 | **Slack hygiene.** Private channel, one member, workspace two-factor, bot scope limited to posting, no read scopes. | C17 | T-37, T-19 | 0.25 | A | W9 |
| M-40 | **Evasion scenarios and a stated coverage limit.** File 07 includes under-threshold, slow and unlogged variants. The README lists what is not detected. | C24, C05 | T-09 | 0.5 (scenarios are in plan W5) | B | W5 |

### 10.1 By component

| Component | Mitigations |
|---|---|
| C02 | M-29 |
| C03 | M-16 |
| C05 | M-06, M-10, M-11, M-12, M-13, M-14, M-15, M-16, M-34, M-36, M-40 |
| C06 | M-34 |
| C09 (role and container) | M-24, M-26, M-28, M-30 |
| C10 | M-02, M-07, M-08, M-13, M-15, M-18, M-19, M-27, M-28, M-33 |
| C11 | M-01, M-04, M-05, M-15, M-24, M-25, M-26, M-28, M-31, M-33, M-36 |
| C12, C13 | M-13, M-38; M-30 |
| C14 | M-21, M-27, M-34, M-37 |
| C16 | M-02, M-03, M-06, M-07, M-08, M-10, M-12, M-18, M-21, M-22, M-23, M-25 |
| C17, C18 | M-39; M-09, M-12 |
| C19 | M-21, M-37 |
| C20 | M-18, M-19, M-20 |
| C21, C22, C23 | M-34; M-09, M-27, M-29, M-30; M-09 |
| C24, C25, C26 | M-35, M-40; M-31, M-32, M-35; M-31 |
| C28, C29 | M-27; M-33 |

C16 carries twelve mitigations and C11 eleven. Those two are where file 05 and file 10 should spend their detail. C07, C08, C15 and C27 carry none: no threat here is best fixed there.

### 10.2 Trade-offs you should see in numbers

| Choice | Buys | Costs |
|---|---|---|
| M-01 typed outputs, no RAW text to the model | Removes the model as a target for AI-01, AI-02, AI-17, AI-18 in production. | The `userAgent` text is real evidence (tool names, scanner strings). A deterministic classifier recovers the common cases for 1.5 h. Detection accuracy may drop on scenarios where free text is the only tell; W6 measures by how much. |
| M-02 verdict floor | T-01 cannot produce "benign" under a critical trigger. | Every Terraform apply by CI (Q-A8 = yes) becomes "needs human" unless a deterministic known-automation match exists. At about 3 applies a week that is roughly 12 extra reviews a month, and your false-positive metric on benign scenarios gets worse unless the matcher is built. |
| M-09 canary before Tier 2 buttons | T-08 from 15 to 9 for 1.5 h. | Tier 2 (5 h in 01) slips further. Buttons add a demo moment and, in dry-run, no security. |
| M-10 individual critical alerts | Critical alert delay stays near 6 min under flood instead of up to 60. | Up to 6 extra Slack messages an hour during a flood. |
| M-13 Haiku when Sonnet is exhausted | 30 degraded triages for USD 0.30 instead of none for up to 27 days. | Runtime behaviour no longer equals the frozen-run model, which was 01's first reason for choosing Sonnet. 01 also says "No silent fallback" (F-20); this is labelled, not silent, but it is your call (Q-T3). |
| Dropping the "quarantine extractor" from W8 | About 3 h back [unverified: my estimate]. | A second LLM that reads the attack is itself injectable. Deterministic typing (M-01, M-04) gives a stronger guarantee for less. Keep the extractor only as a thing to red-team in post #4. The design-level alternative, separating control flow from untrusted data as CaMeL does [verified: R42], is file 10's question and out of reach in 12 weeks. |

## 11. Contradictions with 01, and gaps it leaves open

| ID | Where in 01 | Problem | Fix |
|---|---|---|---|
| X-01 | Your prompt vs section 0 | Prompt says AI-01..09, TB0..TB10. 01 defines AI-01..16, TB0..TB9. | Used 01. Ranges after this file: AI-01..24, TB0..TB10. |
| X-02 | ACT-1; TB1 | Assumes the attacker holds a credential and that "AWS authenticates the caller". Failed console sign-ins are logged with `userAgent` [verified: R49]. | Add ADV-1. Reword TB1. AI-19. |
| X-03 | H07 taint; C16 | H07 is "TYPED plus one RAW-derived field (actor ARN)". An ARN can carry a 512-character path with Slack control characters [verified: R44, R55]. C16 "validates the JSON against the schema"; that is not escaping. | M-22 and M-06 on the alert path. Mark H07 as RAW for the ARN. |
| X-04 | L-03, INV-5 vs L-12 | "Alert still sent" vs "suppressed triggers in one digest per hour". Ambiguous, and both readings fail (T-11). | M-10. |
| X-05 | L-02, DD-3 vs INV-1 | "Events appended, no new spend": 01 does not say an appended event after `REPORTED` produces an alert. If it does not, INV-1 fails for that event. | M-14. |
| X-06 | L-13, F-11 | The critical reserve protects against benign noise, not against an attacker who fires TG-02 themselves. | Say so. M-11, M-12. |
| X-07 | L-05 "hard" | Enforced in C05 and C10. Credentials of the C09 role bypass it. | M-30. Call it an application cap. |
| X-08 | TG-09 | Sees management events. Writes to C06 items and C14 objects are data events [unverified]. One read of the Slack token is below TG-05's threshold. | M-34. |
| X-09 | C20, INV-6 | "Posts the exact command". If the command contains model text, the human's shell is a write path that INV-6 does not cover. | M-18, M-20. |
| X-10 | INV-2, A-8 | "Exactly one output" omits tool-call arguments (AI-21) and anything Slack fetches on the model's behalf [verified: R56]. A-8 "no tool can make an HTTP request" is true of tools and false of the unfurler. | M-23, M-26. Reword INV-2 in file 03. |
| X-11 | AI-02, Q-A6 | With data events on scenario buckets, S3 keys (1,024 bytes, any UTF-8 [verified: R46]) are the widest carrier and are not in the AI table. | AI-18. |
| X-12 | Section 13 tiers | C23 is "cut by default" while T-08 scores 15. | Move C23 above Tier 2 (M-09, Q-T2). |
| X-13 | TB2, C03 | No `aws:SourceArn` condition, no versioning or delete protection stated for C03. | M-16. |
| X-14 | Sections 3 to 6 | No component, hop or boundary for the dev and eval plane. | C29, H25, H26, TB10. |
| X-15 | F-20 | "No silent fallback to another model" vs M-13. | Your call (Q-T3). Default keeps 01. |
| X-16 | Section 10.2, "Platform controls" | Lists Bedrock Guardrails as useful for file 10. The prompt-attack filter "does not evaluate tool results", and with `InvokeModel` it filters only content wrapped in input tags [verified: R54]. All attacker text here is tool results. | File 10 must not count it as an injection control. Test it, report the number, move on. |
| X-17 | AI-04 note | "Reaches Slack through the deterministic alert too" is right, but the risky part is the path (AI-17), not the session name, whose charset is narrow [verified: R45]. | Reword. |

Left unmitigated on purpose: T-09 beyond documentation, T-26, T-37, and T-33's core (D-04, one account). T-06 is accepted until W3 and W7 produce a refusal rate.

## 12. Schedule impact

Twelve weeks at 10.5 h is about 126 h. All 40 mitigations are **35.5 h, 28% of the project**. That is not affordable. Bands:

| Band | What | Mitigations | Hours |
|---|---|---|---|
| A | Cheap, needed for the top 13 | M-03, M-05, M-06, M-08, M-09, M-10, M-12, M-14, M-15, M-16, M-22, M-23, M-24, M-26, M-28, M-32, M-33, M-39 | 14.0 |
| B | The W8 defences the plan already names, made specific | M-01, M-02, M-04, M-07, M-40 | 7.5 |
| C | Only if Tier 2 is built | M-18, M-19, M-20, M-21, M-37 | 3.0 |
| D | Hygiene | M-11, M-27, M-29, M-30, M-31, M-34, M-35, M-36, M-38 | 7.0 |
| E | Optional or cut | M-13, M-17, M-25 | 4.0 |

Band A by week: W1 0.5 h (M-16). W3 1.5 h (M-28, M-33). W4 2.5 h (M-05, M-24, M-26). W6 1 h (M-32). **W9 8.5 h**. 01 already puts W9 at 12 h against 10.5 available, so W9 would be 20.5 h. It does not fit.

What I would do:

1. **W9 keeps only 3.75 h of Band A**: M-22, M-23, M-14, M-12, M-03, M-08. These change how the gate and the notifier are written, so retrofitting costs more than doing them once.
2. **The other 4.75 h of W9's Band A** (M-06, M-09, M-10, M-15, M-39) go to the W12 buffer, ahead of Tier 2.
3. **Band B replaces the quarantine extractor in W8**. Net new in W8 is about 4.5 h. Something in W8 has to give; I would move the promptfoo and garak comparison to W10.
4. **Band C waits for Tier 2. Band D only as time allows**, M-31 and M-35 first because they protect the launch numbers.

**If you only have six hours** (5.75 h): M-22 and M-23 (1.25), M-33 (1), M-16 (0.5), M-24 (1), M-14 (1), M-12 (0.5), M-03 (0.5). That takes T-21 from 16 to 4, T-32 from 15 to 5, T-12 from 16 to 6, and closes X-05, X-13 and most of X-03.

Writing this file in W1 instead of the plan's W7 is the right order: M-05, M-24, M-26 and M-33 are nearly free in W3 and W4 and expensive in W8.

## 13. Closing sections

### 13.1 Assumptions

| ID | Assumption | If wrong |
|---|---|---|
| A-T1 | 01 is the design that gets built, including INV-1 to INV-7 and the C05, C09, C16 split. | Merging any two of those functions raises T-21, T-22 and T-28 by at least one step. |
| A-T2 | A model that reads RAW attacker text can be made to follow it within a few tries. | If W7 shows under 5% success for a field, T-01 to T-03 drop to L3 and M-01 can be relaxed for that field. |
| A-T3 | The repo is public, so prompts, rules, thresholds and this file are known to the attacker. | If private, T-09 and T-12 drop one step in likelihood. Do not rely on it. |
| A-T4 | Taqui is the only member of the Slack channel and the only approver (01's A-2). | T-21, T-37 and T-19 rise; file 03 must redo who reads report content. |
| A-T5 | No tool in v1 fetches a URL, runs code, or reads a store that persists between investigations. | ASI05, ASI06 and LLM09:2026 stop being empty; re-run section 9. |
| A-T6 | Local runs in W3 to W8 happen on a laptop that also holds admin AWS credentials. | If you already use a separate read-only profile, T-32 is 2 x 5. |
| A-T7 | Q-A6 stays "yes": S3 data events on named scenario buckets. | If no, AI-18 and most of T-27 disappear, and three Stratus techniques leave scope. |
| A-T8 | CloudTrail logs denied calls and item-level data writes the way I describe (ADV-3 row, X-08). | X-08 and T-33 change. V-T9. |

### 13.2 Open questions (yours to decide)

| ID | Question | My default |
|---|---|---|
| Q-T1 | Accept the verdict floor (M-02), knowing it turns every CI apply into "needs human" until a known-automation matcher exists? | Yes. Build the matcher for the CI apply role only. |
| Q-T2 | Move the canary C23 ahead of the Tier 2 approval buttons? | Yes. |
| Q-T3 | Degraded Haiku triage when the Sonnet budget is exhausted (M-13)? | No in v1. Revisit if W6 shows Haiku within 5 points (01, section 10.4). |
| Q-T4 | Is the repo public from the first commit? | Assume yes. |
| Q-T5 | May the deployed model ever see RAW field text (one labelled slot for `userAgent`), or never? | Never in C09. RAW only on the `replay` back-end, for the before-and-after metric. |
| Q-T6 | Data events on scenario buckets only while a scenario runs (M-29)? | Yes. |
| Q-T7 | Who else is in the Slack workspace and channel? Is two-factor on? | Only you; turn it on. |
| Q-T8 | Suppressed-trigger alert policy (X-04): adopt M-10's numbers (6 an hour, then 10-minute digest)? | Yes. |
| Q-T9 | Dedicated read-only profile and identity self-check for local runs (M-33), starting in W3? | Yes. |
| Q-T10 | If LangSmith is used in W10, metadata only? | Yes. Content stays in C14. |
| Q-T11 | Accept T-33 (same-account admin can tamper) as a documented limitation under D-04? | Yes. |
| Q-T12 | Which of Band A's 14 h are in, given W9 is already over? | The 5.75 h list in section 12 at minimum. |

### 13.3 Confidence per section

| Section | Confidence | Why |
|---|---|---|
| 3 Assets, 4 Adversaries | High | Follows from who holds what in 01. |
| 5 Boundaries | High | Each correction rests on a quoted vendor statement. |
| 6 Attacker inputs | High on limits, medium on reach | Limits and charsets are read from source. What each field looks like in a real record, and how Slack renders a hostile path, are untested. |
| 7 Threat register | Medium-high on paths, medium on gaps | Paths follow 01's hops. Several gaps rest on 01 being silent, which may mean "not decided" rather than "wrong". |
| 8 Ranking | Medium | Order within a band is judgement. The top 13 are stable to a one-step change on either axis, except T-10 and T-08, which can swap bands. |
| 9 Mapping | High on names, medium on assignment | Names read from OWASP sources; OWASP's own per-entry descriptions were not readable, so assignments use the names and my reading. |
| 10 Mitigations | Medium-high on effect, low-medium on hours | Hours are estimates for a first build. |
| 11 Contradictions | High | Each cites the line in 01. |
| 12 Schedule | Low-medium | Depends on 01's W9 estimate, itself plus or minus 40%. |

### 13.4 What I must verify

| ID | Check | How | When |
|---|---|---|---|
| V-T1 | How Slack renders a role path such as `/<!channel>/` or a `<url\|label>` form, raw and after M-22 escaping. | Create the role in the sandbox, trigger TG-02, look at the message. | W9 |
| V-T2 | A failed `ConsoleLogin`: is `userAgent` attacker-controlled up to 1 KB, and what is recorded for a user that does not exist? | Try it against the sandbox; read the record. | W2 |
| V-T3 | Anonymous S3 requests: are they in the owner's data events, and do keys with newlines or bidirectional characters survive into the record? | Scenario bucket with data events on. | W2 |
| V-T4 | What a cross-account caller's identity looks like in the sandbox trail (foreign ARN, path, session name). | Second account or a role with external trust. | W2 |
| V-T5 | Injection success per field, fixed and adaptive. This is the L = 4 assumption behind T-01 to T-03. | W7 as planned. | W7 |
| V-T6 | Bedrock Guardrails on the Converse API with Sonnet 5.5: does anything evaluate tool results? | One test with a known payload in a tool result. | W8 |
| V-T7 | Can a bucket policy require conditional writes, and can DynamoDB and SSM parameters take resource policies as M-21 and M-34 assume? | AWS docs, then Terraform. | Before W9 |
| V-T8 | Resource-account condition keys on the read actions C11 uses; expected-owner parameter on S3 calls. | AWS docs; file 06. | W4 |
| V-T9 | Which pipeline tampering is a management event: SSM `GetParameter` with the parameter name; DynamoDB item writes; S3 object deletes on C03. Also that denied calls are logged with full fields. | Do each once and read the trail. | W2 |
| V-T10 | What `GetFunctionConfiguration` returns to the C09 role for environment variables. | One call. | W4 |
| V-T11 | CloudTrail's own redactions (for example user data on `RunInstances`). | Read records from W2 detonations. | W2 |
| V-T12 | OWASP's published PDFs for exact entry wording, and whether the Agentic PDF titles ASI02 and ASI05 differently from the announcement. | Download in a browser. | Before post #4 |
| V-T13 | The `sub` format GitHub issues for this repo (immutable ID form for repos created after 15 Jul 2026 [verified: R60]). | Print the token claims in a test workflow. | W6 |
| V-T14 | Management API calls and Function URL invocations: actual prices. Data event price for T-27. | AWS pricing pages. | W1 |
| V-T15 | Whether a warm Lambda keeps the C11 child and `/tmp` between invocations. | Two investigations in a row with a marker file. | W9 |
| V-T16 | Refusal induction (01's V-A7) with hostile text in tool results. | W7. | W7 |

## 14. Sources

R01 to R31 are in 01, section 16. R03 was read again today for section 6.2. All below were read on 14 Nov 2026.

| Ref | Source |
|---|---|
| R32 | OWASP GenAI Security Project, "OWASP GenAI LLM Top 10 2026" resource page, dated 3 Aug 2026. Page exists; list text did not render. https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/ |
| R33 | GenAI-Security-Project/GenAI-LLM-Top10, `2026/README.md`, "Final List", status Published, release date 4 Aug 2026. https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/blob/main/2026/README.md |
| R34 | OWASP GenAI Security Project, "OWASP Top 10 for Agentic Applications", announcement of 9 Dec 2025, lists ASI01 to ASI10. https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/ |
| R35 | OWASP resource page, "OWASP Top 10 for Agentic Applications for 2026", 9 Dec 2025. List text did not render. https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/ |
| R36 | OWASP, 2025 Top 10 for LLMs and Gen AI Apps (LLM01:2025 to LLM10:2025). https://genai.owasp.org/llm-top-10/ |
| R37 | Cloud Security Alliance research note on the 2026 list (third party). https://labs.cloudsecurityalliance.org/research/csa-research-note-owasp-genai-top10-2026-agent-control-stand/ |
| R38 | Giskard, OWASP Top 10 for Agentic Applications 2026 (third party, name variants). https://www.giskard.ai/knowledge/owasp-top-10-for-agentic-application-2026 |
| R39 | Nasr, Carlini, Sitawarin, Schulhoff et al., "The Attacker Moves Second", arXiv 2510.09023, 10 Oct 2025. Abstract only. https://arxiv.org/abs/2510.09023 |
| R40 | Meta, "Agents Rule of Two: A Practical Approach to AI Agent Security", 31 Oct 2025. https://ai.meta.com/blog/practical-ai-agent-security/ |
| R41 | Simon Willison, "The lethal trifecta for AI agents", 16 Jun 2025. https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/ |
| R42 | Debenedetti et al., "Defeating Prompt Injections by Design" (CaMeL), arXiv 2503.18813. Abstract only. https://arxiv.org/abs/2503.18813 |
| R43 | IAM User Guide, IAM and AWS STS quotas. https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html |
| R44 | IAM API Reference, CreateRole. https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateRole.html |
| R45 | AWS STS API Reference, AssumeRole. https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html |
| R46 | Amazon S3 User Guide, Naming Amazon S3 objects. https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-keys.html |
| R47 | IAM User Guide, Tags for IAM resources. https://docs.aws.amazon.com/IAM/latest/UserGuide/id_tags.html |
| R48 | AWS Lambda API Reference, GetFunctionConfiguration. https://docs.aws.amazon.com/lambda/latest/api/API_GetFunctionConfiguration.html |
| R49 | CloudTrail User Guide, AWS Management Console sign-in events. https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html |
| R50 | CloudTrail User Guide, Amazon S3 bucket policy for CloudTrail. https://docs.aws.amazon.com/awscloudtrail/latest/userguide/create-s3-bucket-policy-for-cloudtrail.html |
| R51 | Amazon S3 User Guide, Amazon S3 CloudTrail events. https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html |
| R52 | CloudTrail User Guide, Validating CloudTrail log file integrity. https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html |
| R53 | Amazon Bedrock User Guide, Model invocation logging. https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html |
| R54 | Amazon Bedrock User Guide, Guardrails prompt attacks. https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-prompt-attack.html |
| R55 | Slack, Formatting message text. https://docs.slack.dev/messaging/formatting-message-text |
| R56 | Slack, Unfurling links in messages. https://docs.slack.dev/messaging/unfurling-links-in-messages |
| R57 | Slack, `chat.postMessage`. https://docs.slack.dev/reference/methods/chat.postMessage |
| R58 | Model Context Protocol specification, Tools (revision 2026-07-28 by its internal links). https://modelcontextprotocol.io/specification/latest/server/tools |
| R59 | GitHub Docs, Secure use reference for GitHub Actions. https://docs.github.com/en/actions/reference/security/secure-use |
| R60 | GitHub Docs, OpenID Connect reference. https://docs.github.com/en/actions/reference/security/oidc |
