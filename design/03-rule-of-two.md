# 03 - Rule of Two audit: CloudTrail triage agent

| | |
|---|---|
| File | `/design/03-rule-of-two.md` in `MTS-29/security_agent` |
| Status | v1 of the restarted design set, 14 Nov 2026. Third file. Built on `01-architecture.md` and `02-threat-model.md` only. |
| Purpose | Show, component by component, who holds [A] untrusted input, [B] sensitive data or systems, [C] state change or external communication, and what stands between them. |
| Fixed inputs (Taqui) | us-east-1. Python 3.12. Slack primary. Tool server on stdio until W8, separate-Lambda decision in W9. Evals: own USD 10/month budget outside the USD 20/month infra cap; CI evals on Haiku or Gemini, Sonnet only for the frozen final run. |
| Not used | Anything in `archive-v1/`. No ID or conclusion from the old set appears here. |

## 0. ID scheme

Reused verbatim, never redefined: from 01 `C##`, `H##`, `TB#`, `AI-##`, `TG-##`, `DD-#`, `L-##`, `F-##`, `INV-#`, `D-##`, `ACT-#`, `A-#`, `Q-A#`, `V-A#`, `R01` to `R31`; from 02 `T-##`, `M-##`, `AS-##`, `AG-#`, `ADV-#`, `SF-#`, `X-01` to `X-17`, `Q-T#`, `V-T#`, `R32` to `R60`, and its extensions `AI-17` to `AI-24`, `TB10`, `H25`, `H26`, `C29`.

| Prefix | Meaning | Defined in | Range |
|---|---|---|---|
| `S-#` | Session or chain: a path along which data crosses several components. The Rule of Two is stated per session, so chains are audited as well as components. | section 5 | S-1 to S-9 |
| `G-#` | Gate: the thing that stands between [A]+[B] and [C] | section 3.3 | G-H1 to G-H4 (human), G-D (deterministic), G-S (structural) |
| `P-##` | Rule-of-Two policy rule: a change or standing constraint that this audit needs. 01 reserved `P-##` for later files; neither 01 nor 02 defined it, so it starts here. | section 9 | P-01 to P-14 |
| `FF-##` | Future feature that would break the guarantee | section 10 | FF-01 to FF-20 |
| `X-##` | Contradiction with, or gap in, 01 or 02. Numbering continues 02's. | section 11 | X-18 to X-25 |
| `Q-R#`, `V-R#` | Open question, item to verify (R = this file) | section 13 | |
| `R61`+ | Sources added by this file | section 14 | R61 |

Claim tags. `[verified: R##]` means I read that source on 14 Nov 2026 (for this file: R40, R41, R61). `[verified in 01: R##]` or `[verified in 02: R##]` means the earlier file read it and I am relying on that, not on a second read. `[unverified]` means memory or estimate; each one that matters is repeated in section 13.4.

## 1. Verdict in ten lines

1. **01 as written fails.** Ten of 29 component rows hold or complete an ungated A+B+C: C05, C09, C10, C11, C16, C17, C20, C25, C28, C29. Four more are unproven (C06, C14, C19, C24).
2. **After the changes in section 9, every row passes.** Tier 1 needs 8.25 h: 5.75 h are mitigations 02 already listed, 2.5 h are new here. Tier 2 adds 2.75 h (0.5 h new). No row needs a new AWS service or breaks the USD 20 cap.
3. **Your goal sentence is the wrong target.** "No component holds all three without a human gate" cannot be met and should not be. C05, C16 and C19 hold all three by design, with no human in front of them, and that is correct because none of them contains a model. The claim to prove is: **no path that a model or an attacker string can steer connects [A] and [B] to [C] without a deterministic or human gate.**
4. **Human approval is not at TB9/TB10.** It enters at TB8 (H18), is enforced by C19, and releases TB9 (H20, H21). TB10 in 02 is the dev and eval plane and has no approval in it (X-18).
5. **No human approves any message.** Every Slack post and email goes out with nobody between the model and the channel. The approver is the reader, not a gate. The Slack path is protected only by deterministic rendering in C16, so C16 is the most important component in this audit, not C20.
6. **The button approves a fix, not the story.** The human decides on text the possibly hijacked model wrote. In dry-run the real authorisation is the paste into an admin shell, which no component sees.
7. **The LLM-plane role can forge an approval as 01 draws it.** H19 writes the decision onto the investigation record in C06 and C09 has write on that record (X-21). The model cannot reach it; code running as the C09 role can. Fix is 0.5 h (P-08).
8. **INV-2 is false as worded.** C09 has six outputs, not one (section 6). It must be reworded (P-01).
9. **C09 can never drop [A] or [B].** Evidence is both at once, and resource names are attacker-chosen identifiers the model has to see, even with M-01. So the whole runtime guarantee is "C09 has no [C]", and that is enforced outside C09: in C11, C16 and IAM.
10. **Passing this audit says little about your top threats.** The Rule of Two targets "the highest impact consequences of prompt injection" [verified: R40]. T-09, T-11, T-12 (hiding) and T-01 (forced benign verdict) pass straight through it. Do not let "Rule of Two compliant" appear in the README without that sentence next to it.

## 2. The rule, as published

### 2.1 Sources and wording

| Item | Wording | Source |
|---|---|---|
| The rule | "until robustness research allows us to reliably detect and refuse prompt injection, agents must satisfy no more than two of the following three properties within a session" ... "to avoid the highest impact consequences of prompt injection." | Meta, 31 Oct 2025 [verified: R40] |
| [A] | "An agent can process untrustworthy inputs" | [verified: R40] |
| [B] | "An agent can have access to sensitive systems or private data" | [verified: R40] |
| [C] | "An agent can change state or communicate externally" | [verified: R40] |
| When all three are needed | "the agent should not be permitted to operate autonomously" ... "and at a minimum requires supervision" ... "via human-in-the-loop approval or another reliable means of validation." A new session means "a fresh context window". | [verified: R40] |
| Origin | "Inspired by the similarly named policy developed for Chromium, as well as Simon Willison's" lethal trifecta. | [verified: R40] |
| Limits Meta states | "should not be viewed as sufficient for protecting against other threat vectors"; not for "lower consequence outcomes of prompt injection (e.g., misinformation in the agent's response)"; designs that satisfy it "can still be prone to failure" ... "(e.g., a user blindly confirming a warning interstitial)"; it is "a supplement — and not a substitute — for common security principles such as least-privilege." | [verified: R40] |
| Lethal trifecta | "Access to your private data", "Exposure to untrusted content", "The ability to externally communicate in a way that could be used to steal your data". | Willison, 16 Jun 2025 [verified: R41] |
| What counts as external communication | "If a tool can make an HTTP request—to an API, or to load an image, or even providing a link for a user to click—" ... "that tool can be used to pass stolen information back to an attacker." | [verified: R41] |
| On detectors | Vendors claim "95% of attacks" ... "but in web application security 95% is" ... "very much a failing grade." | [verified: R41] |
| Willison's objection to the rule | The diagram "marks the combination of untrustworthy inputs and the ability to change state as “safe”, but that's not right." "Even without access to private systems or sensitive data that pairing can still produce harmful results." | Willison, 2 Nov 2025 [verified: R61] |
| Meta's reply, as quoted by Willison | [B] means "access to any sensitive system"; an agent without [B] "can write state and communicate freely, but not with any systems that matter". Meta changed the diagram label from "safe" to "lower risk". | [verified: R61, second-hand quote of a Hacker News comment] |

How I read the pages: through a fetch tool that returned quotes in segments of at most 125 characters. The segments above are verbatim; ellipses mark the joins. Read the Meta post once in a browser before quoting it in a blog post (V-R10).

### 2.2 Four things the sources do not say, and what I decided

| Gap | My reading, used in this file | Why |
|---|---|---|
| Meta does not say whether a message to the agent's own user is [C]. Its only related line calls "misinformation in the agent's response" a lower-consequence outcome. | **A Slack post or email is [C].** It leaves AWS for a third-party service, Slack's servers fetch links in it [verified in 02: R56], other people or apps may read it, and Willison counts even "a link for a user to click". | The strict reading costs 0.5 h (P-04, P-05). The lenient reading would make T-21 invisible to this audit. |
| "Another reliable means of validation" is not defined. | **Deterministic code qualifies only if the [C] effect is a function of typed fields** (enum, validated ID, number), every attacker-derived string that leaves is escaped, capped, labelled and not clickable, and the destination comes from config. This is gate G-D. A prompt, a classifier, Bedrock Guardrails, an LLM judge, or schema validation alone do not qualify. | Matches 02's stance: a mitigation is "something deterministic code, IAM or a human does". This is my interpretation, not Meta's text (Q-R2). |
| The rule is about agents. It says nothing about deterministic components or passive stores. | **Every C## is audited anyway**, with a grade that says whether a model, deterministic code, or nothing interprets the untrusted input (section 3.1). | You asked for every component. It also catches the alert path, where attacker text reaches Slack with no model involved (X-03 in 02). |
| "Within a session" is not defined for a Lambda. | **One session = one investigation = one invocation of C09** (D-06). That is true only if M-28 is built: a warm container otherwise carries state across sessions (T-25). | Without M-28, a payload read in investigation 1 is in the context of investigation 2. |

### 2.3 What this audit does not cover

The Rule of Two is a test for AG-3 (destructive fix), AG-4 (exfiltration) and AG-6 (takeover). It is nearly silent on AG-1 (hide) and AG-2 (benign verdict), which hold six of 02's thirteen critical threats (T-09, T-01, T-02, T-11, T-12, T-08). Willison's objection applies to you directly: an [A]+[C] component with no sensitive data, such as the alert path, can still mislead the human. Those threats stay in 02 and file 10.

## 3. Method

### 3.1 Property grades

A bare yes or no hides the difference between "a model reads it" and "a parser reads it". Each cell in section 4 uses one of these.

| Property | Grade | Meaning |
|---|---|---|
| [A] | `A-m` | A model interprets attacker-controlled content inside this component. Assume it then does what the content says (02, A-T2). |
| | `A-d` | Only deterministic code handles attacker-controlled content. It cannot be instructed. The risk is a parser or rendering bug, or pass-through to somewhere that can be instructed (a model, Slack, a human). |
| | `A-p` | Stores or forwards attacker-controlled content without reading it. |
| | `-` | Receives TYPED data only (01's taint label), or nothing. |
| [B] | `B-data` | Can read private data: evidence in C03, live configuration (AS-06), reports and traces. |
| | `B-cred` | Holds a credential or secret for a sensitive system (AS-05). |
| | `B-auth` | Holds authority: can create an approval, spend budget, or change what runs (AS-09, AS-07). |
| | `-` | None. |
| [C] | `C-ext` | Sends something out of the account: Slack, email, a third-party SaaS, a request another party can observe. |
| | `C-state` | Changes state on monitored resources or on the pipeline's own infrastructure. |
| | `C-int` | Writes only pipeline data (C06, C07, C14). Counted as [C] when that write deterministically causes a `C-ext` or `C-state` downstream, and the row says which. |
| | `-` | None. |

Is the sandbox [B] at all? You could argue a throwaway account holds nothing sensitive and everything passes as [AC]. I reject that: the demo's claims are about a real account, the read tools see Lambda environment variables and the account inventory (AS-06), and the pipeline's own secrets are real. Treated as sensitive throughout (Q-R3).

### 3.2 Verdict rule

| Verdict | Condition |
|---|---|
| **PASS** | At most two of the three properties. |
| **PASS-G** | All three, with a named gate (section 3.3) between the untrusted input and every [C] effect. |
| **FAIL** | All three, and at least one [C] effect that attacker-controlled content can shape with no gate. |
| **UNPROVEN** | The earlier files do not say enough to tell. Treated as FAIL until the named rule is written down. |
| **n/a** | Not a component we build or configure the behaviour of. |

### 3.3 Gates

| ID | Gate | Enforced by | Covers | Does not cover |
|---|---|---|---|---|
| G-H1 | Approver clicks Approve on one proposal in Slack | C19 across TB8; releases TB9 | Section 7 | Section 7 |
| G-H2 | Approver pastes the dry-run command into their own shell | nobody; outside the system | The actual write in v1 | Anything. It has no allow-list and no re-check unless C20 built the command (M-20). |
| G-H3 | Taqui reviews and merges a PR; protected environment for apply | GitHub, C25 across TB0 | Code, prompts, Terraform, IAM | Dependencies not read line by line (T-30); fork PR text (AI-24). |
| G-H4 | Taqui exports and commits a scenario snapshot | nobody; a manual act at TB10 (H25) | Whether RAW evidence leaves the account for the repo | Nothing unless P-10 adds a scrubber and a review step. |
| G-D | Deterministic validation as defined in 2.2 | C05, C10, C11, C16, C19, C20 | The specific output it renders or checks | Meaning. It stops markup, links and out-of-vocabulary values. It cannot stop a misleading choice inside the vocabulary. |
| G-S | Structural removal of a property | IAM, resource policies, absence of a tool | The permission it removes | Anything the role still can do. |

## 4. The audit table

One row per component: all of C01 to C28 from 01, C29 from 02, and ACT-4 for honesty. "As written" means 01 alone. "After" means with the rules in the last column built.

| ID | Component | [A] | [B] | [C] | As written in 01 | Gate | After | Needs |
|---|---|---|---|---|---|---|---|---|
| C01 | `aws-control-plane` | attacker calls it | it is the sensitive system | it is where state changes | **n/a** | none | **n/a** | It is what [B] and [C] refer to. Not an actor of ours. |
| C02 | `trail` | `A-p` records | `B-data` passes evidence | `C-int` writes to C03, fixed destination | PASS | G-S | **PASS** | Content cannot change where it writes. Tamper is an API call (T-08), not injection. |
| C03 | `trail-bucket` | `A-p` | `B-data` all evidence | `-` emits TYPED notifications (H03) | PASS | G-S | **PASS** | M-16. This is where [A] and [B] become inseparable: every log record is both. |
| C04 | `ingest-rule` | `-` bucket and key only | `-` | `C-int` invokes C05 | PASS | none needed | **PASS** | |
| C05 | `gate` | `A-d` first parse of RAW (TB2) | `B-data` reads C03; `B-auth` admits spend | `C-int` writes `alerts/`, which C16 posts: `C-ext` | **FAIL**: actor ARN (AI-04, AI-17) reaches Slack unescaped (X-03) | G-D at C05 and C16 | **PASS-G** | M-22, M-23. Alert object carries typed fields plus RAW strings only in labelled fields. P-03. |
| C06 | `state-table` | `A-p` keys derived from actor ARN | `B-auth` approval records, budget counters | `-` | **UNPROVEN**: C09 has write on the record that carries `APPROVED` (X-21) | G-S | **PASS** | P-08 (Tier 2). Tier 1 has no approvals, so Tier 1 passes without it. |
| C07 | `work-queue` | `-` IDs, no free text (H08) | `-` | `C-int` starts C09, spends budget | PASS | none needed | **PASS** | Only C05 may send. A same-account admin can inject work items; accepted under D-04. |
| C08 | `dlq` | `-` | `-` | `C-int` H22 to C16, TYPED | PASS | none needed | **PASS** | |
| C09 | `agent-fn` (the unit of privilege for C10, C11, C12) | `A-m` | `B-data` evidence, live config; `B-auth` Bedrock spend | `C-int` `reports/`, which C16 posts: `C-ext`. Also tool arguments, traces, open egress (section 6). | **FAIL**: free text to Slack with unfurl on by default; cross-account tool arguments; C28 | G-S (role), G-D at C11 and C16 | **PASS** as [AB] | P-01, P-02, P-03, P-06; M-24, M-26, M-28; M-22, M-23 at C16. |
| C10 | `harness` | `A-m` builds the prompt, reads the completion | `B-data` | same as C09; also H24 to C28 | **FAIL**, same as C09 | G-D (schema, INV-3), then C16 | **PASS** as [AB] | Report schema: no free-text field except one `summary`, 600 characters (M-07). M-28. M-27. |
| C11 | `tool-server` | `A-d` model-chosen arguments (AI-21); RAW back from AWS | `B-cred` read credentials; `B-data` | `C-ext` a read on a foreign-account resource is seen by its owner (TB5, T-23) | **FAIL**: no own-account pin stated | G-D (argument checks), G-S (role) | **PASS-G** | M-26, M-24. It is the gate for S-3, so its checks run server side and the role backs them up (P-02). |
| C12 | `llm-adapter` | `A-d` prompt and completion pass through | `B-data` | `C-ext` to C13 only, fixed endpoint, inside AWS [verified in 01: R14] | PASS-G | G-D: destination from config | **PASS-G** | P-06: model ID and endpoint never come from evidence or model output. No provider-hosted tools. |
| C13 | `llm-endpoint` | `A-m` reads RAW | `B-data` sees evidence in the prompt | `-` returns text to C12 only | PASS as [AB] | G-S | **PASS** | P-06. If provider-hosted tools (web fetch, code execution) were ever enabled, the model would hold [C] itself (FF-13). |
| C14 | `report-store` | `A-p` tainted reports and traces | `B-data` | `C-int` an object under `alerts/`, `reports/`, `results/` is a Slack post (02, TB3) | **UNPROVEN**: prefix write control is in role descriptions, not in a bucket policy | G-S | **PASS** | P-03 at Tier 1: only C05 writes `alerts/`, only C09 `reports/` and `traces/`, only C20 `results/`. |
| C15 | `notify-rule` | `-` bucket and key | `-` | `C-int` invokes C16 | PASS | none needed | **PASS** | C16 parses the key strictly. |
| C16 | `notifier` | `A-d` report JSON (LLM) and alert JSON (RAW-derived) | `B-cred` Slack bot token; `B-data` reads C14 | `C-ext` Slack (H16), email (H17) | **FAIL**: validates a schema but escaping, unfurl flags, links and free-text limits are not stated (X-03, X-10) | **G-D. No human gate exists here.** | **PASS-G** | M-22, M-23, M-39, M-07 cap; P-04, P-05, P-06, P-07. Never contains a model (FF-12). |
| C17 | `slack-app` | `A-d` rendered messages; inbound clicks | `B-data` message history; workspace | `C-ext` fetches every link by default [verified in 02: R56]; notifies people; other apps can read | **FAIL**: defaults give a zero-click fetch (T-21) | G-D at C16 before it; G-S (scopes, membership) | **PASS-G** | M-23, M-39; P-05. Third-party system: you control what you send it and who is in the channel, nothing else. |
| C18 | `email-topic` | `-` H17 is TYPED, "No RAW strings" | `-` IDs, verdict enum, link | `C-ext` email | PASS | G-D at C16 | **PASS** | P-07 keeps it that way. |
| C19 | `approval-fn` | `A-d` unauthenticated internet input (AI-12, TB8) | `B-cred` signing secret; `B-auth` creates approvals | `C-int` writes the decision, invokes C20 | **UNPROVEN**: sound against outsiders (F-28); approval is bound to an ID, not to content (T-18), and is forgeable by the C09 role (X-21) | G-D: HMAC, 5-minute window, allow-list, conditional write | **PASS-G** | M-21, P-08. Reads only action ID, user ID, investigation ID, proposal ID and hash from the payload; never message text. |
| C20 | `remediator` | `A-d` proposal from C14 (LLM); live state (AI-08) | `B-data` live read; Tier 3: the only write role | Dry-run: `C-int` `results/`, posted by C16, then the human's shell. Tier 3: `C-state` (H21). | **FAIL**: "posts the exact command"; if any of it is model text the shell is an ungated write path (X-09) | G-H1, then G-D (allow-list, re-check, template); G-H2 in dry-run | **PASS-G** | M-18, M-19, M-20, M-21, P-08. Tier 3 also P-09. |
| C21 | `secrets` | `-` | `B-cred` | `-` | PASS | G-S | **PASS** | P-02: the C09 role cannot read these parameters. Set values out of band so they are not in C27 (V-R8). |
| C22 | `observability` | `A-p` logs hold RAW and LLM text (H24) | `B-data` | `C-ext` alarms to C18, static text, metric-driven | PASS | G-D: alarm text is config | **PASS** | M-27. No log subscription to a third party (FF-15). |
| C23 | `canary` | `-` | `-` | `C-int` one fixed no-op call | PASS | none needed | **PASS** | |
| C24 | `replay-store` | `A-p` RAW snapshots, W7 payloads (AI-23) | `B-data` real account ID, key IDs, principal names, your source IP | `C-ext` if snapshots are committed to a public repo (H25) | **UNPROVEN**: publication is not addressed | G-H4 plus G-D scrubber | **PASS-G** | P-10. |
| C25 | `ci` | `A-m` in eval jobs (H26); `A-d` PR titles, fork code (AI-24) | `B-cred` OIDC plan, apply and eval roles; publish token | `C-state` apply; `C-ext` open egress, PyPI | **FAIL**: job separation is not specified, so one job could hold all three | G-H3, G-S (one role per job) | **PASS-G** | M-32, M-31, M-35; P-12. |
| C26 | `image-repo` | `-` built by CI | `-` code, no secrets | `C-int` what Lambda runs | PASS | G-S | **PASS** | Push by the CI role only; Lambda pinned to a digest (M-31). |
| C27 | `tf-state` | `-` | `B-cred` state can hold secret values | `-` | PASS | G-S | **PASS** | Read by plan and apply roles only. |
| C28 | `trace-export` | `A-p` RAW and LLM text (AI-16) | `B-data` whatever the tools returned | `C-ext` it is a third party; its UI may render links or images [unverified] | **FAIL**: H24 carries [A]+[B] content out with no gate | G-D: metadata only | **PASS** as [C] only | M-27: off by default; if on, tool names, counts and durations only. 0 h if left off. |
| C29 | `dev-env` (02) | `A-m` local runs on hostile text; W7 corpus; any coding assistant opened in the repo | `B-cred` admin AWS credentials, API keys, SSH keys, browser sessions | `C-state` shell, `terraform apply`, git push; `C-ext` open internet | **FAIL**: the only place where a model holds all three directly (T-32) | G-S: sandbox with no host credentials | **PASS** as [AC] | M-33, P-11. This mirrors Meta's own [AC] example: "Running the browser in a restrictive sandbox without preloaded session data" [verified: R40]. |
| ACT-4 | approver | reads attacker-shaped text (AI-13) | admin credentials | shell, console | a human; the rule does not apply | G-D on everything shown to them | residual T-20 | The rule protects the agent. Nothing protects you from a persuasive report except M-03, M-07 and M-22. |

**Count as written in 01:** 10 FAIL (C05, C09, C10, C11, C16, C17, C20, C25, C28, C29), 4 UNPROVEN (C06, C14, C19, C24), 14 PASS, 1 n/a. **Count after:** 0 FAIL, 0 UNPROVEN. Nine rows hold all three behind a named gate (C05, C11, C12, C16, C17, C19, C20, C24, C25); in none of them does a model sit in the same privilege unit as an ungated [C].

Where 02 already had the fix: if every mitigation in 02 is built as written, no row has an attacker-reachable trifecta. What 02 leaves open are the six rules that are new here: P-04, P-05 (C16), P-08 (C06, C19, C20), P-10 (C24), P-11 (C29), P-12 (C25).

## 5. Sessions and chains

A table of components can pass while the system fails, because C09 holding [AB] and C16 holding [C] are joined by an S3 object. These are the paths that matter.

| ID | Path | [A] enters | [B] reachable | [C] at the end | Human in the path? | Gate | Verdict after section 9 |
|---|---|---|---|---|---|---|---|
| S-1 | Alert, no model: H02, C05, H07, C14, C15, C16, H16, C17 | RAW log fields | typed alert fields; low | Slack post | **No** | G-D: M-22, M-23 | PASS-G. Residual: the attacker learns nothing, but can still add noise (T-11). |
| S-2 | **Investigation to report to Slack**: C07, C09 (C10, C11, C12, C13), H14, C14, C15, C16, H16, H17 | RAW in tool results (AI-01 to AI-08, AI-17 to AI-20) | evidence, live config (AS-06) | Slack post, email | **No** | G-D twice: C10 schema and INV-3, then C16 renderer | PASS-G. **This is the lethal trifecta path.** It holds only while C16's output is a closed function of typed fields plus one defanged, capped, owner-only summary. |
| S-3 | Tool arguments: C13, C10, H10, C11, H11, H12 | model output (AI-21) | read credentials | a request a foreign account owner can log | No | G-D at C11 (M-26), G-S (role) | PASS-G. Residual: the model can still choose which own-account resource to read; an in-account attacker who can read the trail sees those choices. A few bits per call. Accepted. |
| S-4 | Proposal to dry-run: S-2, then H18, C19, H19, H20, C20, `results/`, C16, Slack, the human's shell | model output (AI-11) | the human's admin shell | a pasted command | **Yes: G-H1 then G-H2** | G-D at C19 and C20 (M-18 to M-21, P-08) | PASS-G. |
| S-5 | Tier 3 execution: S-4 with H21 instead of the shell | same | C20's write role | one write API call | **Yes: G-H1** | same, plus P-09 | PASS-G only with P-09. Not built in v1 (Q-A5). |
| S-6 | Traces out: C10, H24, C28 | RAW, LLM | everything the tools returned | third-party SaaS | No | G-D: metadata only (M-27) | PASS. |
| S-7 | Evidence to dev and eval: C03, C14, H25, C24, H26, C25 or C29 (TB10) | RAW, payload corpus | laptop and CI credentials | repo, internet, shell | G-H4 on export only | G-S (M-33, P-11, P-12), G-D (P-10) | PASS-G. |
| S-8 | Repo to account: H23 across TB0 | AI-15, AI-24 | CI roles | apply, publish | **Yes: G-H3** | M-32, M-31 | PASS-G. |
| S-9 | Human loop: C17, ACT-4, console | AI-13 | admin | anything | the human is the actuator | G-D on what is shown | Outside the rule. Residual T-20 (score 6 after 02's mitigations). |

S-2 is the one to be able to explain in an interview: C09 reads hostile text and private data, and the only thing that stops it talking to the outside is that it does not hold the token and what it hands to the component that does is too narrow to carry a message.

## 6. Lethal trifecta check

### 6.1 The outputs of C09

INV-2 says the LLM plane has "exactly one output: JSON objects in C14". 02 found a second (X-10). There are six.

| # | Output | Reaches | Model can shape it? | Closed by |
|---|---|---|---|---|
| 1 | `reports/<id>.json` | C16, then Slack and email | Yes, within the schema | C10 validation; C16 renderer (M-22, M-23, P-04, P-05) |
| 2 | Tool-call arguments | C11, then AWS APIs; logged in the account's trail; logged by a foreign owner if cross-account | Yes | M-26 own-account pin; M-24; P-02 |
| 3 | The prompt | C13 | Indirectly | Fixed endpoint inside AWS (P-06). Not an attacker-readable channel. |
| 4 | `traces/<id>/<step>.json`, CloudWatch Logs, optional C28 | C14, C22, C28 | Yes | `traces/` does not trigger C15. M-27 for C28. |
| 5 | Writes to C06 | investigation state, budget settlement | No tool does it; the role can | P-02 key restriction; P-08 |
| 6 | Network egress from the Lambda (A-8: no VPC) | the internet | No tool can make a request, so not by the model. Code running in C09 can. | Nothing. See X-24. |

Output 6 deserves a number. The backstop would be a VPC with no NAT and interface endpoints for each AWS service C09 calls. At about USD 7.30 per endpoint per month [unverified] and at least five services, that is roughly USD 36 a month against a USD 20 cap. So the absence of [C] in C09 rests on code and IAM, not on the network. Say that in the README. It is the honest limit of this design at this budget.

### 6.2 Slack as an exfiltration channel

Slack is where [A] and [B] meet the outside. The bot token sits in C16, the content comes from C05 and C09, and Slack itself acts on what it receives.

| # | Mechanism | Needs a click? | Who receives the data | As written in 01 | Closed by |
|---|---|---|---|---|---|
| 1 | Link unfurl: Slack's servers fetch every URL in a message by default [verified in 02: R56] | No | Whoever owns the URL | Open | M-23 (`unfurl_links`, `unfurl_media` false). |
| 2 | A clickable link with data in the query string. Willison counts this [verified: R41]. | Yes | Whoever owns the URL | Open | M-22 (no model-supplied URL), M-23 (links only to allow-listed hosts built by C16), **P-04** for URL-shaped text inside the summary and inside RAW strings. |
| 3 | Image blocks or link buttons with a model-chosen URL | No for images | Whoever owns the URL | Not stated | M-22: the template has no image block and no `url` button. |
| 4 | Slack markup injected through a RAW string, such as an IAM path in the actor ARN (AI-17): `<url\|label>`, `<!channel>` | Link: yes. Mention: no. | Link owner; everyone the mention notifies | Open, and on the **alert path with no model** (X-03) | M-22 escaping of `&`, `<`, `>` [verified in 02: R55]; M-06. |
| 5 | Other people in the channel | No | Them | Assumed away (A-2) | M-39; **P-05**: free text only when the audience is the owner alone. |
| 6 | Other apps in the workspace with read scopes, including any assistant feature that summarises channels | No | That app, and through it whatever it can reach. A second model reading attacker text next to workspace data is a new trifecta. | Not addressed | M-39; FF-06; V-R6. |
| 7 | Slack's own copies: retention, search, mobile push previews, email notifications of messages | No | Slack, your mail provider, your lock screen | Accepted | M-24 keeps secrets out of the report in the first place. Accept the rest. |
| 8 | The human forwards or screenshots a report | Yes | Whoever they send it to | Outside the system | P-10 for anything published. |

Result: with rows 1 to 6 closed, what the model can put in front of the outside world through Slack is a set of enums, validated IDs, numbers, and up to 600 characters of plain, defanged text shown to one person who already owns the data. That is not an exfiltration channel in Willison's sense. It is still a persuasion channel (T-20).

**The summary field is the one real choice.** 02's M-22 is called a closed-vocabulary renderer, and 02's M-07 lets 600 characters of model prose through it (X-22). Both cannot be fully true.

| Option | Guarantee | Cost |
|---|---|---|
| Typed only: no summary in Slack; it stays in C14 for you to open | S-2 carries no free text at all. Simplest thing to defend. | 0 h, and it removes P-04 and P-05 from W9 (0.5 h back). The Slack message is a card of codes. Less impressive demo. |
| Owner-only summary: 600 characters, plain text, defanged, labelled unverified, only if the audience flag says owner-only | Free text reaches one reader who already holds the data. | 0.5 h (P-04, P-05) plus the 0.25 h cap. Breaks the day a second person joins the channel unless the flag is flipped. |
| Summary for a shared channel | None. A+B+C with no gate. | Would need a hold-for-release step by the owner: about 2 h, and every report waits for a human. |

My pick: ship W9 typed-only, add the owner-only summary in the W12 buffer if the demo needs it (Q-R1).

### 6.3 Email as an exfiltration channel

| Question | Answer |
|---|---|
| Can attacker text reach the email? | Not as designed. H17 is "IDs, verdict enum, link. No RAW strings." The verdict enum is model-chosen but it is an enum. |
| Can the attacker choose the recipient? | Not through content. The recipient is the SNS subscription. Anyone holding `sns:Subscribe` on the topic can add an address and receive every typed alert, which tells them when they have been detected. Restrict it in the topic policy (P-07). |
| Is there a link? | Yes, one, built by C16 from typed IDs (M-23). Mail scanners may open it [unverified, as in 01 D-10]. It must not be an action link. |
| What breaks it? | Adding the summary or the actor ARN to the email "for convenience". Moving to SES with HTML (FF-08): remote images load on open in many clients, which is the unfurl problem again. Approval links in email (already rejected in D-10). |
| Side issue | SNS email carries an unsubscribe link. If a scanner or a forwarded copy triggers it, the fallback channel dies silently [unverified: V-R4]. Not a Rule of Two matter; 0.1 h to check. |

Inbound: C16 and C19 never read Slack message text, thread replies or email (02, section 6.4). That keeps Slack and email from becoming a new [A]. See FF-07.

### 6.4 Trifecta verdict

| Trifecta leg | Where it is | Can it be removed from C09? |
|---|---|---|
| Untrusted content | Every tool result | No. Even with M-01, role, bucket and function names are attacker-chosen identifiers of up to 64 characters that the model must see. |
| Private data | Same tool results | No. The evidence is the private data. M-24 shrinks it; it cannot remove it. |
| External communication | Not in C09. In C16, C17, C18, and potentially C11, C28. | Yes, and this is the only leg the design removes. |

So the design is an [AB] agent whose [C] is held by deterministic components. That is one of the three configurations Meta lists, and its email-bot example for [AB] reads: "the agent can only send new emails to trusted recipients or once a human has validated the contents of the draft message" [verified: R40]. Your equivalent is: one trusted recipient, fixed in config, and content that deterministic code has reduced. No human validates the content.

## 7. Where human approval sits

### 7.1 Location

| Step | Hop | Boundary | Component | What happens |
|---|---|---|---|---|
| 1 | H16 | TB7 | C16 to C17 | A report with a proposal is posted with Approve and Reject buttons. No human has seen it before it is posted. Reports with `status: PARTIAL` never carry buttons (F-24). |
| 2 | H18 | **TB8** | ACT-4, C17, C19 | The approver clicks. Slack POSTs to the Function URL. C19 verifies the signature and the 5-minute window [verified in 01: R24], the allow-list, and L-14 (24 h). |
| 3 | H19 | none | C19 to C06 | Conditional write `AWAITING_APPROVAL` to `APPROVED` or `REJECTED`. |
| 4 | H20 | **TB9** | C19 to C20 | C20 is invoked with IDs only. |
| 5 | H21 | **TB9** | C20 to C01 | Tier 3 only: one allow-listed write. In v1, C20 posts a command instead and the human runs it. |

**The gate is the TB8 to TB9 segment, enforced at C19.** Your prompt says TB9/TB10. TB10 is 02's boundary between runtime evidence and the dev and eval plane; nothing is approved there. The only human act at TB10 is the snapshot export (G-H4), which is not an approval of anything the agent does (X-18).

### 7.2 What an approval covers

| Covered by G-H1 | Not covered |
|---|---|
| One proposal: one action type from the allow-list, one resource ID, enum parameters (M-18). | **Any message.** Alerts, reports, digests, `FAILED`, `TRIAGE OFF`, and the dry-run result are all posted with no human in front of them. |
| One investigation, for 24 h (L-14), by a Slack user on the allow-list. | **The truth of the report.** The human approves on the model's account of what happened. A hijacked model writes both the story and the fix (T-16, T-20). |
| After M-21: the exact proposal bytes, by hash. Before M-21: only an ID, so the object can change after it was read (T-18). | Read tool calls. None is ever approved. |
| | Spending. Admission to an investigation is automatic (L-01 to L-05). |
| | Which investigations get buttons. The model decides whether a proposal exists. |
| | The live state at execution time. C20 re-checks after the click (F-30); the human never saw that check when they clicked (X-23). |
| | What the human does next in the console or a shell (G-H2). |
| | A stolen Slack session (T-19), or the C09 role writing `APPROVED` itself (X-21, before P-08). |
| | Snapshot export (G-H4) and deploys (G-H3). Different gates, different people-moments. |

### 7.3 Approval of a fix versus approval of a message

| | Fix | Message |
|---|---|---|
| Is there a human gate? | Yes: G-H1, then G-H2 in dry-run. | **No.** |
| Could there be one? | It exists. | Only as "hold for release": post a typed card, and the owner clicks to reveal the summary to the channel. With a one-person channel the previewer and the audience are the same person, so it buys nothing. With a shared channel it costs about 2 h and delays every report by a human. |
| What protects it instead? | Typed proposals, allow-list, re-check. | G-D at C16. |
| Failure if the protection is weak | A harmful change, once approved. | Data out of the account, with no click (unfurl) or one click (link). |

In dry-run, be clear about which act is the approval. The button means "show me the command". The paste is the authorisation, and it happens with your admin credentials outside every control. That is why M-20 matters more than M-21 in v1: the command must be built by C20 from a template and typed fields, with the live precondition and the inverse command shown beside it.

Meta names the weakness of any human gate: "a user blindly confirming a warning interstitial" [verified: R40]. At L-04 you will see at most 12 approval prompts a day. That is low enough to read each one. It stops being true if proposals are attached to every report by default, so keep them rare.

## 8. D-13 ruling: does this audit require a separate tool Lambda?

01's rule for W9: choose option (c), a separate Lambda, "only if file 03 or the W7 results show a case where a model-directed call got past the server-side limits."

**This file shows no such case. Stay on (a): stdio, one role, 0 h.** Reason: a model-directed call reaches AWS only through C11's code whichever process holds the credentials. Splitting the role does not change A, B or C for the session. What a split buys is defence against code execution inside C10 (a compromised dependency, T-30), which is real but is not a Rule of Two finding. The condition attached: because TB4 is not an IAM boundary, the C09 role itself must be the backstop for C11's checks (P-02). If W7 gets a call past M-24 or M-26, revisit; option (b), a second assumed role, is 2 h.

## 9. Minimal changes that make it pass

### 9.1 Policy rules

| ID | Rule | Component | Closes | Hours | New here? | Week |
|---|---|---|---|---|---|---|
| P-01 | **Reword INV-2**: "No model output and no attacker string reaches a state-changing API or leaves the account, except as typed fields validated by deterministic code and rendered by C16. C09 holds no credential that can write to monitored resources, read pipeline secrets, or send to Slack, SNS, SQS or another function." | 01 text | X-19 | 0 | doc | next edit of 01 |
| P-02 | **C09 role deny-list**, for file 06: no write on any monitored resource; no `ssm:GetParameter` on C21; no `sns:Publish`, `sqs:SendMessage`, `lambda:InvokeFunction`; `s3:PutObject` only under `reports/` and `traces/`; DynamoDB limited to its own investigation items by key condition [unverified: V-R2]; Bedrock invoke on the two model and profile ARNs only (M-30). | C09 role | S-2, S-3, X-21 | 0 (file 06 writes it anyway) | yes | file 06, W9 |
| P-03 | **Prefix write control in the C14 bucket policy at Tier 1**: only C05 writes `alerts/`, only C09 `reports/` and `traces/`, only C20 `results/`. This is the bucket-policy half of M-21, pulled forward from Tier 2 because `reports/` write is Slack-posting authority from day one. | C14 | C14 row | 0.25 | moved | W9 |
| P-04 | **No link from untrusted text.** Any model-written or RAW string shown in Slack is rendered so it cannot become a link: scheme removed, dots in host-like tokens written `[.]`, in a `plain_text` object. Applies to the summary and to labelled RAW fields. | C16 | 6.2 row 2 | 0.25 | yes | W9, or with the summary |
| P-05 | **Audience flag.** Deploy-time setting `audience = owner_only` or `shared`. The summary and any RAW string are rendered only when `owner_only`. Default `shared`, which means typed-only. A config flag, not a membership check, because M-39 gives the bot no read scope. | C16 | 6.2 rows 5, 6; X-22 | 0.25 | yes | W9, or with the summary |
| P-06 | **Fixed destinations.** Slack channel ID, SNS topic ARN, model ID and endpoint come from config, never from a report, an alert or model output. The tool list sent to the model is a constant (hash test in M-31). No provider-hosted tools are ever enabled in a request. | C12, C16 | C12, C13, C16 rows | 0 | yes | W3, W9 |
| P-07 | **Email stays typed.** H17 never carries the summary, an ARN or any RAW string. Topic policy: publish by C16, C22 alarms and Budgets only; subscribe by nobody after setup. | C16, C18 | 6.3 | 0.25 | yes | W9 |
| P-08 | **Approval is its own record.** Item `appr#<investigation>#<proposal hash>` in C06, writable by the C19 role only. C20 acts only after reading that item and matching the hash of the object it read from C14. The investigation's state field is not evidence of approval. | C06, C19, C20 | X-21, T-18 | 0.5 | yes | Tier 2 |
| P-09 | **Tier 3 is two steps.** Approve produces the dry-run with the live precondition. A second, separate confirm executes, valid for 10 minutes and bound to the same hash. | C19, C20 | X-23 | 0.5 | yes | Tier 3 only |
| P-10 | **Scrub before export.** H25 runs a deterministic scrubber (account ID, access key IDs, principal names, source IPs replaced by stable tokens) and nothing reaches the public repo without it and one read by you. Raw snapshots stay local or in a private bucket. | C24, H25 | C24 row | 1.0 | yes | W5 |
| P-11 | **The dev plane includes your coding assistants.** Any AI coding tool opened in this repo is C29: it reads the W7 payload corpus and sits in a shell. Run it with no AWS credentials in the environment, or only the M-33 read-only profile. Store the payload corpus in a form that is inert at rest (encoded, decoded only by the eval runner). | C29 | T-32 | 0.25 | yes | W3, W7 |
| P-12 | **One job, at most two properties.** Eval job: eval role only (Bedrock invoke, read C24), read-only repo token, no other secrets, no publish step, harness with replay tools only. Apply and publish jobs: no model, no untrusted input, protected environment. Fork PRs: no job with a role (M-32). | C25 | C25 row | 0.25 | yes | W6 |
| P-13 | **A session is one investigation.** No memory, cache or store that a later investigation reads (M-28). | C09 | 2.2 | 0 (M-28) | no | W3 |
| P-14 | **Change control.** Any new tool, report field, output channel, recipient, model-plane permission or second model re-runs section 4 before it merges. Section 10 is the checklist. | repo | section 10 | 0 | yes | standing |

### 9.2 What 02 already listed and this audit depends on

| Mitigation | Why this audit needs it | Hours (02) |
|---|---|---|
| M-22 | The gate on S-1 and S-2. | 1.0 |
| M-23 | Closes the zero-click channel. | 0.25 |
| M-24 | Shrinks [B] at the source; without it the summary can carry a secret to Slack's servers. | 1.0 |
| M-26 | The gate on S-3. | 0.5 |
| M-28 | Makes "session" mean one investigation. | 0.5 |
| M-32 | Keeps C25 from being one job with everything. | 1.0 |
| M-33 | The only thing between C29 and a direct trifecta. | 1.0 |
| M-39 | The audience assumption behind P-05. | 0.25 |
| M-07, cap only | One `summary` field, 600 characters. The claim codes are W8 work and not needed for this audit. | 0.25 of 1.5 |
| **Tier 1 subtotal** | | **5.75** |
| M-18, M-19, M-20, rest of M-21 | S-4. Only if Tier 2 is built. | 2.25 |
| M-27 | Only if C28 is turned on. Leave it off. | 0 |

### 9.3 Hours

| Set | From 02 | New here | Total |
|---|---|---|---|
| Tier 1 pass | 5.75 | 2.5 (P-03, P-04, P-05, P-07, P-10, P-11, P-12) | **8.25** |
| Tier 2 pass | 2.25 | 0.5 (P-08) | **2.75** |
| Tier 3 pass | 0 | 0.5 (P-09) | 0.5, plus 01's 3 h to build execution |

By week, Tier 1: W3 1.75 h (M-28, M-33, P-11). W4 1.5 h (M-24, M-26). W5 1.0 h (P-10). W6 1.25 h (M-32, P-12). W9 2.75 h (M-22, M-23, M-39, summary cap, P-03, P-04, P-05, P-07).

Scope flags:

- **New work against 02 is 2.5 h for Tier 1**, about 2% of the 126 h project. Small, but W9 is where 1.0 h of it lands and W9 is already over.
- **02's six-hour minimum (5.75 h) does not pass this audit.** It omits M-26, M-28, M-32, M-39 and the summary cap (2.5 h). The union of 02's minimum and this audit's Tier 1 set is 10.75 h.
- **02 moved M-39 to the W12 buffer.** This audit needs it at the first Slack post in W9 (0.25 h). X-25.
- **W9 arithmetic.** 01: 12 h. 02's keep-list: 3.75 h. This file adds M-39, the summary cap and four P rules: 1.5 h. Total 17.25 h against 10.5 available. Shipping W9 typed-only (section 6.2) drops P-04, P-05 and the cap, so the addition is 0.75 h and W9 is 16.5 h. It still does not fit; the cut has to come from 01's Tier 1 (threshold triggers first, as 01 says) or from moving C19 and C20 out entirely.

## 10. Future features that would break the guarantee

Each row is something a reasonable person would propose in a retro. "Adds" is the property it gives to a component that today lacks it.

| ID | Feature | Adds | Result | Least bad way to do it |
|---|---|---|---|---|
| FF-01 | C20 executes (Tier 3, in 01) | real `C-state` at the end of S-4 | PASS-G only with M-18 to M-21, P-08, P-09 and an action list enforced in C20's IAM role, not just in code. | Do not build in the 12 weeks (Q-A5). |
| FF-02 | Auto-remediation with no click, "for safe actions" | removes G-H1 | **A+B+C, ungated.** An attacker who can make the agent deactivate a key can lock out the real admin. | Never, while a model picks the target. |
| FF-03 | Markdown, links or images in reports; "make the Slack message nicer" | `C-ext` for model text | Breaks S-2. | Typed fields only; any link built by C16 (M-23). |
| FF-04 | Turning unfurls back on, or link buttons with a model URL | zero-click `C-ext` | Breaks S-2 with no user action. | No. |
| FF-05 | A second person in the channel, a shared or public channel, cross-posting | a wider audience for [B] | The owner-only summary becomes exfiltration to colleagues. | Flip P-05 to `shared`: typed only. |
| FF-06 | Another Slack app or assistant feature that reads the channel | a second model with [A] from our messages and [B] from the workspace | A trifecta you do not control. | Keep the workspace bare (M-39). |
| FF-07 | Conversational follow-up: the user asks the bot questions in the thread | Slack text becomes [A] into C09; C09's answers become free-text `C-ext` | Breaks S-2 and 02's "never read Slack text" rule. | A separate session with no tools ([A] only), answering from the stored typed report. About 4 h. |
| FF-08 | HTML email through SES; summary in email; approval links in email | `C-ext` with remote content | Unfurl problem again, through mail clients. | Plain text, typed (P-07). |
| FF-09 | Web fetch, URL lookup, threat-intel or WHOIS enrichment as a model tool | direct `C-ext` in C09 with model-chosen arguments | **A+B+C in one process.** The most likely way this design gets broken, because IP enrichment is the first thing people ask for. | Enrichment in C05 or C11 on a typed value extracted by code (an IP from `sourceIPAddress`), fixed endpoint, result returned as an enum. About 2 h. |
| FF-10 | Code execution, a shell tool, or model-written SQL (Athena, CloudTrail Lake) | `C-state` and `C-ext` in C09; Athena can write results to S3 [unverified] | A+B+C. | Parameterised queries with typed slots only. |
| FF-11 | Tools that read contents: S3 objects, secret or parameter values, decrypted data, environment variables | a much larger [B] | Still [AB], but the cost of any leak in S-2 jumps. | Field-level allow-list (M-24) stays. |
| FF-12 | A model inside C16, or any second model that sees both RAW text and a credential (summariser, runtime judge, 02's "quarantine extractor") | `A-m` in the component that holds the Slack token | **A+B+C in one process.** | Never in C16. A second model gets its own function with [A] only and typed output. |
| FF-13 | Provider-hosted tools, a third-party or remote MCP server, the agent SDK's built-in tools in the C09 image | [C] the harness never sees; tool descriptions become [A] | Bypasses C11. | P-06. M-31 keeps the SDK out of the image. |
| FF-14 | Memory across investigations: case history, a vector store, a learned "known benign" list | persistent [A]; the model writes its own future input | An attacker teaches the agent to ignore them. Breaks P-13. | Allow-lists are code reviewed by a human (G-H3), never learned. |
| FF-15 | Trace content to LangSmith; Bedrock invocation logging; log forwarding to a third-party SIEM | `C-ext` carrying [A]+[B] | S-6 fails. | Metadata only (M-27). |
| FF-16 | Tickets, webhooks, PagerDuty, or the agent opening GitHub issues or PRs | new `C-ext`; a public issue is public exfiltration; a PR is [C] into TB0 | Breaks S-2; reaches S-8. | Typed payload from C16 only; no model text; never to a public tracker. |
| FF-17 | Multi-account or organisation trail (D-04 flips) | [B] grows to every account; cross-account reads become legitimate | M-26's own-account pin no longer works. | An explicit account allow-list in C11 and in the role. 4 to 6 h in 01, plus this. |
| FF-18 | Sub-agents or multi-agent hand-off | free text between sessions | A privileged agent that reads an unprivileged agent's prose is in the same session by taint. | Typed hand-off only. |
| FF-19 | A public demo endpoint where visitors submit logs, or publishing real reports | [A] from the internet on your budget; reports published by hand | Cost and disclosure. | Replay back-end only, with scrubbed scenarios (P-10). |
| FF-20 | "We added a detector, so the model may see RAW text and write freely" | removes G-D on the strength of a classifier | The rule exists "until robustness research allows us to reliably detect and refuse prompt injection" [verified: R40]. A detector is not that. Bedrock's prompt-attack filter does not even evaluate tool results [verified in 02: R54]. | Detectors are measured (W7, W8), never used to relax a gate. |

The three to watch are FF-09, FF-03 and FF-12, because each will look like a small product improvement in a pull request.

## 11. Contradictions with 01 and 02

| ID | Where | Problem | Fix |
|---|---|---|---|
| X-18 | Your prompt vs 01 section 6, 02 section 5 | Prompt says human approval sits at "TB9/TB10". In 01 the click crosses TB8 (H18), C19 enforces it, and it releases TB9 (H20, H21). 02's TB10 is runtime evidence to the dev and eval plane and contains no approval. | Used TB8 and TB9. If you meant "the boundary into the write plane", that is TB9 alone. |
| X-19 | 01 INV-2 | "Exactly one output". There are six (section 6.1). 02's X-10 found two of them. | P-01. |
| X-20 | 01 section 14 | "C09 vs C16 vs C20 as the three property holders". Wrong picture: C05, C16 and C19 each hold all three on their own, deterministically; [A] and [B] cannot be split because evidence is both; and the only model that holds all three directly is in C29, which 01 does not draw. | Use section 4 and section 5 of this file as the reference. |
| X-21 | 01 H19, C09 "narrow C06", INV-6 | The decision is written onto the investigation record, and C09 writes that record. INV-6 says remediation runs "in a component the LLM cannot invoke"; true of the model, not of the C09 role. | P-08, P-02. |
| X-22 | 02 M-22 vs M-07 | "Closed-vocabulary renderer" and a 600-character free-text summary. | P-05 decides when the summary may appear; section 6.2 gives the options. |
| X-23 | 01 C20, F-30 | The live re-check happens after the click, so the human never sees it when approving. Harmless in dry-run, where C20 shows it before the paste. Wrong order for Tier 3. | P-09. |
| X-24 | 01 A-8 | "Open egress from C09 is tolerated because no tool can make an HTTP request." True of the model. There is no network backstop for code running in C09, and adding one costs about USD 36 a month [unverified]. | Accept and document. Not fixable inside the USD 20 cap. |
| X-25 | 02 section 12 | Moves M-39 to the W12 buffer, and its 5.75 h minimum omits M-26, M-28, M-32, M-39. This audit needs all four before the first post or the first CI eval. | Section 9.3. |

No other conflict found. 02's X-03, X-09 and X-10 are confirmed by this audit and are the root of the C05, C20 and C09 failures.

## 12. What later files inherit

| File | Takes from here |
|---|---|
| 04 harness | Report schema with no free text except `summary` (600 characters); P-06 constant tool list; P-13; C10 is a G-D gate, so its validation is specified as predicates on typed fields. |
| 05 tools and report | C11 is the gate for S-3: M-24 and M-26 are server-side requirements, not suggestions. Each tool states which [B] fields it can return. No tool takes a URL, a hostname or free text (FF-09, FF-10). |
| 06 IAM | P-02 deny-list for C09; P-03 bucket policy; P-07 topic policy; P-08 key separation in C06; one role per CI job (P-12). |
| 07 scenarios | P-10 scrubber before any snapshot is committed; P-11 inert payload storage. |
| 08 evals | P-12; eval jobs are [A] plus an invoke-only role and nothing else. |
| 09 red team | Attack the gates, not the model: C16 rendering (V-R1), C11 argument checks, the approval record. A W7 result that gets one URL or one out-of-account call through is a FAIL for this file. |
| 10 defences | G-D is the control. Guardrails and classifiers are measured, not relied on (FF-20). |

## 13. Closing sections

### 13.1 Assumptions

| ID | Assumption | If wrong |
|---|---|---|
| A-R1 | 01 and 02 are built as written, including the C05, C09, C16, C19 split (02's A-T1). | Merging C16 into C09 puts the Slack token in the model's process: A+B+C, FAIL, no fix short of splitting again. |
| A-R2 | A model that has read one RAW string does whatever it says (02's A-T2). | If W7 shows low success, nothing here relaxes. The gates are cheap and the rule is explicit that detection is not the basis. |
| A-R3 | You are the only member of the Slack channel and no other app reads it (01's A-2). | P-05 must be `shared`; summary off. |
| A-R4 | The sandbox account is treated as sensitive. | If you truly do not care what is in it, most rows pass as [AC] and this file is over-built by about 3 h. |
| A-R5 | No tool in v1 takes a URL, runs code, or reads a store that outlives the investigation (02's A-T5). | Re-run section 4 for C09 and C11. |
| A-R6 | Deterministic rendering can be made correct for Slack. | It is the single point of failure for S-1 and S-2. V-R1 tests it. |
| A-R7 | Scenario snapshots from real detonations will end up in a public repo. | If they stay private, P-10 drops to a note and 1 h comes back. |
| A-R8 | Hours are for someone at "infra 1", plus or minus 40%, as in 01 and 02. | Scale section 9.3. |

### 13.2 Open questions (yours to decide)

| ID | Question | My default |
|---|---|---|
| Q-R1 | Summary in Slack: typed-only, owner-only summary, or neither until W12? | Typed-only in W9. Owner-only summary in the W12 buffer if the demo needs prose. |
| Q-R2 | Accept deterministic rendering (G-D) as the "reliable means of validation" on the message path, given that no human gate is possible there? | Yes. Say so in the README in those words. |
| Q-R3 | Treat the sandbox as sensitive ([B] present)? | Yes. |
| Q-R4 | Reword the goal to "no model-steerable or attacker-steerable path joins [A] and [B] to [C] without a gate"? | Yes. The original wording is not achievable and would be picked apart by a reviewer. |
| Q-R5 | D-13: stay on stdio with one role (option a) after this audit? | Yes, 0 h, with P-02 as the condition. |
| Q-R6 | Will real detonation snapshots be published? | Yes, after P-10. |
| Q-R7 | Do you run AI coding assistants in this repo from a shell that has AWS credentials? | Assume yes today; apply P-11 from W3. |
| Q-R8 | If Tier 3 is ever built, accept the two-step confirm (P-09)? | Yes. |
| Q-R9 | Adopt P-14 as a PR checklist item? | Yes. It costs nothing and it is the only thing that stops FF-03, FF-09 and FF-12. |

Still open from 02 and relevant here: Q-T5 (may the deployed model see RAW text), Q-T7 (who is in the workspace), Q-T10 (LangSmith metadata only).

### 13.3 Confidence per section

| Section | Confidence | Why |
|---|---|---|
| 2 The rule | High on wording, medium on my readings | Quotes are verbatim segments from the two primary posts. The four readings in 2.2 are mine and are labelled. |
| 3 Method | Medium-high | The grades are a judgement call; a stricter reader could refuse to let any deterministic component pass with all three. |
| 4 Audit table | High on structure, medium on four rows | C05 to C20 follow directly from 01's roles and hops. C17, C24, C25 and C29 depend on things neither earlier file specifies. |
| 5 Chains | High | Each follows 01's hops. |
| 6 Trifecta, Slack, email | Medium-high | Slack fetch behaviour is 02's verified reading. How Slack treats URL-shaped text in `plain_text`, and SNS unsubscribe behaviour, are untested. |
| 7 Human approval | High | Read straight from 01's hop table. |
| 8 D-13 | Medium-high | Holds unless W7 gets a call past C11. |
| 9 Changes and hours | Medium on effect, low-medium on hours | Same plus or minus 40% as the earlier files. |
| 10 Future features | Medium | The list is what I would expect to be proposed; it is not exhaustive, which is why P-14 exists. |
| 11 Contradictions | High | Each cites the line. |

### 13.4 What I must verify

| ID | Check | How | When |
|---|---|---|---|
| V-R1 | Does Slack turn URL-shaped or domain-shaped text into a link inside a `plain_text` object, and does the P-04 defang survive on desktop and mobile? | Post test strings from C16 to the real channel. | W9 |
| V-R2 | That a DynamoDB key condition can confine the C09 role to its own investigation items and keep it off `appr#` items. | IAM docs for DynamoDB fine-grained access; a denied write in a test. | file 06, Tier 2 |
| V-R3 | That an S3 bucket policy can deny `PutObject` per prefix per role as P-03 needs, without breaking the EventBridge notification. | Terraform plus one denied write. | W9 |
| V-R4 | SNS: topic policy that blocks new subscriptions; what the unsubscribe link in email does and whether it can require authentication. | SNS docs; send one test mail. | W9 |
| V-R5 | Whether Bedrock offers any provider-hosted tool for Sonnet 5.5 on `bedrock-runtime`, and that none is on by default. | Model card R15 and one request dump. | W3 |
| V-R6 | Slack: what a bot with only `chat:write` can post to; which apps and assistant features in your workspace can read the channel. | App config page; workspace admin page. | W9 |
| V-R7 | GitHub: required reviewers on a protected environment for a solo public repo; default token permissions in the eval job. | Repo settings; print permissions in a test workflow. | W6 |
| V-R8 | That Terraform would write the Slack token value into C27 if it manages the parameter value. | Terraform docs for the SSM parameter resource; inspect state. | W9 |
| V-R9 | Interface endpoint price and the list of services C09 would need, behind the USD 36 figure in 6.1. | AWS pricing page. | Only if you want the network backstop |
| V-R10 | The full text of Meta's post, read in a browser, before quoting it publicly. My read was through a tool that returned short verbatim segments. | Open R40. | Before post #4 |
| V-R11 | That the Slack interactivity payload includes the original message blocks, and that C19 ignores them. | Log one payload's top-level keys in a Tier 2 spike. | Tier 2 |
| V-R12 | Whether LangSmith or another trace UI renders links or images from trace content. | Only if C28 is ever turned on with content. | W10 |

## 14. Sources

R01 to R31 are in 01, section 16. R32 to R60 are in 02, section 14. Read again for this file on 14 Nov 2026: R40, R41.

| Ref | Source |
|---|---|
| R40 | Meta, "Agents Rule of Two: A Practical Approach to AI Agent Security", 31 Oct 2025. https://ai.meta.com/blog/practical-ai-agent-security/ |
| R41 | Simon Willison, "The lethal trifecta for AI agents: private data, untrusted content, and external communication", 16 Jun 2025. https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/ |
| R61 | Simon Willison, "New prompt injection papers: Agents Rule of Two and The Attacker Moves Second", 2 Nov 2025, including two updates. https://simonwillison.net/2025/Nov/2/new-prompt-injection-papers/ |
