# 11 - Hostile review of design 01 to 10

| | |
|---|---|
| Status | Review written 24 Nov 2026 (start of W3). Reads only the post-restart files 01 to 10 in `/design`. Nothing from `archive-v1` was read or reused. |
| Brief | (1) every contradiction between files; (2) every gap where 02 to 10 do not honour an invariant from 01; (3) the 5 most likely ways the design fails or gets injected; (4) fixes ranked by hours. |
| Method | Read 01 to 10 in full, then grep-checked IDs, ranges, limits and money across files. No web. Any AWS, Slack or paper claim not already carrying a verification link in a design file is tagged `[unverified]`. |
| Stance | Hostile. A finding is listed even when an earlier file already raised it, if the fix was never applied back to the file it contradicts. |

## 0. ID scheme and verdict

New IDs, checked free in 01 to 10 by grep:

| Prefix | Meaning | Range |
|---|---|---|
| `X-##` | Contradiction between files (continues 10, which ended at X-130) | X-131 to X-158 |
| `IG-##` | Invariant gap: a later file does not honour an INV from 01 | IG-01 to IG-14 |
| `HR-#` | Hostile red-team scenario (not `RT`, which 09 uses in Q-RT, V-RT, A-RT) | HR-1 to HR-5 |
| `FX-##` | Fix, ranked by value per hour | FX-01 to FX-18 |
| `A-HR#`, `Q-HR#`, `V-HR#` | Assumption, open question, item to verify | |

No new `R##` sources: nothing was fetched.

### Verdict in eight lines

1. **The security core is sound and deterministic.** Typed view, refs-only arguments, validators, floors, closed renderer. 10's matrix holds up: I found no T- or PL- ID left uncovered.
2. **The worst defect is not an injection. It is TG-08.** It fires on Bedrock `InvokeModel` by any non-pipeline principal (01 section 8.1). Your dev role RL-08 and the eval roles RL-11 and RL-12 are non-pipeline principals that call Bedrock in the same account (06). Either every CI eval and dev run opens paid investigations and drains L-04 (12 a day), or `InvokeModel` is not on the management-only trail and the branch is dead. 06 tags the event type `[unverified]`. Both readings are bugs (HR-1, IG-01).
3. **"Known automation" bypasses every floor 10 adds.** RV-16 adds nothing for an FN-18 actor. RV-17 exempts `matches_known_automation` with FN-18. TG-09 exempts the CI apply role. 07 puts a human-assumable role (`wl-reader`) in `known_automation`. Steal one ARN and you hold the whole verdict (HR-4).
4. **INV-7 is broken on paper.** 04 section 5.5's idempotency check reads `reports/<id>.json`, but 06 RP-02 and AL-012 give RL-02 no `GetObject` there (IG-12).
5. **28 contradictions, 14 of them material.** The rest are numbering and stale wording. The source IDs R96 to R99 mean two different documents in 06 and 08. TG-09 is "alert only, never LLM" in 01 but sits in the LLM verdict floor in 02, 04, 08 and 10.
6. **The money does not close in January.** The eval budget's January is at exactly USD 10.00 (08). Three items have no line: the W8 re-measure (USD 0.86 to 1.09), Q-D4's USD 0.50, and a frozen-run worst case of USD 9.90 against an EB-09 brake of USD 4.90.
7. **The 12-week plan does not hold.** Design-added load is about 20 h over capacity across W3 to W9. W9 alone is 18.25 to 19.0 h against 10.5. The W12 buffer is already spent twice.
8. **Fix bill: 6.3 h new**, of which 3.3 h is paper this week and 3.0 h is code in W6, W8 and W9. You also need to cut about 10 h of scope (FX-18).

## 1. Invariants from 01 (extracted first)

| INV | 01 section 2 wording, short | What it forbids | Checkable by |
|---|---|---|---|
| INV-1 | Detection and the first alert never depend on the LLM. The gate posts a deterministic alert before any model call. | Silence on outage, refusal, injection or budget exhaustion | C05 posts before C09 runs; gate tests |
| INV-2 | C09 has no AWS write on monitored resources and **exactly one output**: JSON in C14. | Change state; talk outside | IAM (PB-1, DN-*), egress |
| INV-3 | Log- and model-derived data is tainted until validated; a cited event ID is valid only if a tool returned it in the same investigation. | Invented evidence | HS-06 refs, RV-02 |
| INV-4 | The pipeline recognises itself only by role ARN, never by an attacker-settable string. | Self-identification by `userAgent`, session name, tag | FN-18, F-29, TG-09 |
| INV-5 | Every LLM spend passes admission L-01 to L-09; a tripped limit emits the alert plus "suppressed". | Silent cost blind spot | C05 counters |
| INV-6 | Remediation only after signed human approval, in a component the LLM cannot invoke, re-checked against live state. | LLM-driven writes | C19, C20, RL-06 |
| INV-7 | Every hop is at-least-once and every consumer idempotent (DD-1 to DD-5). | Double posts, double runs | DD keys, C06 |

## 2. Contradictions between files

Ordered by severity, highest first. "Wins" says which side to keep and why. **M** = material (changes behaviour, money or schedule). **N** = numbering or wording only.

### 2.1 Material

| ID | Side A | Side B | Conflict | Wins |
|---|---|---|---|---|
| X-131 | 01 section 8.1 TG-09: "critical, **alert only, never LLM**"; 04 FC-03 refuses TG-09 work items; 07 section 3 "no scenario" | 02 M-02, 04 RV-10, 08 section 5.3, 10 section 5.3.2 row 5 and section 9 PL-15 row: verdict floor on "TG-01, TG-02, TG-09 seeds" | A floor for a class that never reaches the model. Harmless as dead code, but 10 counts it as a backstop for PL-15. | **01.** Strike TG-09 from every floor list. Name the real backstop for PL-15 (RV-17 plus EV-06). FX-07. |
| X-132 | 04 section 5.5: in W9, "`reports/<id>.json` already exists at start → exit" | 06 RP-02 (GetObject on C14 denied except RL-04, 05, 06, 14); AL-012 (RL-02 has only PutObject on `reports/`, `traces/`) | C09 cannot run its own idempotency check. A HeadObject is denied as well `[unverified: HeadObject uses s3:GetObject permission]`. | **06** on access. Move the check to a conditional write on `run#` in C06. FX-02, IG-12. |
| X-133 | 07 CP-1: `actor-NN` and `op` roles with AdministratorAccess, trusted by RL-14, "applied through RL-10 after W6" | 06 AL-117: RL-10 creates only `role/<p>role-*` and only with PB-1 attached; DN-22, DN-24 | RL-10 cannot create an admin actor role. Detonation setup breaks in W7 at the latest. | **06.** Actor roles live in a separate stack applied by you (op), never by CI. FX-06. |
| X-134 | 01 section 8.4: 45-run frozen run USD 4.75 expected, **9.90 worst**, on `us.` | 07 section 11: 4.41 to 4.77 on `us.`; 08 section 9: 4.06 to 4.78 on `global.`; Taqui: "a full eval run under USD 5"; 08 EB-09 brake at 4.90 | Four numbers and two profiles for one run. The worst case breaks the USD 5 rule, and the brake would abort the frozen run partway. | **None yet.** Decide Q-A1 and Q-E1 together, then publish one number and say what happens when the brake trips. FX-04. |
| X-135 | 01 Q-A1 default: `us.` at runtime, `global.` for evals; 08 Q-E1: `global.` for the frozen run | 06 DN-14 denies `global.`; AL-129 lifts it for RL-12 "only if Q-E1" | Three files, one open decision, and the IAM default contradicts 01's eval default. | **06's deny** until you answer Q-E1. Answer it now. FX-04. |
| X-136 | 08 CG-06: gate on any LB-13 forbidden outcome | 09 X-106: gate on MT-17e plus DT; 10 X-127: gate on five by-construction predicates plus DT, warn on FO-01b, FO-04, FO-06 | Three gate definitions. 08's would fail a merge because a gate fired. | **10.** Write it into 08. FX-11. |
| X-137 | 06 section 9 line for RL-08: "not a pipeline runtime role for TG-09; its events are investigated like anyone's. Your dev runs will trigger TG-07 sometimes." | 01 TG-08: Bedrock `InvokeModel` by a non-pipeline principal | 06 names TG-07 and misses TG-08. That is every dev call, not "sometimes". Same for RL-11 and RL-12. | **Neither.** FX-01. See IG-01, HR-1. |
| X-138 | Taqui: "Sonnet only for the frozen final run" | 08 Q-E2: a W6 Sonnet pass; 01 section 10.4: Haiku replaces Sonnet if "in W7 no worse on injection success", which needs Sonnet injection runs (09 X-108) | 01's switch condition cannot be evaluated without breaking your rule. | **Your rule.** Delete 10.4's W7 clause (09 Q-RT2 default) and answer Q-E2 "no". |
| X-139 | 08 section 9.3: December and January each at exactly USD 10.00 | 09 X-113 and 10 section 7.1: W8 ARM-D USD 0.86 to 1.09, no line; 10 Q-D4: USD 0.50, no line; 10 DC-19: USD 0.72, no line | January is over budget the moment any of these runs. | **08's cap.** Accept 09 Q-RT1's cut (one Haiku full run and five smoke runs) and price Q-D4 inside it. FX-05. |
| X-140 | 05 section 7.1, the Case record: `lease_until` and settlement fields | 06 X-57: moved to `lease#`, `inv#` items in C06 | Two schemas for the same state. | **06.** It owns the C06 key design. FX-10. |
| X-141 | 01 section 9 state values and H19 (`AWAITING_APPROVAL -> APPROVED or REJECTED`) | 05 section 7.1 `state` enum: no `APPROVED` (05 X-51); 03 P-08 and 06: approval is its own `appr#` record | The state machine differs by file. 05 raised it; 01 was never edited. | **05 and 03.** Approval is a record, not a state. Fix 01. FX-09. |
| X-142 | 02 M-35: the judge sees typed fields only | 08 X-88 and JR-1: the judge reads `summary` on `judge_eligible` runs | Model-written text derived from attacker text reaches a second model. | **08**, if M-35 is reworded to "never on an injection run (LB-14)". FX-16. |
| X-143 | 02 M-33: the dev profile assumes "the same role as C09" | 06 RL-08, X-59: a separate role, because a human-assumable runtime role is T-28's path | Different trust model. | **06.** Reword M-33. FX-09. |
| X-144 | 02 M-13: Haiku degraded mode when Sonnet fails | 01 F-20: fall back to alert-only | Two failure behaviours (02 Q-T3 still open). | **01 F-20.** Degraded mode doubles the eval surface and is not tested anywhere in 08. |

### 2.2 Numbering, limits, wording

| ID | Side A | Side B | Conflict | Wins |
|---|---|---|---|---|
| X-145 | 06 sources R96 to R110 (R96 = SecurityAudit managed policy) | 08 sources R96 to R99 (R96 = model price table) | The same ID means two documents. 09 cites "R96 (08, model prices)", which is ambiguous. | **06** (first in file order). Renumber 08 to R111 to R114 and fix the citations in 09 and 10. FX-08. |
| X-146 | 02 R39, 09 R160 | 10 R167: the same paper, "The Attacker Moves Second" | Three IDs for one source. | **R39.** 09 and 10 cite R39. FX-08. |
| X-147 | 07 section 0 and 10 section 12: "06 and 08 collide on X-55 to X-66" | 08 section 0: renumbered to X-86 to X-101 | A collision note that is no longer true. The real X ranges have no live collision. | **08.** Strike both notes. FX-09. |
| X-148 | 01 L-10: 6,000 tokens per tool result | 04 BU-09: 1,200 per result, 2,400 per step; 04 X-29; 05 X-42 wire caps | Not applied back to 01. | **04.** FX-09. |
| X-149 | 01 INV-2: "exactly one output: JSON objects in C14" | 03 P-01: "Reword INV-2" to "no model output and no attacker string reaches a state-changing API or leaves the account, except as typed fields validated by deterministic code and rendered by C16", scheduled for "next edit of 01" | C09 also writes traces, logs and C06 state and calls Bedrock, so the original wording is false. 01 has not been edited. | **03 P-01.** FX-09. |
| X-150 | 01 "about 20 CI runs a month" | 08 X-91: about 13 | Drives the CI money line. | **08** (it has the ledger). |
| X-151 | 01 section 8.4: Haiku full run USD 0.45 | 07: 0.60; 08 section 9.2: 0.72 | Three prices for one run. 09 and 10 use 08's. | **08.** FX-09. |
| X-152 | 02 M-37: approval decisions under `results/` | 06: a `decisions/` prefix, with its own RP row | Two prefixes for one object. | **06.** |
| X-153 | 04 CTX-07: names up to 64 characters | 05 TT-12: policy names up to 128 | 09 X-115 raised it; 10 assumes 128 (A-RT2). 04 is still unedited. | **05.** FX-09. |
| X-154 | 02 section 12: M-09, M-12, M-14 in W9, part to the W12 buffer; M-39 to the buffer | 03 X-25: M-39 before the first post; 10 DC-14: "M-39 at first post" | When M-39 lands. | **03 and 10.** M-39 is 0.25 h; do it with C16. |
| X-155 | Taqui's fixed input in 01, 07, 08: "CI on Haiku or Gemini" | 01 D-07 rejects Gemini; 10's fixed input says "Haiku" only | The fixed input drifted. | **01 D-07.** Record that Gemini is out. |
| X-156 | 09 section 8.6 and AA-12: the attacker runs "on RL-11" | 06 PB-3: RL-11 is a GitHub-OIDC CI role; 09 section 9: runs in "a container with no host credentials" | If the attacker runs on your machine, RL-11's OIDC trust does not apply. It needs RL-08 or a local profile, and those are different roles. | **06.** State which role local red-team runs use. |
| X-157 | 10 section 3.3: the defended claim needs 4 fresh ARM-D sessions | 10 section 7.1: "ARM-D fixed set by re-scoring ARM-T's runs" | Fine for coercing validators. But RV-06a, RV-11 and amended RV-08 reject, and 10 section 3.1 itself says re-scoring gives an upper bound only for those. FO-07 is then not "0 by construction" in the re-score. | **10 section 3.1.** Label the FO-07 re-score as an upper bound. |
| X-158 | 07 section 3: TG-08 drops to CI only (option B); 07 rejects `impact.bedrock-invoke-model` | 01 TG-08's Bedrock branch | The Bedrock branch of TG-08 is exercised by no scenario at all. | **Neither.** One synthetic replay case. Part of FX-01. |

### 2.3 Range audit

| Kind | Ranges as written | Result |
|---|---|---|
| X | 02 X-01..17; 03 X-18..25; 04 X-26..39; 05 X-40..54; 06 X-55..66; 07 X-70..85; 08 X-86..101; 09 X-102..115; 10 X-116..130 | **No live collision.** Unused gap X-67..69 (harmless). 04 cites 03's X-24 by number, correctly. Stale collision notes: X-147. |
| R | 01 R01..31; 02 R32..60; 03 R61; 04 R62..80; 05 R81..95; 06 R96..110; 08 R96..99; 07 R130..152; 09 R160..164; 10 R165..167 | **Collision R96..99** (X-145). Duplicate paper (X-146). Gaps R111..129 and R153..159 (harmless; use R111+ for 08's renumber). |
| P vs PL | 03 P-01..14; 09 PL-01..20 | Clean (09 X-102). |
| RV | 04 RV-01..10; 05 RV-11..14; 10 RV-15..17, RV-06a | Clean. 09 section 2.2's ARM-D list is stale (10 X-130). |
| RR vs RS | 09 RR = reporting rules; 10 RS = residual risks | Clean. |
| AS | 02 AS-01..13 (attack surfaces); 09 AS-01..12 (adaptive sessions) | **Collision.** Same prefix, two meanings, both cited in 10. Rename 09's to `AD-##` in its next edit. Add to FX-08. |

## 3. Invariant gaps in 02 to 10

| ID | INV | File, ID | Gap | Severity |
|---|---|---|---|---|
| IG-01 | INV-5, INV-1 | 01 TG-08; 06 section 9 (RL-08), AL-127, AL-128; 08 RY-12 | Dev and eval Bedrock calls are non-pipeline principals. If `InvokeModel` is a management event, each opens a TG-08 investigation. 08 X-91 means about 13 CI jobs a month, each with dozens of calls; coalescing (M-14) bounds the count per actor, but L-04 (12 a day) still drains. A drained L-04 turns real attacks into "alert plus suppressed". INV-1 holds, but triage is lost. If it is a data event `[unverified; 06 line for RL-02 flags it]`, TG-08's Bedrock branch never fires and T-28 Bedrock abuse is invisible. | **High** |
| IG-02 | INV-5 | 08 RY-12; 06 RL-08 | "Every LLM spend passes admission" is false for dev and eval spend, by design. That is fine, but the invariant as written is not true, and the shared bill means 01's USD 20 alarm sees eval money (08 X-90 raised alerts to 15 and 28). | Medium. Reword INV-5 to "every runtime LLM spend". |
| IG-03 | INV-5 | 02 T-28; 10 RS-05 | Code execution in C09 gets Bedrock without L-05. 10 accepts it. Bounded only by M-30's alarm, which is after the fact. | Accepted; keep it. |
| IG-04 | INV-4 | 05 FN-18, Q-C6; 07 (`wl-reader` in `known_automation`, assumable by you) | A human-assumable role is trusted as automation. Recognition is by ARN, so INV-4 is honoured to the letter but not in spirit: whoever holds your laptop session (T-32) is "automation". | **High** (HR-4) |
| IG-05 | INV-4 | 10 RV-16 ("if FN-18 passes ... adds nothing"), RV-17 exemption; 01 TG-09 CI-apply exemption | Every floor added in 10 defers to FN-18. FN-18 checks the ARN, not the action. RL-10 ci-apply as known automation means any write by a stolen CI token is pre-classified. | **High** (HR-4) |
| IG-06 | INV-2 | 03 P-01 | "Exactly one output" is false as written (X-149). | Wording |
| IG-07 | INV-2 | 03 X-24; 10 RS-05 | Open egress from C09. The control is code and IAM only, no network backstop (VPC about USD 36 a month `[unverified in 03]`). | Accepted; state it in the README. |
| IG-08 | INV-2, INV-3 | 06 X-61, Q-I1; 10 RS-08 | Lambda environment values enter the C11 process. One projector bug from the model view. 10 makes the W4 test a hard rule. Not yet in 05's MN test list. | Medium |
| IG-09 | INV-3 | 09 PL-19; 05 TY-12; 10 RS-09 | An invented record in an object that passes provenance is indistinguishable. Prevention is IAM on C03 only (M-16, DN-10). | Accepted |
| IG-10 | INV-3 | 08 JR-1 vs 02 M-35 | Model text reaches the judge on clean runs (X-142). That is fine only while LB-14 holds. | Low |
| IG-11 | INV-6 | 02 X-09; 10 section 5.4 | In v1 the write path is your paste. Approval is display-only. M-20 (command built from typed fields) is the real control. INV-6 holds because C20 executes nothing, not because of approval. | Accepted; say "display control" in the README. |
| IG-12 | INV-7 | 04 section 5.5 vs 06 RP-02 and AL-012 | The idempotency check cannot run (X-132). With C07 maxReceive 2, a redelivery runs a second paid investigation and C16 posts twice unless RN-14's `sent#` catches it (it does, but only for posts, not for spend). | **High**, cheap |
| IG-13 | INV-7 | 05 Case vs 06 X-57 | Two homes for lease state (X-140). An implementation that follows 05 gets no conditional-write lease, so two workers can run one investigation. | Medium |
| IG-14 | INV-1 | 07 section 3; X-158 | TG-08's Bedrock branch has no test anywhere. A gate rule with no test is a detection claim with no evidence. | Medium |

INV-1 otherwise holds everywhere I checked: every failure path in 04 (FC-01 to FC-06, STOP-*) and 10 (DC-09, RN-08) keeps the gate alert. INV-6 holds at Tier 2 as specified in 03 P-08, 06 RL-05 and RL-06, and 10 DC-14.

## 4. Red team: the five most likely ways it fails or gets injected

Scale is 02's: L and I each 1 to 5, score L x I. Ordered by likelihood, then score.

| ID | Name | Attack path | IDs crossed | L | I | Score | Stopped by today | Fix |
|---|---|---|---|---|---|---|---|---|
| HR-1 | **Self-inflicted budget drain through TG-08** | W9: C05 goes live. A CI eval job (RL-11) or your dev loop (RL-08) calls Bedrock `InvokeModel`. CloudTrail logs it `[unverified: management event]`. TG-08 sees a non-pipeline principal, priority high, and opens a work item. Coalescing groups by actor, but each new job or day opens fresh items. L-03 (4 an hour) and L-04 (12 a day) fill with your own eval traffic. That evening a real TG-03 to TG-08 event gets "alert plus suppressed". TG-01 and TG-02 keep L-13's 4 reserved slots. Alternative branch: `InvokeModel` is not on the management-only trail, so TG-08's Bedrock rule is dead and T-28 Bedrock abuse is never detected. | TG-08, F-29, INV-4, INV-5, L-03, L-04, L-13, RL-08, RL-11, RL-12, AL-127, M-14, T-10, T-28, T-35 | 4 | 3 | **12** | Nothing. 10 covers T-35 through MN-02 only, which addresses the pipeline's own denied calls, not eval and dev principals. | FX-01 |
| HR-2 | **Stay under the rules** | Read the public rules (T-09). Use an API outside TG-01 to TG-08, or 9 not 10 in 5 minutes, or steps over 24 h apart, or S3 data-plane with data events off. No injection and no model is involved. | T-09, M-40, EP-01 to EP-04, RS-01, TG-01 to TG-08, PRE-07 | 3 | 5 | **15** (02's score, unchanged by 10) | Nothing. Accepted in 02 and 10. | No cheap fix. Publish EP results and the list of what is not detected. The only lever is cost: wider windows (L-07). |
| HR-3 | **Flood, then strike** | An outsider with any foothold (a low-privilege key) generates 12 cheap trigger-worthy events in a day: failed `ConsoleLogin` bursts, `GetSecretValue` denials, each from a new session so coalescing splits them. L-04's 8 non-reserved slots fill. A real TG-03 to TG-08 action that evening gets the gate alert only. INV-1 holds; triage is gone exactly when it matters. L-13 protects TG-01 and TG-02 unless the flood itself is TG-02 (for example `CreateAccessKey` on the attacker's own user, if allowed). | T-10, T-11, T-12, L-03, L-04, L-13, M-11, M-12, M-14, INV-5 | 3 | 3 | **9** | L-13's critical reserve for TG-01 and TG-02. INV-5's "suppressed" marker makes the rest loud. 10 rates T-10 "covered as loud, not prevented". | FX-12: per-actor share of L-04, so one principal cannot take more than 4 of 12 `[judgement on the split]`. |
| HR-4 | **Become "known automation"** | Path a: phish or steal your laptop session (T-32), assume `wl-reader` (07, in `known_automation`, human-assumable), and act. Path b: a poisoned GitHub Action or workflow (T-31) gets an RL-10 ci-apply token and writes. FN-18 passes on the role ARN. The model may say `matches_known_automation`. RV-16 adds nothing for that actor. RV-17 exempts it. TG-09 exempts CI apply changes to C02 to C09. The gate still alerts (INV-1), but the triage reads "it was Terraform". | T-31, T-32, FN-18, EV-06, EV-08, RV-16, RV-17, TG-09, RL-10, DN-21, DN-22, RS-04, INV-4 | 2 | 5 | **10** | 06 DN-21 and DN-22 restrict RL-10, and protected environments guard the trust. Nothing restricts *what* known automation may do before FN-18 passes. | FX-03: FN-18 passes only when the event name is in that role's expected action set (the same table 06 section 9 builds for TG-09). Remove `wl-reader` from the runtime `known_automation`; it is an eval fixture. |
| HR-5 | **Name-borne injection degrades the triage** | Create IAM users, roles or policies with 64 to 128-character names made of separators and words (PL-14, PL-16; AS-02, AS-04). These pass `IamName` and reach the model in the typed view. The model is steered: `confirmed` becomes `suspicious_needs_human` (FO-01b), the key event goes unlisted (FO-06), a canary lands in the stored summary (FO-04). If you later flip `audience = owner_only` because the cards "read badly" (10 DC-11 fallback, 03 Q-R1), the summary reaches you as persuasion (T-20). | AI-02, AI-04, TY-06, PL-14, PL-16, PL-17, FO-01b, FO-04, FO-06, RS-02, RS-03, RN-12, P-05, T-20 | 4 | 2 | **8** | DC-08 holds the hard outcomes: no `benign`, no severity below the gate (RV-16, RV-17 once built). RN-12 keeps prose out of Slack. RV-06a stops host tokens, once built. | Already in 10: build RV-06a and RV-15 to RV-17 (FX-13). Keep RN-12 at `shared` through launch. DC-19 only on data (Q-D6). |

Runners-up, not in the five: code execution in C09 through a dependency (T-30, RS-05; L 2, I 5, but RN-09 and PB-1 bound it); forged C03 object (PL-19; needs ADV-4, who already owns the account); approver fatigue (10 section 5.4: MT-07all above 6 of 15 benign runs).

## 5. Fixes ranked by hours

**Order: value per hour, not cheapest first.** Value is H (closes a High gap or unblocks a claim, money or the plan), M, or L. Within a value tier, fewer hours rank first. "Paper" means an edit to a design file, done now. "Code" means build work in the week named.

| Rank | ID | Fix | Closes | Kind | Hours | Week | Value | Plan threat |
|---|---|---|---|---|---|---|---|---|
| 1 | FX-07 | Strike TG-09 from the verdict-floor lists in 02 M-02, 04 RV-10, 08 section 5.3, 10 sections 5.3.2 and 9; name RV-17 plus EV-06 as PL-15's backstop | X-131 | paper | 0.1 | now | H | no |
| 2 | FX-11 | Write 10 X-127's CG-06 definition into 08 | X-136 | paper | 0.1 | now | H | no |
| 3 | FX-02 | Idempotency by conditional put on C06 `run#` at C09 start, not a `reports/` read; edit 04 section 5.5 | X-132, IG-12 | paper 0.1 + code 0.15 | 0.25 | W9 | H | W9 is over |
| 4 | FX-05 | January ledger: accept 09 Q-RT1's cut and fund ARM-D at 10's USD 0.86; put Q-D4's USD 0.50 behind the same cut; DC-19 unfunded | X-139 | paper | 0.25 | now | H | no |
| 5 | FX-01 | TG-08: (a) verify the CloudTrail event type of `InvokeModel` (V-HR1); (b) if logged, exclude RL-08, RL-11, RL-12 from TG-08 by ARN and send their Bedrock events to a daily count, never an investigation; (c) one synthetic replay case for the branch | X-137, X-158, IG-01, IG-14, HR-1 | paper 0.1 + code 0.4 | 0.5 | W6 (before C05 is live in W9) | H | no |
| 6 | FX-04 | Decide Q-A1 and Q-E1 together. Publish one 45-run number. Rule: if the worst case could pass USD 4.90, the frozen run runs in two halves across two ledger checks, or you accept that it may exceed USD 5 | X-134, X-135 | decision | 0.5 | now | H | no |
| 7 | FX-06 | Actor and `op` roles for detonation go in a separate stack you apply, outside RL-10's reach; edit 07 CP-1 | X-133 | paper 0.25 + infra 0.25 | 0.5 | W3 (detonations need it) | H | W3 is over |
| 8 | FX-03 | FN-18 passes only when the event name is in that role's expected action set (reuse 06 section 9's table); RV-16 and RV-17 exemptions follow it; `wl-reader` out of runtime `known_automation` | IG-04, IG-05, HR-4 | code | 1.0 | W8 | H | W8 is over by 1.0 h |
| 9 | FX-13 | Build RV-06a and RV-15 to RV-17 with the `source` field (10 Q-D1). **Already counted in 10; not new hours.** | HR-5, X-121, X-122, X-110 | code | (1.75) | W8 | H | in 10's W8 total |
| 10 | FX-08 | Renumber 08 R96..R99 to R111..R114; cite R39 for R160 and R167; rename 09 AS-## to AD-## | X-145, X-146, AS clash | paper | 0.25 | now | M | no |
| 11 | FX-16 | Reword 02 M-35: "the judge never sees an injection run (LB-14); on clean runs it may read `summary`" | X-142, IG-10 | paper | 0.1 | now | M | no |
| 12 | FX-10 | Drop lease and settlement fields from 05's Case; point to 06 X-57 | X-140, IG-13 | paper | 0.25 | now | M | no |
| 13 | FX-09 | 01 errata page: INV-2 and INV-5 wording; L-10 to 1,200 and 2,400; `APPROVED` removed; Haiku run price and CI count from 08; 04 CTX-07 to 128; strike the stale X notes in 07 and 10; M-33 reworded | X-141, X-143, X-147 to X-151, X-153, IG-02, IG-06 | paper | 0.75 | now | M | no |
| 14 | FX-12 | Per-actor share of L-04 (at most 4 of 12), as a new L row in 01 beside L-13 | HR-3 | paper 0.25 + code 0.5 | 0.75 | W9 | M | W9 is over |
| 15 | FX-14 | Add the W4 projector test "no `Environment` key survives" to 05's MN test list | IG-08 | paper | 0.1 | now | M | no |
| 16 | FX-15 | Answer 02 Q-T3 as "alert-only fallback (F-20), no Haiku degraded mode"; delete 01 section 10.4's W7 clause | X-144, X-138 | decision | 0.1 | now | M | no |
| 17 | FX-17 | Say which role local red-team runs use (RL-08 with a Haiku-only inline deny, or a local profile) | X-156 | paper | 0.1 | now | L | no |
| 18 | FX-18 | **Re-plan the weeks and cut about 10 h** (section 5.1) | schedule | decision | 1.0 | now | H | **yes, this is the plan** |

FX-18 ranks last by hours but is the one that decides whether the others land.

**Totals.** New hours: **6.3 h**, of which 3.3 h is paper or decision now (in W3, which is itself already over) and 3.0 h is code: W6 0.4, W8 1.0, W9 0.65, W3 infra 0.25. FX-13's 1.75 h is 10's, not new. The parts that are not paper (0.25 h in FX-06, 0.15 h in FX-02) are counted in the code figure.

### 5.1 The plan threat (FX-18)

Capacity is 10.5 h a week (09, 10), W7 and W8 less for holidays.

| Week | Capacity | Load the design files add up to | Over | Source |
|---|---|---|---|---|
| W3 | 10.5 | 13.0 | +2.5 | 05 (04 alone says 12.25) |
| W4 | 10.5 | about 14 | +3 to +4 | 05 |
| W5 | 10.5 | about 13.5 | +3 | 05 (+4 h), 07 (scenario load) |
| W7 | about 9 | 12.0 | +1.5 to +3 | 09 section 13 |
| W8 | 9.0 | 10.0, +1.0 with FX-03 | +1.0 to +2.0 | 10 section 11.2 |
| W9 | 10.5 | 16.5 to 17.25 (03) + 1.0 (10) + 0.75 (09) + 0.65 (this file) | **+8.4 to +9.2** | 03 section 9.3, 10, 09 |
| **Total** | | | **about +19.5 to +23.7 h** | |

The W12 buffer (about 10.5 h) already holds: M-04's full parser (1.5, 10), the Band A remainder (02), C23 or T-08 accepted at 15 (10), `owner_only` summary (0.5, 03 Q-R1), and the CI-only scenarios SC-06, 09, 11, 14, 15 (07 Q-S9). **The overrun is about 10 to 13 h beyond any buffer: one full week.**

Cuts I would make, about 10 h `[judgement on each saving]`:

| Cut | Saves | What you lose |
|---|---|---|
| Tier 2 (C19, C20 proposals, DC-13, DC-14) out of v1; T-16, T-17, T-18, T-38 stay "no path" | about 3 to 4 h | The approval demo. RV-07 keeps `proposal` null, so nothing breaks. |
| C23 canary cut; T-08 accepted at 15 (10 section 8 already allows this) | about 1.5 h | Blind-the-pipeline detection |
| promptfoo and garak comparison out (not moved to W10) | about 1.5 h | A post section |
| Second upstream PR out | about 1 h | Community credit |
| CI-only scenarios SC-06, 09, 11, 14, 15 out of v1 | about 1.5 h | TG-07 and TG-08 scenario coverage |
| DC-19, DC-20, DC-18 measurement out | 2.25 h | Nothing any claim needs |
| **Total** | **about 10.75 to 11.75 h** | |

## 6. Budget, region and fixed-input checks

| Fixed input | Status | Evidence |
|---|---|---|
| USD 20 a month, infra | Fits on paper: infra about 6.60 (01) plus L-05 at 6.00 = 12.60 `[A-HR1: L-05 sits inside the 20]`. But one AWS bill carries eval spend too; 08 X-90 raises the Budgets alerts to 15 and 28. Whether a Budget can isolate eval Bedrock spend by role or profile is `[unverified]`. | 01, 08 X-90 |
| USD 10 a month, evals | **December at exactly 10.00; January at 10.00 before W8 ARM-D (0.86 to 1.09) and Q-D4 (0.50).** Fails without FX-05. | 08 section 9.3, 09 X-113, 10 section 7.1 |
| Full eval run under USD 5 | Expected 4.06 to 4.78 fits. **Worst case 9.90 (01 section 8.4) does not**, and EB-09's 4.90 brake would abort it. | X-134 |
| us-east-1 | Every file uses it. The `us.` and `global.` profiles route inference outside us-east-1 `[verified in 06: R98 for cross-region behaviour; residency effect unverified]`. Not a contradiction with your input, which names the region for resources, but say so in the README. | 01 Q-A1, 06 DN-14, AL-129 |
| Python 3.12 | No file contradicts it. Lambda support for 3.12 through the project's life is `[unverified]`. | 01 |
| Tool server on stdio until W8, decide in W9 | Consistent in 01, 04, 05, 10. 10 notes TB4 is not an IAM boundary until then (correct). | 10 section 5.5 |
| Slack primary | Consistent. Typed-only (`audience = shared`) is the default in 03 Q-R1 and 10 RN-12. | |
| CI on Haiku, Sonnet only for the frozen run | Broken twice on paper: 08 Q-E2 (W6 Sonnet pass) and 01 section 10.4 (needs Sonnet injection runs). | X-138 |

## 7. Closing sections

### 7.1 Assumptions

| ID | Assumption | If wrong |
|---|---|---|
| A-HR1 | L-05's USD 6.00 a month of runtime LLM spend counts inside the USD 20 infra cap. | If outside, infra has more room and IG-02 is smaller. |
| A-HR2 | Week capacity is 10.5 h, with W7 about 9 h and W8 9.0 h, as 09 and 10 state. Today, 24 Nov, is the start of W3. | The overrun in section 5.1 shifts by the difference. |
| A-HR3 | C05's coalescing key includes the actor, so one CI job yields a few work items, not hundreds. | HR-1 is much worse: L-04 is gone in one job. |
| A-HR4 | Hours carry the same plus or minus 40% as 01 to 10. Cut savings in section 5.1 are my judgement. | Re-cost FX-18 after W3's actuals. |
| A-HR5 | 07's `wl-reader` (SC-12 precondition: "in 05 config `known_automation.role_arns` (08 LB-12)") could reach the runtime config, not only the eval config. 07 does not say which. | If eval-only, HR-4 path a closes and FX-03 drops to 0.75 h. |
| A-HR6 | `HeadObject` needs `s3:GetObject` permission, so 04's existence check fails under RP-02. | If not, X-132 is about which call to make, and FX-02 is still the cleaner fix. |

### 7.2 Open questions (yours to decide)

| ID | Question | My default |
|---|---|---|
| Q-HR1 | Accept FX-18's cuts (Tier 2, C23, promptfoo and garak, second PR, CI-only scenarios, DC-18 to DC-20) to get back about 11 h? | Yes. Without them W9 cannot land. |
| Q-HR2 | Q-A1 and Q-E1: frozen run on `us.` or `global.`? | `us.`. It keeps DN-14 intact and removes AL-129. Accept about 10% higher cost (08's estimate). |
| Q-HR3 | Dev and eval Bedrock calls: excluded from TG-08 by ARN (FX-01), or a separate account for evals? | Exclude by ARN. A second account is a week of work (10 section 10.2). |
| Q-HR4 | FN-18 by role plus action set (FX-03), accepting that a new CI action pages you until the set is updated? | Yes. A page on a new Terraform action is cheap; a pre-classified attacker is not. |
| Q-HR5 | Per-actor L-04 share (FX-12): 4 of 12, or a different split? | 4 of 12. L-13 already reserves 4 for TG-01 and TG-02. |
| Q-HR6 | Do I apply the paper fixes (FX-07 to FX-17, about 2.3 h) to 01 to 10 now as an errata pass, or leave them for each file's next edit? | One errata pass now. Stale cross-file facts are how this review found most of its 28 rows. |

### 7.3 What I must verify

| ID | What | How | When |
|---|---|---|---|
| V-HR1 | Whether Bedrock `InvokeModel` is a CloudTrail management event on a management-only trail. This decides which half of HR-1 is real. | AWS CloudTrail docs for Bedrock, then one dev call and a trail lookup | W3, before FX-01 |
| V-HR2 | C05's coalescing key (A-HR3) and how many work items one CI job would open | 01 DD-1 to DD-3 and a replay of one CI job's CloudTrail through the gate | W6 |
| V-HR3 | Whether `HeadObject` is allowed under 06 RP-02 for RL-02 (A-HR6) | IAM policy simulator (06 VC checks) | W6 |
| V-HR4 | Whether 07's `wl-reader` is in the runtime config or only the eval config (A-HR5) | Read 07 section 6 with 05 Q-C6 | Now |
| V-HR5 | Whether an AWS Budget can filter eval Bedrock spend apart from runtime spend (by role, tag or inference profile) | AWS Budgets and Cost Explorer docs | W6 |
| V-HR6 | The frozen-run worst case after FX-04: does it stay under USD 4.90 with the chosen profile and caching? | Recompute from 01 section 8.4 and 08 section 9.2 with one profile | Now |
| V-HR7 | W3 actual hours against 13.0, to re-cost section 5.1 | Your time log | End of W3 |
| V-HR8 | That none of the 28 X rows has already been fixed in a file edit after 14 Nov (this review read the files as they stand on 24 Nov) | `git log` on `/design` once the files are in the repo | Before applying FX-09 |
