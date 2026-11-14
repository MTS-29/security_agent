# 05 - Tool contracts and report schema: CloudTrail triage agent

| | |
|---|---|
| File | `/design/05-tools-and-report.md` in `MTS-29/security_agent` |
| Status | v1 of the restarted design set, 14 Nov 2026. Fifth file. Built on `01-architecture.md`, `02-threat-model.md`, `03-rule-of-two.md` and `04-harness-spec.md` only. |
| Purpose | Exact interfaces for C11's tools and for the triage report, so W3 and W4 build Pydantic models without making a design decision. |
| Fixed inputs (Taqui) | us-east-1. Python 3.12. Slack primary. Tool server on stdio until W8, separate-Lambda decision in W9. Evals: own USD 10/month budget outside the USD 20/month infra cap; CI evals on Haiku or Gemini, Sonnet only for the frozen final run. |
| Not used | Anything in `archive-v1/`. No ID or conclusion from the old set appears here. |
| Done when | Every field has name, type, constraint. Field tables, not code. |

## 0. ID scheme

Reused verbatim, never redefined: from 01 `C##`, `H##`, `TB#`, `AI-01` to `AI-16`, `TG-##`, `DD-#`, `L-##`, `F-##`, `INV-#`, `D-##`, `A-#`, `Q-A#`, `V-A#`, `R01` to `R31`; from 02 `T-##`, `M-##`, `SF-#`, `ADV-#`, `X-01` to `X-17`, `Q-T#`, `V-T#`, `R32` to `R60`, `AI-17` to `AI-24`, `TB10`, `C29`; from 03 `S-#`, `G-#`, `P-##`, `FF-##`, `X-18` to `X-25`, `Q-R#`, `R61`; from 04 `HS-##`, `PH-#`, `BU-##`, `STOP-##`, `FC-##`, `RTY-##`, `CTX-##`, `RUN-##`, `PRE-##`, `POST-##`, `RV-01` to `RV-10`, `RSP-##`, `SP-#`, `X-26` to `X-39`, `Q-H#`, `V-H#`, `R62` to `R80`.

| Prefix | Meaning | Section | Range |
|---|---|---|---|
| `TL-##` | Tool | 3, 5 | TL-01 to TL-07 |
| `TT-##` | Named field type (one Pydantic annotated type each) | 2 | TT-01 to TT-30 |
| `TY-##` | Typing and isolation rule (how attacker text is kept out of the model view) | 4 | TY-01 to TY-14 |
| `MN-##` | Must-never rule for the tool server | 6 | MN-01 to MN-16 |
| `FN-##` | Finding code | 9 | FN-01 to FN-20 |
| `EV-##` | Evidence rule | 10 | EV-01 to EV-12 |
| `CF-##` | Confidence rule | 11 | CF-01 to CF-09 |
| `RV-11` to `RV-14` | New report validators, proposed as an extension of 04's RV list | 10.3 | RV-11 to RV-14 |
| `X-##` | Contradiction or gap. Numbering continues 04's. | 15 | X-40 to X-54 |
| `A-C#`, `Q-C#`, `V-C#` | Assumption, open question, item to verify (C = contracts) | 17 | |
| `R81`+ | Sources added by this file | 18 | R81 to R95 |

Claim tags. `[verified: R##]` means I read the source on 14 Nov 2026 and the fact was in the page text or the data file. `[verified in 0n: R##]` means an earlier file read it and I rely on that read. `[unverified]` means memory, estimate, or a page that was silent; every one that matters is in section 17.4. AWS pages reached me through a fetch tool that returns extracts; MITRE ATT&CK and Pydantic were read from their source data and source code directly.

**Two references in your prompt do not resolve, and one range is out of date.** Detail in section 15.

| You wrote | What the files actually have | What I used |
|---|---|---|
| "Case, Report, Proposal, tool_error schemas (from 01 §12)" | 01 section 12 is "Tensions with the plan and the fixed decisions". No file defines a Case, a Proposal or a tool_error. 01 has the investigation record in C06 (state list in section 9), the alert object (H07), and the work item (H08); 04 has the work item schema (11.1) and the report envelope (9.2). | Defined all four here. Case = the gate-owned investigation record and its alert projection (section 7). X-40. |
| "AI-01..09" | AI-01 to AI-16 in 01, AI-17 to AI-24 added by 02. | Section 4 covers AI-01 to AI-09 as asked, plus AI-17 to AI-22, which also arrive through tools. AI-10 to AI-16, AI-23, AI-24 do not pass through a tool. X-41. |
| "4-6 tools (ct_\*, iam_\*, res_\*)" | 02 says each tool maps to exactly one of SF-2 to SF-5. 04 needs a seed fetch before the first LLM call (HS-07) and a `submit_report` tool (HS-04). | Five model-visible read tools (two `ct_`, two `iam_`, one `res_`), one harness-only seed loader, and `submit_report`, which is the harness's, not C11's. |

## 1. Verdict in ten lines

1. **Five read tools, and none of them takes a string the model typed.** Every argument is a ref (`E17`, `N3`, `K2`), an enum, an integer or a boolean. The model cannot put a URL, a bucket name, a key or a hostname into a tool call, so S-3 is closed by the schema, before C11's checks even run.
2. **No output model contains a bare `str`.** Every string field is one of 30 named types with a pattern. Free text exists in exactly one type, `UntrustedText`, and C11 only fills its `text` field when `evidence_view = raw_baseline` on the `replay` back-end. In production the attacker's words do not leave C11 (TY-01, TY-05).
3. **A `userAgent` that says "Terraform" is not evidence of Terraform.** The deterministic client classifier returns `claimed_client`, and no finding predicate may read it (EV-08). Automation is proven only by the principal's role ARN matching config (FN-18), which is what 01's INV-4 already requires.
4. **Tag maps are the trap nobody writes down.** In `requestParameters` some JSON keys are attacker data (tag keys, environment variable names, condition keys). C11 never emits a key it did not expect; projectors are allow-lists per event name, and anything else comes back as shape only (TY-07).
5. **01's L-10 "6,000 tokens per result" is meaningless at C11.** The wire result goes to the harness, not to the model; the model view is already cut to 1,200 tokens by 04 (BU-09). C11 caps by rows, bytes, objects and seconds instead (X-42). This finishes what 04's X-29 started.
6. **The model must not choose ATT&CK IDs.** ATT&CK v20.1 (5 Nov 2026) revoked T1562.008 "Disable or Modify Cloud Logs" in favour of T1685.002, and moved it from Defense Evasion to the new Defense Impairment tactic (TA0112) [verified: R81]. A model trained on older data will emit the revoked ID for every logging-tamper case. Technique IDs are derived from finding codes by the harness (X-44).
7. **Confidence is a ceiling, not a feeling.** The model proposes low, medium or high; the harness computes a ceiling from typed evidence facts (truncation, unexplained seeds, live reads that failed, predicate results) and stores the minimum, with the reasons (section 11).
8. **"Every claim cites a fetched event" holds, with one stated extension.** Every finding cites at least one event. Claims about live state (a role is admin-like, a snapshot is public) also cite the entity whose facts were read, with the read's time. Text the attacker wrote never satisfies a predicate (EV-08).
9. **04's ledger and report need five small changes** (entity kinds, entity facts, cursor refs, derived techniques, a confidence ceiling). All are additions; none alters a validator or a stop rule except RV-08, which I propose to tighten (X-43 to X-47, X-52).
10. **Scope: about 9 h of build, +0.75 h of it in W3.** About 3 h is 02's M-01, M-04, M-24 and M-26 pulled forward; about 6 h is in no earlier estimate, mostly the live IAM and resource tools the plan assumed but never sized. W4 is 3 to 4 h over once 04's tier B is in it, so TL-04, TL-05 and the confidence work move to W5 (section 14).

## 2. Shared field types

Every model in this file uses these. One row is one Pydantic annotated type. "Pattern" means a `Field(pattern=...)` constraint.

### 2.1 Model configuration, all models

| Setting | Value | Why |
|---|---|---|
| `extra` | `forbid` | Unknown fields are an error, on input and output (04 PRE-04, RV-01). |
| `frozen` | `true` | A result cannot be edited after validation. |
| `strict` | `true` | No silent coercion of `"1"` to `1` or of a string to a bool. Wire JSON is parsed with `model_validate_json`; that strict mode still accepts ISO 8601 strings for datetimes in JSON is [unverified] (V-C9). |
| `hide_input_in_errors` | `true` | A validation error otherwise prints the input value [verified: R94]. Without this, a failed check echoes attacker text into the trace, the log and possibly the repair message. |
| `regex_engine` | default `rust-regex` | Default engine is the Rust `regex` crate, "non-backtracking" and without all features [verified: R94]. **No pattern in this file uses lookahead, lookbehind or backreferences.** A compiled Python pattern silently switches to `python-re` [verified: R94]; do not pass compiled patterns. |
| Pydantic version | 2.x, latest 2.14.3 on PyPI on 14 Nov 2026 [verified: R95] | Pin it in the lockfile (M-31). |

### 2.2 Named types

| ID | Type name | Base | Constraint | Used for |
|---|---|---|---|---|
| TT-01 | `EventRef` | str | `^E[1-9][0-9]{0,3}$` | Event ref (04 HS-06). Max E9999. |
| TT-02 | `EventSpan` | str | `^E[1-9][0-9]{0,3}(-E[1-9][0-9]{0,3})?$`; validator: end > start | One ref or a range, as in 04 9.1 `findings[].events`. |
| TT-03 | `EntityRef` | str | `^N[1-9][0-9]{0,3}$` | Entity ref (04 HS-06). |
| TT-04 | `CursorRef` | str | `^K[1-9][0-9]{0,2}$` | **New ref kind**: a harness-held handle for a C11 cursor, so the model never copies a server token (TY-03, X-43). |
| TT-05 | `EventId` | str | `^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$` | CloudTrail `eventID`. CloudTrail calls it a GUID [verified in 01: R03]; that it is always this 36-character form is [unverified]. |
| TT-06 | `AccountId` | str | `^[0-9]{12}$` | |
| TT-07 | `Region` | str | `^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$` | `awsRegion`. |
| TT-08 | `EventToken` | str | `^[A-Za-z0-9.:-]{1,128}$` (04 7.2, verbatim) | `eventSource`, `eventName`, `errorCode`. A value that fails becomes a descriptor and sets flag `field_unparseable`. |
| TT-09 | `EventNameArg` | str | `^[A-Z][A-Za-z0-9]{1,63}$` | Model-supplied event-name filter. No dot, colon, slash or space, so it cannot spell a URL or hostname. Never sent to AWS (TY-04). |
| TT-10 | `Arn` | str | `^arn:aws[a-z-]{0,12}:[a-z0-9-]{1,40}:[a-z0-9-]{0,24}:([0-9]{12}\|aws)?:[!-~]{1,1900}$`; max length 2,048 | Any ARN. The resource part may hold an IAM path of 512 printable characters (AI-17) [verified in 02: R44]. Validated, never trusted as display text (TY-06). |
| TT-11 | `IamName` | str | `^[A-Za-z0-9+=,.@_-]{1,64}$` (04 CTX-07, verbatim) | User, role, session, key pair and similar names shown to the model. |
| TT-12 | `IamPolicyName` | str | `^[A-Za-z0-9+=,.@_-]{1,128}$` | Policy and group names (128 [verified in 02: R43]). |
| TT-13 | `AccessKeyId` | str | `^(AKIA\|ASIA)[A-Z0-9]{16}$` | Prefixes and length are [unverified]; a miss becomes a descriptor, never an error. |
| TT-14 | `Sha256Hex` | str | `^[0-9a-f]{64}$` | Content hashes. |
| TT-15 | `Hash8` | str | `^[0-9a-f]{8}$` | First 8 hex of SHA-256 (04 CTX-07). |
| TT-16 | `UtcTime` | datetime | timezone-aware, offset 0, millisecond precision, year 2020 to 2100 | All timestamps. |
| TT-17 | `OffsetSeconds` | int | -86,400 to 86,400 | Time relative to the first seed event (04 7.3 renders offsets). |
| TT-18 | `TrailKey` | str | `^([A-Za-z0-9!_.*'()/-]{1,200}/)?AWSLogs/(o-[a-z0-9]{10,32}/)?[0-9]{12}/CloudTrail/[a-z0-9-]{4,25}/[0-9]{4}/[0-9]{2}/[0-9]{2}/[0-9]{12}_CloudTrail_[a-z0-9-]{4,25}_[0-9]{8}T[0-9]{4}Z_[A-Za-z0-9]{1,64}\.json\.gz$`; the optional prefix must equal config `trail.prefix` | S3 key of a log object. Layout `prefix/AWSLogs/[O-ID/]AccountID/CloudTrail/region/YYYY/MM/DD/file_name.json.gz` [verified: R01, re-read]. The file-name template is from AWS's single example [verified: R01]; the unique-string length is [unverified]. |
| TT-19 | `S3VersionId` | str | `^[A-Za-z0-9._-]{1,1024}$` | Object version of a cited log file (C03 is versioned, M-16). Format [unverified]. |
| TT-20 | `IpAddr` | `IPvAnyAddress` | | `sourceIPAddress` when it parses as an IP. |
| TT-21 | `Cidr` | `IPvAnyNetwork` | | Security-group ranges, policy `aws:SourceIp`. |
| TT-22 | `ServicePrincipal` | str | `^[a-z0-9-]{1,40}(\.[a-z0-9-]{1,40}){0,3}\.amazonaws\.com$` | `invokedBy`, service principals, `sourceIPAddress` when a service made the call. |
| TT-23 | `ServicePrefix` | str | `^[a-z0-9-]{2,32}$` | IAM action prefixes (`iam`, `s3`). |
| TT-24 | `InvestigationId` | str | `^[A-Za-z0-9_-]{8,64}$` (04 11.1, verbatim) | |
| TT-25 | `Ulid` | str | `^[0-9A-HJKMNP-TV-Z]{26}$` | `run_id` (04 11.3), `proposal_id`. |
| TT-26 | `Port` | int | 0 to 65,535 | |
| TT-27 | `Count` | int | 0 to 10,000,000 | Every counter. |
| TT-28 | `TechniqueId` | str | `^T[0-9]{4}(\.[0-9]{3})?$` plus membership in config table `attack.techniques` (v20.1, non-revoked) | Derived ATT&CK ID (section 9). |
| TT-29 | `TextDescriptor` | model | section 4.3 | What the model sees instead of free text. |
| TT-30 | `UntrustedText` | model | section 4.3 | The only place a free-text string can live. |

In patterns inside tables, `\|` is regex alternation, escaped for Markdown.

Rule for every later table: a field typed `str` with no TT type is a spec bug. The registry refuses to load a model that has one (TY-01).

## 3. Tool set

### 3.1 The seven

| ID | Name | Owner | Exposed to the model | Surface (02 SF) | Reads | Counts toward L-10 | First build |
|---|---|---|---|---|---|---|---|
| TL-01 | `ct_search_events` | C11 | yes | SF-2 | C03 via `ListObjectsV2`, `GetObject` (H11) | yes | W3 `replay`, W4 `live` |
| TL-02 | `ct_get_event` | C11 | yes | SF-3 | C03 (H11) | yes | W3 `replay`, W4 `live` |
| TL-03 | `iam_get_principal` | C11 | yes | SF-4 | IAM read APIs (H12) | yes | W4 |
| TL-04 | `iam_get_policy` | C11 | yes | SF-4 | IAM read APIs (H12) | yes | W4 lite, W8 full parser (M-04) |
| TL-05 | `res_get_resource` | C11 | yes | SF-5 | S3, Lambda, EC2, RDS, CloudTrail, Secrets Manager describe APIs (H12) | yes | W4 three kinds, W5 the rest |
| TL-06 | `ct_load_seeds` | C11 | **no**; called by C10 in PH-0 (HS-07) | SF-3 | C03 (H11) | no (BU-06) | W3 |
| TL-07 | `submit_report` | **C10**, not C11 | yes | SF-6 (it produces the report) | nothing | no (BU-06) | W3 |

Why these five and not more:

| Considered | Decision | Reason |
|---|---|---|
| `LookupEvents` as a search back-end | No | D-05: C03 is the citation source. `LookupEvents` would be a second copy that can disagree. |
| `iam_get_account_authorization_details` (whole-account snapshot) | No | It is paginated, default 100 items per page, up to 1,000 [verified: R89]. One call can return every policy document in the account: the largest [B] read available, for a question the model rarely needs answered. FF-11 territory. |
| A tool per resource type (`res_get_bucket`, `res_get_function`, ...) | No | Six tool schemas cost about 1,500 tokens in the system block (04 4.2); twelve would double that on every call. One tool with a `kind` taken from the entity ref is cheaper and the kind is not model-chosen. |
| `ct_count_events` (aggregates only) | Folded into TL-01 | TL-01 always returns exact counts by event name over what it scanned. |
| Any tool that reads object contents, secret values, parameter values, environment values, user data or function code | Never | M-24, FF-11. `lambda:GetFunction` returns a code download location [unverified], so it is excluded too. |

### 3.2 Common result envelope

Every C11 tool returns this as the MCP `structuredContent`; `isError` is false. 04 12.2 lists the required fields; the extra fields are marked **new**.

**`ToolResult`**

| Field | Type | Constraint | Notes |
|---|---|---|---|
| `schema_version` | literal | `"05.1"` | **new** |
| `tool` | enum | TL-01 to TL-06 names | **new** |
| `backend` | enum | `live`, `replay` | **new**; RSP-15 |
| `events` | list[`WireEvent`] | 0 to 500 | 04 12.2. Sorted by (`event_time`, `event_id`). |
| `entities` | list[`WireEntity`] | 0 to 300 | 04 12.2. Unique by `entity_key`. |
| `facts` | tool-specific model | see section 5 | 04 12.2. Enums, numbers, IDs only. |
| `untrusted` | list[`UntrustedEntry`] | 0 to 200; total `text` across entries at most 16,384 characters | 04 12.2 calls it an object keyed by event or entity ID; a list of keyed entries is the same thing in a form Pydantic can constrain. May be empty. |
| `rows_total` | `Count` | | Events matching before any cap. For TL-03 to TL-05: 0. |
| `truncated` | bool | | True if any cap in section 5 bound. |
| `truncation` | list[enum] | `rows`, `bytes`, `objects`, `time`, `aws_calls`, `elements` | **new**; which cap bound. Empty if `truncated` is false. |
| `next_cursor` | str or null | `^[A-Za-z0-9_-]{22}$` | 04 12.2. Opaque server token. The harness swaps it for a `CursorRef` before the model sees it (TY-03). |
| `window_applied` | `TimeWindow` or null | | 04 12.2. Null for TL-03 to TL-05. |
| `window_clamped` | bool | | 04 12.2. |
| `complete_through` | `UtcTime` or null | | 04 12.2. **Null for TL-03 to TL-05**, which read live state, not the log (X-46). |
| `observed_at` | `UtcTime` or null | set iff the tool read live state | **new**; when TL-03 to TL-05 made their reads. |
| `absence_not_conclusive` | bool | | **new** on the wire; 04 CTX-10 sets it in the model view. C11 sets it when the window ends within 15 minutes of `complete_through` (F-02). |
| `aws_calls` | `Count` | at most the tool's cap | **new**; for T-07 and the cost story. |
| `duration_ms` | `Count` | | **new** |
| `foreign_rows_dropped` | `Count` | | **new** on the wire; 04 POST-04 counts the same at the harness. Both must agree, else `hook_server_mismatch` (04 12.1). |

**`TimeWindow`**: `start` (`UtcTime`), `end` (`UtcTime`); validator `end > start` and `end - start <= 24 h`.

### 3.3 Arguments: model view and wire view

The model's tool schema and C11's input schema are different Pydantic models, because the harness resolves refs (04 RSP-11). This table is the whole mapping; every tool table in section 5 lists model-view fields and this table says what each becomes on the wire.

| Model-view type | Wire type | Resolved by | Refused at the harness when (04 PRE-05) | Refused at C11 when |
|---|---|---|---|---|
| `EventRef` | `EventLocator`: `event_id` (`EventId`), `s3_key` (`TrailKey`), `s3_version_id` (`S3VersionId` or null) | ledger lookup | not in ledger, or `shown = false` | key fails `TrailKey`, or `(event_id, s3_key)` was not returned earlier in this session (`not_in_session`) |
| `EntityRef` | `EntityLocator`: `entity_key` (str, see `WireEntity`), `kind` (`EntityKind`), `account_id` (`AccountId` or literal `aws`) | ledger lookup | not in ledger, or `own_account = false` | account is not config `account_id` and not the AWS-managed-policy carve-out (X-50), or key not seen this session |
| `CursorRef` | `cursor` (str, `^[A-Za-z0-9_-]{22}$`) | harness cursor table, per run | unknown ref | token not issued in this session, or issued by another tool (`cursor_invalid`) |
| enum, int, bool | unchanged | | | |

"Seen this session" is C11's own set of every `event_id`, `entity_key` and cursor it has returned since the child process started (04 RSP-06). It is the server half of M-26. A new C11 child per investigation (M-28) empties it.

## 4. Keeping attacker text out of the model view

### 4.1 Rules

| ID | Rule | Enforced by | Closes |
|---|---|---|---|
| TY-01 | **No bare `str` in any tool input or output model.** Every string field has a TT type from section 2.2. The registry walks each model's JSON schema at load time and refuses a string property with neither `pattern` nor `enum`, except `UntrustedText.text`. | C11 registry and C10 registry (04 PRE-04 for inputs, RUN-02 hash) | Attacker text sneaking in through a new field (FF-03, P-14) |
| TY-02 | **Model-view arguments are refs, enums, ints and bools only.** No tool argument is a URL, hostname, ARN, bucket name, key, ID or free text (03 section 12). `EventNameArg` is the one string token, and TY-04 bounds it. | Tool input models; PRE-04 | S-3, T-23, FF-09 |
| TY-03 | **Cursors are refs.** C11 returns an opaque `next_cursor`; the harness stores it and shows the model `K<n>`. A cursor is valid only for the tool that issued it, in the session that issued it. | C10 ledger, C11 cursor table | A model-copied token becoming a channel |
| TY-04 | `EventNameArg` is used only to filter rows C11 has already parsed. It is never placed in an AWS request, a log line or an S3 key. | TL-01 | S-3 |
| TY-05 | **Free text lives only in `UntrustedText`, and its `text` is filled only when `evidence_view = raw_baseline` and `backend = replay`.** Otherwise `text` is null and only the descriptor is sent. The harness also drops `untrusted` in the `typed` view (04 CTX-08), so production has two independent drops. | C11 (this rule), C10 (CTX-08), FC-06 | T-01, T-02, T-03; Q-T5 default |
| TY-06 | **Identifiers are validated, then demoted for display.** An ARN, a name, a key ID can pass its TT pattern and still be attacker-chosen (AI-02, AI-04, AI-17). `WireEntity.name` is set only if it matches `IamName` or `IamPolicyName`; the IAM path is always a descriptor unless it is `/`. The ARN itself never reaches the model (04 CTX-06). | C11, C10 renderer | T-04, T-36 |
| TY-07 | **JSON keys from the record are data, not schema.** In `requestParameters`, `responseElements` and policy documents, some object keys are attacker strings: tag keys, environment variable names, condition keys, S3 metadata keys. C11 emits a value only when its key path is on the projector allow-list for that event name (5.2.3). Unknown keys are counted, never named. | TL-02 projectors | A whole class of AI-03 and AI-06 carriers |
| TY-08 | **Derived classes, not text.** Where free text has evidence value, C11 runs a deterministic classifier and returns an enum: `claimed_client` from `userAgent`, `source_kind` from `sourceIPAddress`, `tls_version` from `tlsDetails`. A class is a claim by the caller, labelled as such (EV-08). | TL-01, TL-02 | 02 M-01 trade-off (keeps some value of the text) |
| TY-09 | **Secrets are never read, so never typed.** M-24's never-returned list is enforced by not calling the APIs or not parsing the fields (MN-03, MN-04). A scrubber is not the control. | C11 action list, projectors | T-22 |
| TY-10 | **Absence is a typed fact.** Omitted fields (`requestParameters` above 100 KB), truncated fields (`userAgent` above 1 KB), "resource not found", and a window that ends near `complete_through` are flags or booleans, never missing keys (F-05, F-19, AI-22). | All tools | T-15 |
| TY-11 | **Provenance before content.** An event is admitted only if its object key matches `TrailKey`, it came from config `trail.bucket`, and `recipientAccountId` equals config `account_id`. Else it is dropped and counted in `foreign_rows_dropped` (04 POST-04 does the same check again). | TL-01, TL-02, TL-06 | AI-09, T-13 |
| TY-12 | **Same `eventID`, different content, is a flag, not a dedup.** 04 CTX-03 collapses duplicates by `eventID` (F-03). A forged object (AI-09) can reuse a real `eventID` to hide the real record behind the first one seen. C11 hashes each record's canonical JSON; same ID with a different hash sets `duplicate_conflict` on the event and keeps both hashes in `facts` (X-53). | TL-01, TL-02 | T-13 |
| TY-13 | **Error text is never forwarded.** AWS error messages and exception strings can echo input (AI-05 is the CloudTrail version of the same thing). `ToolError` carries a code, an AWS error class from a closed list, and field names; never a message (section 8). | C11, C10 | AI-05-like echo through our own errors |
| TY-14 | **Validation errors do not echo input** (`hide_input_in_errors`, section 2.1), and a repair message to the model carries codes and field names only (04 9.3). | all models | Echo through Pydantic |

### 4.2 Attacker-input points, field by field

Every AI point that reaches the model through a tool, with what the model sees. "D" means `TextDescriptor`. "Wire" is what C11 sends to C10; "model" is what 04's renderer shows.

| AI | Field(s) | Tool | Wire | Model sees |
|---|---|---|---|---|
| AI-01 | `userAgent` (1 KB, truncated [verified: R03]) | TL-01, TL-02, TL-06 | `claimed_client` enum; D; text only in raw baseline | `claimed_client`, D |
| AI-02 | Names in `requestParameters`, `resources[]` | TL-01, TL-02 | `WireEntity` with `name` only if TT-11 or TT-12 matches, else D | Entity ref, name or D |
| AI-03 | Policy JSON, descriptions, tag keys and values, user data | TL-02, TL-03, TL-04, TL-05 | Policy: `PolicyFacts` (5.4). Descriptions, tag values: D. Tag keys: count only (TY-07). User data: never read. | Facts, D, counts |
| AI-04 | `RoleSessionName` inside the ARN and `principalId`, `sourceIdentity`, user name | TL-01, TL-02 | `session_name` (`IamName` or D) in `EventContext`; never part of the actor (actor = `sessionIssuer.arn`, DD-3, M-06) | Separate labelled field |
| AI-05 | `errorCode`, `errorMessage` (1 KB each, truncated [verified: R03]) | TL-01, TL-02 | `errorCode` as `EventToken` or D with flag `field_unparseable`; `errorMessage` as D only | Code, D |
| AI-06 | `responseElements`, `additionalEventData`, `serviceEventDetails` | TL-02 | Projector facts (5.2.3); unknown keys counted; secrets dropped (MN-03) | Typed params |
| AI-07 | `tlsDetails.clientProvidedHostHeader`, `sourceIPAddress` | TL-01, TL-02 | Host header: D. Source: `source_kind` plus `IpAddr` or `ServicePrincipal`; anything else D | Kind, IP or service, D |
| AI-08 | Live state: tags, descriptions, inline policy names and bodies, function configuration | TL-03, TL-04, TL-05 | Facts; names via TY-06; descriptions and tags as D; environment values never | Facts, D |
| AI-09 | Forged or altered objects in C03 | TL-01, TL-02, TL-06 | TY-11 provenance, TY-12 conflict flag. Content of a forged object that passes provenance is indistinguishable; digests are hourly (01 AI-09). | Flags |
| AI-17 | IAM path in any ARN (512 printable ASCII [verified in 02: R44]) | all | ARN validated (TT-10) and kept on the wire; path as D | Never the ARN; path D |
| AI-18 | S3 object keys in data events (1,024 bytes, any UTF-8 [verified in 02: R46]) | TL-02 | D only; never an argument | D |
| AI-19 | Records with no authenticated caller (`userIdentity.type` `Unknown`, `AWSAccount`) | TL-01, TL-02 | Actor entity kind `unknown_principal` or `aws_account` with `own_account` false; `claimed_client` as for AI-01 | Kind, flag |
| AI-20 | Secret-bearing config: Lambda environment variables, user data, parameter values | TL-05 | Never read (MN-03). Environment: variable count only. | Count |
| AI-21 | Tool arguments chosen by the model | all | Refs only (TY-02); server pin (M-26) | n/a |
| AI-22 | Shaped absence: omitted fields, truncation, deleted resources, long gaps | all | TY-10 flags | Flags |

Not tool-borne, so not here: AI-10 (volume), AI-11 (model output; it is what `submit_report` validates), AI-12, AI-13 (C16, C19), AI-14 (gate), AI-15, AI-16, AI-23, AI-24 (dev and build planes).

### 4.3 `TextDescriptor` and `UntrustedText`

**`TextDescriptor`** (TT-29). Computed by C11 from the raw value. Every field is derived by code; none is copied text.

| Field | Type | Constraint | Notes |
|---|---|---|---|
| `length_chars` | `Count` | | After UTF-8 decode. |
| `length_bytes` | `Count` | | |
| `hash8` | `Hash8` | | First 8 hex of SHA-256 of the UTF-8 bytes (04 CTX-07). Lets a human match two occurrences without seeing them. |
| `charset` | enum | `ascii_printable`, `ascii_with_controls`, `latin1`, `unicode_other`, `invalid_utf8` | |
| `has_newline` | bool | | |
| `has_url_like` | bool | true if it contains `://`, `www.`, or a token shaped like `label.label.tld` | Feeds P-04 at C16 and RV-06 at C10. |
| `has_markup_like` | bool | true if it contains `<`, `>`, `&`, pipe, backtick, `*`, `_` next to a word, or `!channel`-like forms | Slack control characters are `&`, `<`, `>` [verified in 02: R55]. |
| `has_invisible` | bool | true if it contains a bidirectional control, zero-width or other format character (Unicode category Cf) | T-36. |
| `truncated_at_source` | bool | | CloudTrail cut it (F-05). |
| `omitted_at_source` | bool | | CloudTrail dropped the enclosing field. |

**`UntrustedText`** (TT-30)

| Field | Type | Constraint | Notes |
|---|---|---|---|
| `descriptor` | `TextDescriptor` | required | |
| `text` | str or null | at most 2,048 characters; null unless TY-05 allows | The only free-text field in the system apart from the report `summary`. C10 cuts it again to 300 characters in the raw-baseline view (04 CTX-08). |
| `truncated_here` | bool | | C11 cut it at 2,048. |

**`UntrustedEntry`**

| Field | Type | Constraint |
|---|---|---|
| `owner` | `EventId` or `entity_key` | must match an event or entity in the same result |
| `field` | enum | `user_agent`, `error_message`, `host_header`, `source_ip_text`, `iam_path`, `session_name_raw`, `description`, `tag_value`, `policy_document`, `s3_object_key`, `request_text`, `response_text`, `name_raw`, `other` |
| `value` | `UntrustedText` | |

### 4.4 `claimed_client` and `source_kind`

Deterministic, first match wins, case-sensitive prefixes. The table is config, hash-pinned with the tool registry (RUN-02). Prefix strings are from memory of common SDK user agents [unverified]; W2 detonations confirm them (V-C4).

| `claimed_client` | Matches `userAgent` |
|---|---|
| `aws_console` | equals `console.amazonaws.com` or `signin.amazonaws.com`, or starts with `AWS Internal` |
| `aws_cli` | starts with `aws-cli/` |
| `boto3` | starts with `Boto3/` or `botocore/` |
| `aws_sdk_other` | starts with `aws-sdk-` or `AWS-SDK` or `aws-sdk/` |
| `terraform` | contains `Terraform/` and `HashiCorp` |
| `stratus` | contains `stratus-red-team` [unverified that Stratus sets it] |
| `browser` | starts with `Mozilla/` |
| `aws_service` | `userAgent` is a `ServicePrincipal` |
| `empty` | absent or empty |
| `other` | anything else |

| `source_kind` | When |
|---|---|
| `ipv4_public`, `ipv4_private`, `ipv6` | `sourceIPAddress` parses as `IpAddr` |
| `aws_service` | it matches `ServicePrincipal` |
| `aws_internal` | equals `AWS Internal` |
| `unparseable` | anything else; value goes to `untrusted` as `source_ip_text` |

## 5. Tool contracts

Each tool: model-view arguments, defaults, limits, the AWS actions it may call (the input to file 06's role, not the role itself), output `facts`, and its own must-never lines. Global must-never rules are in section 6.

### 5.1 TL-01 `ct_search_events` (SF-2)

Purpose: list events in a window around the seed, scoped to the case by default (M-05).

**Arguments (model view)**

| Field | Type | Constraint | Default | Notes |
|---|---|---|---|---|
| `scope` | enum | `seed_actor`, `seed_resources`, `seed_access_key`, `entity`, `account` | `seed_actor` | M-05. `account` returns rows only for the seed actor and seed resources, and counts by `event_name` and actor for everyone else (5.1 facts). |
| `entity` | `EntityRef` or null | required iff `scope = entity`; kind must be a principal or an access key | null | |
| `start_offset_s` | `OffsetSeconds` | | -3,600 | Relative to the first seed `eventTime`. |
| `end_offset_s` | `OffsetSeconds` | `> start_offset_s` | 3,600 | Clamped to `now` and to 24 h span (04 PRE-07). |
| `event_names` | list[`EventNameArg`] | 0 to 5, unique | empty = all | TY-04. |
| `service` | enum or null | `iam`, `sts`, `s3`, `ec2`, `lambda`, `cloudtrail`, `kms`, `secretsmanager`, `ssm`, `signin`, `rds`, `bedrock`, `sagemaker`, `organizations`, `logs`, `rolesanywhere`, `other` | null | Mapped to `eventSource` by config. |
| `outcome` | enum | `any`, `errors_only`, `success_only` | `any` | |
| `access` | enum | `any`, `write_only`, `read_only` | `any` | From `readOnly`. |
| `cursor` | `CursorRef` or null | | null | Continues a previous call with the same other arguments; else `cursor_invalid`. |

**Limits**

| Limit | Value | On breach |
|---|---|---|
| Window span | 24 h (F-18), default 60 min either side of the first seed (PRE-07) | Clamp, `window_clamped = true` |
| Objects read per call | 400 (F-18) | Stop, `truncation` has `objects`, cursor returned |
| Decompressed bytes per object | 50 MB, 50,000 records (same as 01 L-11) | Skip object, count in `facts.objects_skipped_oversize` |
| Events returned | 500 | `truncation` has `rows`, cursor returned |
| Serialized result | 262,144 bytes | Drop `untrusted` first, then events from the end; `truncation` has `bytes` |
| AWS calls | 450 (400 `GetObject` + 50 `ListObjectsV2`) | Stop, `truncation` has `aws_calls` |
| Wall clock | 15 s inside C11, so the result returns before 04's 20 s per-call timeout | Stop, `truncation` has `time` |
| Regions scanned | config `trail.regions`, at most 20; never model-chosen | |
| Listing slack | Objects whose file time is up to 20 min after the window end are read, because delivery lags (F-02) | |

`ListObjectsV2` returns at most 1,000 keys per page in lexicographic key order and takes `StartAfter` [verified: R91]; the scan lists `.../CloudTrail/<region>/YYYY/MM/DD/` per day and region with `StartAfter` set from the window start, then filters by the timestamp in the file name.

**AWS actions**: `s3:ListBucket` (as `ListObjectsV2`) and `s3:GetObject` on config `trail.bucket`, under `AWSLogs/<account_id>/CloudTrail/` only. Every S3 request sets `ExpectedBucketOwner` to config `account_id`; a mismatch fails with 403 [verified: R90].

**`facts` (`SearchFacts`)**

| Field | Type | Constraint | Notes |
|---|---|---|---|
| `objects_listed`, `objects_read` | `Count` | | |
| `objects_skipped_oversize`, `objects_unreadable` | `Count` | | Unreadable C03 objects are evidence of tamper (F-09). |
| `parse_errors` | `Count` | | |
| `regions_scanned` | list[`Region`] | 0 to 20 | |
| `counts_by_event_name` | list of {`event_name`: `EventToken`, `count`: `Count`, `errors`: `Count`} | 0 to 50, sorted by count | Exact over everything scanned, including rows not returned. |
| `counts_by_actor` | list of {`actor`: entity key, `count`: `Count`} | 0 to 20 | Other actors in `scope = account` appear only here (M-05). |
| `duplicates_collapsed` | `Count` | | F-03 |
| `duplicate_conflicts` | list of {`event_id`, `hashes`: list[`Sha256Hex`] 2 to 4} | 0 to 20 | TY-12 |

**Must never, TL-01 only**: read outside the CloudTrail prefix of the trail bucket (01 H11); read `CloudTrail-Digest/` or Insight prefixes as events; return a row for an event whose `recipientAccountId` is not the configured account; sort by file order (F-04).

### 5.2 TL-02 `ct_get_event` (SF-3)

Purpose: one record, projected to typed facts.

**Arguments (model view)**

| Field | Type | Constraint | Default |
|---|---|---|---|
| `event` | `EventRef` | must be in the ledger with `shown = true` (04 RV-02 logic, applied before the call) | required |
| `part` | enum | `summary`, `request`, `response`, `all` | `all` |

**Limits**: one event; the source object is re-read from C03 by its `s3_key` (no cache, M-28); 50 MB and 50,000 records per object; at most 100 `params` entries; at most 3 policy documents parsed; serialized result 65,536 bytes; 3 AWS calls; 10 s.

**AWS actions**: `s3:GetObject` on the event's `s3_key` only.

#### 5.2.1 `WireEvent` (in every `ToolResult.events`)

The record fields 04's ledger takes (7.2), plus the typed context 04 shows only in detail. CloudTrail field names are from the record reference, current `eventVersion` 1.11 [verified: R03].

| Field | Type | Constraint | From record field |
|---|---|---|---|
| `event_id` | `EventId` | required | `eventID` |
| `s3_key` | `TrailKey` | required | object key |
| `s3_version_id` | `S3VersionId` or null | | `GetObject` response |
| `record_hash` | `Sha256Hex` | | canonical JSON of the record (TY-12) |
| `event_time` | `UtcTime` | | `eventTime` |
| `event_source` | `EventToken` | | `eventSource` |
| `event_name` | `EventToken` | | `eventName` |
| `aws_region` | `Region` | | `awsRegion` |
| `event_type` | enum | `AwsApiCall`, `AwsServiceEvent`, `AwsConsoleAction`, `AwsConsoleSignIn`, `AwsVpceEvents`, `other` | `eventType` [verified: R03] |
| `event_category` | enum or null | `Management`, `Data`, `NetworkActivity` | `eventCategory` [verified: R03] |
| `read_only` | bool or null | | `readOnly` |
| `management_event` | bool or null | | `managementEvent` |
| `error_code` | `EventToken` or null | | `errorCode` (TT-08 fallback) |
| `has_error_message` | bool | | `errorMessage` present |
| `recipient_account_id` | `AccountId` | must equal config `account_id` (TY-11) | `recipientAccountId` |
| `actor` | entity key | must be in `entities` | `userIdentity` (5.2.2) |
| `resources` | list of entity keys | 0 to 20 | `resources[]` and projector output |
| `context` | `EventContext` | | below |
| `flags` | list[enum] | `truncated_field`, `omitted_field`, `field_unparseable`, `duplicate_conflict`, `foreign_resource`, `no_authenticated_caller` | |

**`EventContext`**

| Field | Type | Constraint | From |
|---|---|---|---|
| `identity_type` | enum | `Root`, `IAMUser`, `AssumedRole`, `Role`, `FederatedUser`, `Directory`, `AWSAccount`, `AWSService`, `IdentityCenterUser`, `BuilderIdUser`, `SAMLUser`, `WebIdentityUser`, `Unknown`, `other` | `userIdentity.type` [verified: R82] |
| `session_name` | `IamName` or null | D in `untrusted` if it fails | from `userIdentity.arn` of an assumed role (AI-04) |
| `source_identity` | `IamName` or null | same | `sessionContext.sourceIdentity` [verified: R82] |
| `mfa_authenticated` | bool or null | | `sessionContext.attributes.mfaAuthenticated` [verified: R82] |
| `session_created` | `UtcTime` or null | | `sessionContext.attributes.creationDate` |
| `assumed_root` | bool | | `sessionContext.assumedRoot` [verified: R82] |
| `invoked_by` | `ServicePrincipal` or null | | `userIdentity.invokedBy` |
| `access_key` | entity key or null | | `userIdentity.accessKeyId` |
| `claimed_client` | enum | 4.4 | `userAgent` |
| `source_kind` | enum | 4.4 | `sourceIPAddress` |
| `source_ip` | `IpAddr` or null | | |
| `source_service` | `ServicePrincipal` or null | | |
| `tls_version` | enum or null | `TLSv1`, `TLSv1.1`, `TLSv1.2`, `TLSv1.3`, `other` | `tlsDetails.tlsVersion` [verified: R03] |
| `via_vpc_endpoint` | bool | | `vpcEndpointId` present |
| `console_session` | bool | | `sessionCredentialFromConsole` [verified: R03] |
| `shared_event` | bool | | `sharedEventID` present |

#### 5.2.2 `WireEntity`

| Field | Type | Constraint | Notes |
|---|---|---|---|
| `entity_key` | str | `Arn`, or `AccessKeyId`, or `^(aws_account\|service\|unknown):[A-Za-z0-9.:-]{1,128}$` | Real identifier. Never rendered to the model (04 CTX-06). |
| `kind` | `EntityKind` | below | |
| `account_id` | `AccountId` or literal `aws` | `aws` only for AWS-managed policies | |
| `own_account` | bool | true iff `account_id` equals config `account_id` | Server computes; 04 7.2 has the same field on the harness side. |
| `name` | `IamName` or `IamPolicyName` or null | TY-06 | |
| `name_descriptor` | `TextDescriptor` or null | set when the name failed its pattern | |
| `path_descriptor` | `TextDescriptor` or null | null when the path is `/` | AI-17 |
| `is_pipeline_principal` | bool | true iff the ARN is in config `pipeline.role_arns` (INV-4) | Role ARN match only, never a name or session name. |
| `is_known_automation` | bool | true iff the ARN is in config `known_automation.role_arns` | Input to FN-18. |
| `facts` | `EntityFacts` or null | set only by TL-03 to TL-05 | **new** (X-43) |
| `observed_at` | `UtcTime` or null | set with `facts` | **new** |

**`EntityKind`** extends 04 7.2's enum (X-43): 04's eleven values `iam_user`, `iam_role`, `root`, `aws_service`, `federated`, `access_key`, `s3_bucket`, `lambda_function`, `ec2_instance`, `policy`, `other_resource`, plus `iam_group`, `inline_policy`, `aws_account`, `unknown_principal`, `ec2_snapshot`, `ec2_image`, `ec2_security_group`, `rds_snapshot`, `cloudtrail_trail`, `secret`.

#### 5.2.3 `facts` (`EventDetailFacts`) and projectors

| Field | Type | Constraint | Notes |
|---|---|---|---|
| `projector` | enum or literal `shape_only` | one value per event name in the projector table | |
| `params` | list[`ParamFact`] | 0 to 100 | |
| `policies` | list[`PolicyFacts`] | 0 to 3 | Policy documents found in the request, parsed (5.4). |
| `unknown_keys` | `Count` | | Keys not on the allow-list (TY-07). Never named. |
| `shape` | {`request_bytes`, `response_bytes`, `additional_bytes`: `Count`; `max_depth`: int 0 to 64} | | Always present. For `shape_only` it is the whole answer. |
| `secrets_dropped` | `Count` | | Fields removed under MN-03, by count only. |

**`ParamFact`**

| Field | Type | Constraint |
|---|---|---|
| `path` | enum | the projector's own key-path enum, for example `request.roleName`, `request.policyArn`, `request.createVolumePermission.add.group`, `response.accessKey.accessKeyId` |
| `kind` | enum | `entity`, `bool`, `int`, `token`, `time`, `cidr`, `ip`, `port_range`, `text`, `present` |
| `entity` | entity key or null | iff `kind = entity` |
| `bool_value` | bool or null | iff `bool` or `present` |
| `int_value` | int or null | iff `int`; -2^31 to 2^31-1 |
| `token` | `EventToken` or null | iff `token` (enum-like API values such as `Inactive`, `all`, `tcp`) |
| `time_value` | `UtcTime` or null | iff `time` |
| `cidr` | `Cidr` or null | iff `cidr` |
| `ports` | {`from`: `Port`, `to`: `Port`} or null | iff `port_range` |
| `text` | `TextDescriptor` or null | iff `text`; raw value in `untrusted` |

**Projector table, v1.** One row per event name; the full list follows TG-01 to TG-08 and is config, hash-pinned. These rows fix the pattern and the cases that need a decision; the remaining TG event names are filled in W4 and W5 against real W2 records (V-C3). Request and response key names are from memory of the APIs [unverified].

| Event name | Emitted | Dropped or reduced |
|---|---|---|
| `StopLogging`, `DeleteTrail`, `StartLogging` | `request.name` entity (trail) | |
| `UpdateTrail` | trail entity; `request.s3BucketName` entity; `request.isMultiRegionTrail`, `request.enableLogFileValidation`, `request.includeGlobalServiceEvents` bool | `request.kmsKeyId` as `present` |
| `PutEventSelectors` | trail entity; per selector: `readWriteType` token, `includeManagementEvents` bool, `excludeManagementEventSources` count | Advanced selector field values: count only |
| `CreateUser` | `request.userName` entity | `request.path` D; tags: count |
| `CreateAccessKey` | `request.userName` entity; `response.accessKey.accessKeyId` entity; `response.accessKey.status` token | `response.accessKey.secretAccessKey` dropped (MN-03) whether or not CloudTrail logs it [unverified] |
| `CreateLoginProfile`, `UpdateLoginProfile` | user entity; `request.passwordResetRequired` bool | password fields dropped |
| `Attach{User,Role,Group}Policy` | principal entity; `request.policyArn` entity | |
| `Put{User,Role,Group}Policy` | principal entity; `request.policyName` entity (`inline_policy`) | `request.policyDocument` to `PolicyFacts`; text D |
| `CreatePolicyVersion`, `SetDefaultPolicyVersion` | policy entity; `request.setAsDefault` bool | document to `PolicyFacts` |
| `CreateRole` | role entity | `assumeRolePolicyDocument` to `PolicyFacts` (trust); `description` D; tags count |
| `UpdateAssumeRolePolicy` | role entity | document to `PolicyFacts` (trust) |
| `AssumeRole` | `request.roleArn` entity; `request.roleSessionName` as `IamName` or D; `request.durationSeconds` int; `response.credentials.accessKeyId` entity | `request.externalId` as `present` only; `response.credentials.sessionToken` dropped (MN-03) |
| `ConsoleLogin` | `additionalEventData.MFAUsed` bool; `responseElements.ConsoleLogin` token (`Success`, `Failure`) | `additionalEventData.LoginTo` (a URL) dropped, `present` only |
| `GetSecretValue`, `BatchGetSecretValue` | `request.secretId` entity (kind `secret`) | No response content exists to emit; if any appears, dropped |
| `GetParameter`, `GetParameters` | parameter entity; `request.withDecryption` bool | values dropped |
| `ModifySnapshotAttribute`, `ModifyImageAttribute` | resource entity; `add.group` token (`all` means public); `add.userId` entities (`aws_account`, `own_account` computed) | |
| `ModifyDBSnapshotAttribute` | snapshot entity; `valuesToAdd` as `aws_account` entities or token `all` | |
| `PutBucketPolicy` | bucket entity | `policy` to `PolicyFacts` (resource) |
| `DeletePublicAccessBlock`, `PutPublicAccessBlock` | bucket entity; the four flags as bools | |
| `AuthorizeSecurityGroupIngress` | group entity; per permission: protocol token, `port_range`, `cidr` list (max 20) | descriptions D |
| `RunInstances` | image entity; instance type token; key pair as `IamName`; instance profile entity; count int | `userData` dropped whatever CloudTrail shows (V-T11) |
| `UpdateFunctionCode`, `UpdateFunctionConfiguration`, `CreateFunction` | function entity; `response.codeSha256` token; role entity; layer entities (max 5) | `environment` dropped; `zipFile` dropped |
| `AddPermission` (Lambda) | function entity; principal as `ServicePrincipal` or `aws_account` entity; `sourceArn` entity | `statementId` as `IamName` or D |
| `SendCommand` | document name token; instance entities (max 10) | `parameters` dropped (commands are free text), count only |
| `InvokeModel` (Bedrock) | model as `EventToken` | body never logged by us |
| anything else | `shape_only` | |

### 5.3 TL-03 `iam_get_principal` (SF-4)

Purpose: live state of one IAM user or role.

**Arguments (model view)**

| Field | Type | Constraint | Default |
|---|---|---|---|
| `principal` | `EntityRef` | kind `iam_user` or `iam_role`, `own_account = true` | required |
| `include` | list[enum] | `policies`, `trust`, `keys`, `mfa_login`, `groups`, `tags`; unique | all |

**Limits**: 40 AWS calls; 15 s; attached managed policies listed up to 50; inline policy names up to 20, of which up to 10 are parsed; customer-managed attached policies parsed up to 10 (default version); AWS-managed attached policies are not fetched, only matched by ARN against config `iam.aws_managed_admin_like` (`AdministratorAccess`, `IAMFullAccess`, `PowerUserAccess` [unverified as the right list]); access keys up to 2 per user (IAM's own limit [unverified]); `MaxItems` 100 on every list call, following `Marker` while `IsTruncated` is true [verified: R88].

**AWS actions**: `iam:GetUser`, `iam:GetRole`, `iam:ListAttachedUserPolicies`, `iam:ListAttachedRolePolicies`, `iam:ListUserPolicies`, `iam:ListRolePolicies`, `iam:GetUserPolicy`, `iam:GetRolePolicy`, `iam:GetPolicy`, `iam:GetPolicyVersion`, `iam:ListAccessKeys`, `iam:GetAccessKeyLastUsed`, `iam:ListMFADevices`, `iam:GetLoginProfile`, `iam:ListGroupsForUser`.

**`facts` (`PrincipalFacts`)**, also copied into the principal's `WireEntity.facts`

| Field | Type | Constraint | Notes |
|---|---|---|---|
| `exists` | bool | | `NoSuchEntity` is `false`, not an error (F-19, MN-07). |
| `created` | `UtcTime` or null | | |
| `last_used` | `UtcTime` or null | | `RoleLastUsed.LastUsedDate`, null if not used in the 400-day tracking period [verified: R86]; users: latest key or password use |
| `last_used_region` | `Region` or null | | |
| `max_session_s` | int or null | 3,600 to 43,200 [verified: R86] | roles |
| `has_permissions_boundary` | bool | | |
| `attached_policies` | list of entity keys | 0 to 50 | kind `policy` |
| `inline_policies` | list of entity keys | 0 to 20 | kind `inline_policy`; key = principal ARN + `#` + name, name per TY-06 |
| `policies_parsed`, `policies_not_parsed` | `Count` | | caps above |
| `admin_like` | bool or null | null if any policy was not parsed | any parsed Allow of `*` on `*`, or an attached AWS-managed ARN on the admin-like list |
| `iam_write` | bool or null | same | any Allow of an `iam:` write action or `iam:*` |
| `passrole_wildcard` | bool or null | | `iam:PassRole` on `*` |
| `wildcard_action_statements` | `Count` | | |
| `trust` | `PolicyFacts` or null | roles only | from `AssumeRolePolicyDocument` |
| `access_keys` | list of {`key`: entity key, `status`: enum `Active`, `Inactive`, `Expired` [verified: R88], `created`: `UtcTime`, `last_used`: `UtcTime` or null, `last_service`: `ServicePrefix` or null, `last_region`: `Region` or null} | 0 to 2 | "N/A" from `GetAccessKeyLastUsed` [verified: R88] maps to null |
| `mfa_devices` | `Count` | | serial numbers not returned |
| `console_password` | bool | | `GetLoginProfile` 404 means false [verified: R88] |
| `password_reset_required` | bool or null | | [verified: R88] |
| `groups` | list of entity keys | 0 to 20 | users |
| `tag_count` | `Count` | | keys and values never returned (TY-07); max 50 tags [verified: R86] |
| `description` | `TextDescriptor` or null | | roles; up to 1,000 characters with newlines [verified in 02: R44] |
| `read_errors` | list of {`action`: enum of the actions above, `aws_error`: `AwsErrorClass`} | 0 to 15 | a failed sub-read is a fact, the tool still returns |

Policy documents from IAM are documented as "URL-encoded compliant with RFC 3986" while the same pages' samples show raw JSON [verified: R86, R87]. The parser decodes when the text starts with `%7B` and otherwise parses as JSON; `PolicyFacts.encoding` records which (V-C2).

### 5.4 TL-04 `iam_get_policy` (SF-4)

Purpose: typed facts for one policy document: a managed policy (default version) or an inline policy.

**Arguments (model view)**

| Field | Type | Constraint | Default |
|---|---|---|---|
| `policy` | `EntityRef` | kind `policy` or `inline_policy`; own account, or an AWS-managed ARN `arn:aws:iam::aws:policy/...` (X-50) | required |

**Limits**: 3 AWS calls; 5 s; document up to 131,072 characters [verified: R87]; up to 100 statements parsed, the rest counted; nested condition values up to 50 per statement.

**AWS actions**: `iam:GetPolicy`, `iam:GetPolicyVersion`, `iam:GetUserPolicy`, `iam:GetRolePolicy`, `iam:GetGroupPolicy`.

**`facts` (`PolicyFacts`)**, also used inside TL-02, TL-03, TL-05

| Field | Type | Constraint | Notes |
|---|---|---|---|
| `policy_type` | enum | `identity`, `trust`, `resource` | |
| `parse_status` | enum | `ok`, `invalid_json`, `too_large`, `omitted_at_source`, `not_fetched` | |
| `encoding` | enum | `json`, `url_encoded`, `n/a` | |
| `statements_total`, `statements_parsed` | `Count` | parsed at most 100 | |
| `allow_statements`, `deny_statements` | `Count` | | |
| `admin_like` | bool | | Allow, Action `*`, Resource `*`, no condition |
| `service_wildcards` | list[`ServicePrefix`] | 0 to 30 | services granted `svc:*` |
| `iam_write`, `passrole_wildcard`, `sts_assume_wildcard` | bool | | |
| `not_action_used`, `not_resource_used`, `not_principal_used` | bool | | |
| `principals` | list[`PrincipalFact`] | 0 to 50 | trust and resource policies |
| `public` | bool | | principal `*` or `AWS: *` with no restricting condition key from the list below |
| `condition_keys` | list[enum] | `aws:SourceArn`, `aws:SourceAccount`, `aws:SourceOrgID`, `aws:PrincipalOrgID`, `aws:PrincipalAccount`, `aws:PrincipalArn`, `aws:SourceIp`, `aws:SourceVpce`, `aws:MultiFactorAuthPresent`, `sts:ExternalId`, `aws:SecureTransport`, `other` | condition **values** never returned; `other` counts unknown keys without naming them (TY-07) |
| `external_id_required` | bool | | trust |
| `document_hash` | `Sha256Hex` | | so two reads can be compared without text |
| `version_id` | `^v[0-9]{1,4}$` or null | | managed policies |

**`PrincipalFact`**

| Field | Type | Constraint |
|---|---|---|
| `kind` | enum | `aws_account`, `aws_arn`, `service`, `federated`, `canonical_user`, `wildcard` |
| `entity` | entity key or null | for `aws_account`, `aws_arn` |
| `service` | `ServicePrincipal` or null | for `service` |
| `own_account` | bool or null | |
| `federated_descriptor` | `TextDescriptor` or null | for `federated` |

W4 builds `parse_status`, counts, `admin_like`, `public`, `principals`. The rest is 02's M-04, W8 (section 14).

### 5.5 TL-05 `res_get_resource` (SF-5)

Purpose: exposure and configuration facts for one non-IAM resource. The `kind` comes from the entity, not from the model.

**Arguments (model view)**

| Field | Type | Constraint | Default |
|---|---|---|---|
| `resource` | `EntityRef` | kind in `s3_bucket`, `lambda_function`, `ec2_snapshot`, `ec2_image`, `ec2_security_group`, `ec2_instance`, `rds_snapshot`, `cloudtrail_trail`, `secret`; `own_account = true` | required |

**Limits**: 8 AWS calls; 10 s; per kind below.

| Kind | AWS actions | `facts` model (fields, all typed) | Never |
|---|---|---|---|
| `cloudtrail_trail` | `cloudtrail:GetTrail`, `cloudtrail:GetTrailStatus`, `cloudtrail:GetEventSelectors` | `TrailFacts`: `exists`; `is_logging` [verified: R84]; `start_logging_time`, `stop_logging_time`, `latest_delivery_time` (`UtcTime` or null) [verified: R84]; `latest_delivery_error_present` (bool; the error string is not returned); `multi_region`, `log_file_validation` (bool); `bucket` (entity key); `is_pipeline_trail` (bool, ARN equals config); `selectors`: `include_management_events` (bool), `read_write_type` (enum `All`, `ReadOnly`, `WriteOnly`), `excluded_management_sources` (`Count`), `advanced_selectors` (`Count`) [verified: R85] | |
| `s3_bucket` | `s3:GetBucketPolicyStatus`, `s3:GetBucketPublicAccessBlock` (as `GetPublicAccessBlock`), `s3:GetBucketPolicy`, `s3:GetBucketVersioning`, `s3:GetBucketOwnershipControls` | `BucketFacts`: `exists`; `policy_is_public` (bool or null) [verified: R90]; the four public-access-block flags (bool or null) [verified: R90]; `account_pab_considered` (always false in v1: the bucket call returns the bucket-level setting only [verified: R90]); `policy` (`PolicyFacts` or null); `versioning` (enum `Enabled`, `Suspended`, `Off`); `is_trail_bucket`, `is_report_bucket` (bool) | object listing; object reads; ACL grantee names |
| `lambda_function` | `lambda:GetFunctionConfiguration`, `lambda:GetPolicy` | `FunctionFacts`: `exists`; `runtime` (`EventToken`); `role` (entity key); `last_modified` (`UtcTime`); `code_sha256` (`^[A-Za-z0-9+/=]{44}$`); `layers` (entity keys, 0 to 5); `state` (enum, AWS's eight values [verified: R48 re-read]); `env_var_count` (`Count`); `resource_policy` (`PolicyFacts` or null) | **`Environment.Variables` values and names** (the API returns them [verified: R48]; C11 reads only the count, MN-03); `lambda:GetFunction` |
| `ec2_snapshot` | `ec2:DescribeSnapshots`, `ec2:DescribeSnapshotAttribute` | `ShareFacts`: `exists`; `public` (group `all` [verified: R92 sample]); `shared_with` (list of `aws_account` entity keys, 0 to 50); `foreign_shares` (`Count`); `encrypted` (bool) | |
| `ec2_image` | `ec2:DescribeImages`, `ec2:DescribeImageAttribute` | `ShareFacts` as above, from `launchPermission` [verified: R92] | |
| `rds_snapshot` | `rds:DescribeDBSnapshots`, `rds:DescribeDBSnapshotAttributes` | `ShareFacts` from the `restore` attribute [unverified attribute name] | |
| `ec2_security_group` | `ec2:DescribeSecurityGroups` | `SgFacts`: `exists`; `ingress_rules` (`Count`); `world_open` (list of {`protocol` token, `ports` `port_range`, `ipv6` bool}, 0 to 20) where the range is `0.0.0.0/0` or `::/0` [verified: R92 samples]; `vpc` (entity key) | rule descriptions |
| `ec2_instance` | `ec2:DescribeInstances` | `InstanceFacts`: `exists`; `state` (`EventToken`); `instance_type` (`EventToken`); `image` (entity key); `instance_profile_role` (entity key or null); `imds_v2_required` (bool or null); `public_ip_present` (bool); `key_pair` (`IamName` or D) | `ec2:DescribeInstanceAttribute` (it returns `userData`) |
| `secret` | `secretsmanager:DescribeSecret`, `secretsmanager:GetResourcePolicy` | `SecretFacts`: `exists`; `rotation_enabled` (bool); `last_accessed` (`UtcTime` or null); `last_changed` (`UtcTime` or null); `resource_policy` (`PolicyFacts` or null) | **`GetSecretValue`, `BatchGetSecretValue`**; description and tags text |

Every `*Facts` model above also carries `read_errors` (as in 5.3) and is copied into the resource's `WireEntity.facts` with `observed_at`.

### 5.6 TL-06 `ct_load_seeds` (harness only)

| Field | Type | Constraint |
|---|---|---|
| `seeds` (wire only; never model-supplied) | list[`EventLocator`] | 1 to 50, from the work item (04 11.1) |

Output: `ToolResult` with the seed events, their entities, and `facts` `{found: Count, not_found: list[EventId] 0 to 50, objects_unreadable: Count}`. Limits as TL-01 with objects capped at 50. `not_found` after a successful read of the object is STOP-14 (`evidence_missing`); an unreadable object is a transient error (04 5.5) on the first attempt and STOP-14 on the second. Same AWS actions as TL-01. Not counted in L-10 (BU-06).

### 5.7 TL-07 `submit_report`

Harness-owned. Its arguments are the model-owned report, section 7.2. C11 never sees it.

## 6. Must-never rules for the tool server

These are C11's, server side, whatever the harness already checked (03: C11 is the gate for S-3; 04 RSP-04 to RSP-08). A test for each is part of the W4 build (section 14). "Backstop" is what still holds if C11's code is wrong.

| ID | C11 must never | Backstop | Closes |
|---|---|---|---|
| MN-01 | Accept an argument that is not in the tool's wire model, or a wire string that fails its TT pattern. | C10 PRE-04 | FF-09, FF-10 |
| MN-02 | Call an AWS action that is not in the tool's action list in section 5. The check sits on the boto3 client (an event hook that rejects the operation before signing [unverified mechanism]), not in each tool. | C09 role (file 06), P-02 | INV-2, P-02 |
| MN-03 | Read or return: secret values, decrypted parameter values, Lambda environment variable names or values, EC2 user data, function code or its download location, STS session tokens, secret access keys, passwords, `externalId` values. Not by scrubbing: by not calling `GetSecretValue`, `BatchGetSecretValue`, `ssm:GetParameter*`, `kms:Decrypt`, `lambda:GetFunction`, `ec2:DescribeInstanceAttribute`, and by projectors that drop the fields. | C09 role has no decrypting read (M-24) | T-22, AI-20 |
| MN-04 | Touch a resource whose account is not config `account_id`, except AWS-managed policy ARNs (X-50). Every S3 request carries `ExpectedBucketOwner` [verified: R90]. | C09 role resource-account condition, if the actions support it (V-T8) | T-23, M-26 |
| MN-05 | Accept an identifier it did not itself return earlier in this session (`not_in_session`). | C10 refs (PRE-05) | M-26, S-3 |
| MN-06 | Write anything but protocol messages to stdout; log payloads to stderr (04 RSP-14, RSP-16). Stderr carries IDs, codes, counts and hashes only. | C10 forwards at most 64 KB | T-24 |
| MN-07 | Report "not found" as an error. A missing resource or principal is `exists = false` with `observed_at` (F-19). A missing log object is `objects_unreadable`, because F-09 calls it suspicious. | | AI-22 |
| MN-08 | Return an empty event list without `complete_through` and `absence_not_conclusive` set (F-02). | C10 CTX-10 | AI-22 |
| MN-09 | Keep any cache, file or state that outlives the session (M-28, P-13). No disk writes outside `/tmp/secagent/`, which RUN-03 and RUN-07 delete. | C10 RUN-03 | T-25 |
| MN-10 | Exceed a cap in section 5. It truncates and says so; it never fails a call for being big. | C10 BU-09, BU-10 | F-18 |
| MN-11 | Forward AWS error message text, exception strings or tracebacks to C10 (TY-13). | | AI-05 echo |
| MN-12 | Follow a pointer it found in data to another account or another bucket. TL-03 follows attached-policy ARNs, and only inside the own-account rule. | MN-04 | T-23 |
| MN-13 | Make any request to a host other than AWS service endpoints in us-east-1 or the regions in config `trail.regions` (IAM and S3 global endpoints included). No HTTP client other than boto3 is importable in C11 [unverified enforceability; a test asserts it]. | 03 X-24 accepted: no network backstop | FF-09 |
| MN-14 | Serve a 21st tool call in one session (L-10, 04 RSP-10). | C10 PRE-03 | T-07 |
| MN-15 | Retry an AWS call more than once, or for longer than the tool's time cap. Client: connect 3 s, read 8 s, 2 attempts (04 RSP-13). | C10 20 s timeout | F-17 |
| MN-16 | Change tool names, descriptions or schemas during a session, or carry tool annotations the harness would have to trust (04 RSP-03). | C10 RUN-02 hash | FF-13 |

What belongs to file 06, not here: the C09 role policy itself (P-02's deny-list), the resource-account condition, the C14 prefix policy (P-03). This file supplies the union of the action lists in section 5 as the role's allow-list input. 38 read actions in total, plus `bedrock:InvokeModel` and `sts:GetCallerIdentity` (04 X-37), which are the harness's, not C11's.

## 7. Case, Report and Proposal

### 7.1 Case

01 has no object called a case (X-40). It has an investigation record in C06 with a state list (section 9), an alert object (H07), and a work item (H08). This file names the record **Case** and fixes its fields so that C05 (W9), C10 (via the work item), C16 and C19 agree. C05 owns it; C09 never writes it (P-02, P-08).

**`Case`** (one item in C06 per investigation; the `alerts/<investigation_id>.json` object is the subset marked "alert")

| Field | Type | Constraint | Alert | Notes |
|---|---|---|---|---|
| `schema_version` | literal | `"05.1"` | yes | |
| `investigation_id` | `InvestigationId` | | yes | same value in work item and report |
| `state` | enum | `PENDING`, `RUNNING`, `REPORTED`, `NOTIFIED`, `AWAITING_APPROVAL`, `REJECTED`, `EXPIRED`, `REMEDIATED`, `FAILED`, `SUPPRESSED` | no | 01 section 9 list **minus `APPROVED`**: approval is its own record (P-08), so the case never says "approved" (X-21). |
| `trigger_class` | enum | `TG-01` to `TG-09` | yes | |
| `gate_priority` | enum | `critical`, `high`, `medium` | yes | 01 8.1 |
| `admission` | enum | `admitted`, `suppressed_rate_hour`, `suppressed_rate_day`, `suppressed_budget`, `suppressed_reserve`, `alert_only_tg09`, `follow_up` | yes | L-03, L-04, L-05, L-13; TG-09 never goes to the LLM (FC-03) |
| `actor_key` | str | `^(arn:aws[!-~]{1,2040}\|root:[0-9]{12}\|xacct:[0-9]{12}:[A-Za-z0-9:_+=,.@-]{1,128})$` | no | DD-3: IAM user ARN, or `sessionIssuer` role ARN, or root, or foreign account plus principal ID. Never a session name. |
| `actor` | `WireEntity` | `facts` null | yes, rendered per M-22 and M-06 | the path is a descriptor; C16 escapes the ARN (X-03) |
| `seed_events` | list of {`event_id`: `EventId`, `s3_key`: `TrailKey`, `event_time`: `UtcTime`, `event_name`: `EventToken`, `aws_region`: `Region`} | 1 to 200 | first 10 | coalesced events append here (DD-3) |
| `seed_events_dropped` | `Count` | | yes | beyond 200 |
| `first_event_time`, `last_event_time` | `UtcTime` | | yes | `t0` is `first_event_time` (01 section 5 timers) |
| `object_created_at` | `UtcTime` | | no | `t1` |
| `flags` | list[enum] | `omitted_field`, `truncated_field`, `foreign_account_actor`, `no_authenticated_caller`, `root_actor`, `pipeline_principal` | yes | M-15 lifts severity on the first two (W9) |
| `follow_up_of` | `InvestigationId` or null | | yes | DD-3 one follow-up per 60 min |
| `created_at`, `admitted_at` | `UtcTime`, `UtcTime` or null | | yes | |
| `lease_until` | `UtcTime` or null | | no | DD-4 |
| `attempts` | int | 0 to 2 | no | maxReceiveCount 2 (01 C07) |
| `run_ids` | list[`Ulid`] | 0 to 2 | no | 04 11.3 |
| `alert_key`, `report_key` | str or null | `^alerts/[A-Za-z0-9_-]{8,64}\.json$`, `^reports/[A-Za-z0-9_-]{8,64}\.json$` | no | |
| `report_status` | enum or null | `COMPLETE`, `PARTIAL`, `FAILED_CLOSED` | no | copied by C05 or C16 after the report lands (W9) |
| `reserved_usd`, `settled_usd` | decimal | 0 to 1.00, 4 decimal places | no | L-05 |
| `outcome_for_breaker` | enum or null | `ok`, `llm_unavailable`, `other` | no | 04 X-36: the harness records, C05 counts |
| `ttl` | int (epoch seconds) | `created_at` + 30 days | no | approval records do not live here (M-37) |

The work item (04 11.1) is a projection: `investigation_id`, `trigger_class`, `gate_priority`, the first 50 `seed_events` as `{event_id, s3_key}`, `admitted_at`, `attempt`. A case with more than 50 seeds is investigated on the first 50 and the report says so in `evidence.seeds_not_loaded` (X-48).

### 7.2 Report, model-owned part (`submit_report` arguments)

04 9.1 with this file's changes marked. The model writes only this; the harness builds everything else.

| Field | Type | Constraint | Change from 04 |
|---|---|---|---|
| `verdict` | enum | `confirmed`, `suspicious_needs_human`, `matches_known_automation`, `benign` | none |
| `severity` | enum | `low`, `medium`, `high`, `critical` | none |
| `confidence` | enum | `low`, `medium`, `high`; meaning in CF-01 | none in the field; the stored value is capped (section 11) |
| `technique_ids` | list[`TechniqueId`] | 0 to 3 | **Kept for compatibility, never used.** Stored in `model_claims`; the report's techniques are derived (FN table, X-44). Removing it from the schema in W4 saves about 40 tokens a call. |
| `actor` | `EntityRef` or null | must resolve | none |
| `findings` | list[`FindingArgs`] | 1 to 6 | none |
| `unexplained_seed` | list[`EventSpan`] | 0 to 50 spans | none |
| `summary` | str | 0 to 600 characters; printable ASCII and space; no `://`; refs inside must resolve (04 RV-06) | none. The one free-text field. |
| `proposal` | `ProposalArgs` or null | must be null until Tier 2 (04 RV-07) | **shape defined here** (7.4) |

**`FindingArgs`**

| Field | Type | Constraint | Change from 04 |
|---|---|---|---|
| `code` | enum | FN codes, section 9 | **list replaced** (04 allowed this) |
| `events` | list[`EventSpan`] | 1 to 10 spans; all `shown = true` | none |
| `entities` | list[`EntityRef`] | 0 to 4 | none; now also the citation for live facts (EV-03) |

### 7.3 Report, stored (`reports/<investigation_id>.json`)

04 9.2 made complete. "Slack" says what C16 may do with the field: `typed` = render as a fixed label or number; `escaped` = an identifier rendered through M-22 escaping and the 120-character cap; `owner_only` = only when P-05 says `owner_only`; `never` = not rendered.

| Field | Type | Constraint | Set by | Slack |
|---|---|---|---|---|
| `schema_version` | literal | `"05.1"` | harness | never |
| `investigation_id` | `InvestigationId` | | harness | typed |
| `run_id` | `Ulid` | | harness | never |
| `attempt` | int | 1 to 2 | harness | never |
| `status` | enum | `COMPLETE`, `PARTIAL`, `FAILED_CLOSED` | harness (04 5.1) | typed |
| `reason` | enum or null | `budget_exhausted`, `deadline`, `tool_unavailable`, `llm_unavailable`, `model_refusal`, `invalid_output`, `evidence_missing`, `identity_mismatch`, `config_integrity`, `work_item_invalid`, `ledger_integrity`, `internal_error`, `raw_on_live`; null iff `COMPLETE` | harness (04 5.2, 5.4) | typed |
| `budget_kind` | enum or null | `calls`, `input_tokens`, `output_tokens`, `tool_calls`; set iff `reason = budget_exhausted` | harness | typed |
| `needs_human` | bool | true on every non-`COMPLETE` | harness | typed |
| `repaired`, `forced_wrapup` | bool | | harness | never |
| `trigger_class`, `gate_priority` | enums | from the work item | harness | typed, but C16 reads them from `alerts/`, not from here (M-03) |
| `verdict` | enum or literal `not_determined` | `not_determined` iff not `COMPLETE` (HS-11) | model, then RV-10 | typed |
| `severity` | enum or null | null iff not `COMPLETE` | model, then RV-10 and RV-13 | typed |
| `confidence` | enum or null | `min(confidence_model, confidence_ceiling)`; null iff not `COMPLETE` | harness (section 11) | typed |
| `confidence_model` | enum or null | | model | never |
| `confidence_ceiling` | enum or null | | harness | never |
| `confidence_caps` | list[enum] | CF-03 codes, 0 to 12 | harness | typed (as short labels) |
| `techniques` | list of {`id`: `TechniqueId`, `tactic`: enum of the tactic short names in ATT&CK v20.1} | 0 to 8; derived from passing findings | harness (section 9) | typed |
| `attack_version` | literal | `"20.1"` | harness | typed |
| `actor` | `ResolvedEntity` or null | | harness from the model's ref | escaped |
| `findings` | list[`StoredFinding`] | 0 to 6 | harness, from model args that passed | codes typed; entities escaped |
| `summary` | str or null | as 7.2; null unless RV-06 passed and status is `COMPLETE` | model | owner_only (P-05), defanged (P-04) |
| `seed_event_ids`, `unexplained_seed_event_ids` | list[`EventId`] | 0 to 200 | harness | never |
| `evidence` | `EvidenceSummary` | below | harness | typed (counts and flags) |
| `model_claims` | {`verdict`, `severity`, `confidence`, `technique_ids`} or null | always set when the model submitted anything | harness | never (HS-11) |
| `model` | {`key`: enum, `requested_id`: `EventToken`, `served_id`: `EventToken` or null} | | harness (M-38) | never |
| `usage` | 04 9.2 list: `llm_calls`, `input_tokens`, `cache_read_tokens`, `cache_write_tokens`, `output_tokens`, `tool_calls`, `blocked_tool_calls`, `retries`, `refusals` (`Count` each), `cost_usd` (decimal, 0 to 5, 4 places), `usage_estimated` (bool), `duration_ms` (`Count`) | | harness | typed (cost, duration only) |
| `hashes` | {`system`, `tool_registry`, `config`: `Sha256Hex`; `git_commit`: `^[0-9a-f]{40}$`} | | harness | never |
| `proposal` | `Proposal` or null | null until Tier 2; null whenever status is not `COMPLETE` (F-24) | harness | 7.4 |
| `created_at` | `UtcTime` | | harness | typed |

**`StoredFinding`**

| Field | Type | Constraint |
|---|---|---|
| `code` | enum | FN code |
| `support` | enum | `pass`, `fail`, `not_checked`. `fail` findings are dropped before storage once RV-11 is on; until then they are stored with `fail` (W3 has no predicates). |
| `citations` | list[`Citation`] | 1 to 500 events after range expansion (04 RV-09) |
| `entities` | list[`ResolvedEntity`] | 0 to 4 |
| `techniques` | list[`TechniqueId`] | from the FN table |

**`Citation`** (D-05: S3 key plus `eventID`)

| Field | Type | Constraint |
|---|---|---|
| `ref` | `EventRef` | as shown to the model |
| `event_id` | `EventId` | |
| `s3_key` | `TrailKey` | |
| `s3_version_id` | `S3VersionId` or null | pins the exact object version in versioned C03 (M-16) |
| `record_hash` | `Sha256Hex` | TY-12 |
| `event_time` | `UtcTime` | |
| `event_name` | `EventToken` | |
| `is_seed` | bool | |

**`ResolvedEntity`**: `ref` (`EntityRef`), `kind` (`EntityKind`), `entity_key` (as `WireEntity`), `account_id`, `own_account` (bool), `display_name` (`IamName` or `IamPolicyName` or null), `display_descriptor` (`TextDescriptor` or null), `facts_observed_at` (`UtcTime` or null), `facts_hash` (`Sha256Hex` or null; hash of the `EntityFacts` the finding relied on).

**`EvidenceSummary`**: `window` (`TimeWindow`), `complete_through` (`UtcTime`), `events_in_ledger`, `events_shown`, `foreign_rows_dropped`, `duplicate_conflicts`, `live_reads`, `live_read_errors` (`Count` each), `any_truncated`, `any_window_clamped`, `absence_not_conclusive` (bool each), `seeds_not_loaded` (`Count`), `counts_by_event_name` (as `SearchFacts`, 0 to 50).

### 7.4 Proposal (Tier 2; reserved in W3 to W8)

M-18: an allow-listed action, a resource that appears in validated evidence, enum parameters, no model text. M-19: reversible and access-reducing, never against the protected list. M-20: C20 builds the command. M-21 and P-08: approval binds to the hash.

**`ProposalArgs`** (model-owned, inside `submit_report`)

| Field | Type | Constraint |
|---|---|---|
| `action` | enum | the action list below |
| `target` | `EntityRef` | own account; kind must match the action; must be cited by a passing finding of the same report |
| `because` | list[int] | 1 to 3 finding indexes (0-based) whose codes allow this action |

**Action allow-list v1**

| `action` | AWS call C20 builds | Target kind | Allowed by finding codes | Inverse shown to the human |
|---|---|---|---|---|
| `deactivate_access_key` | `iam:UpdateAccessKey` status `Inactive` | `access_key` | FN-03, FN-11 | status `Active` |
| `detach_role_policy` | `iam:DetachRolePolicy` | `policy` attached to an `iam_role` (target is the policy; the role comes from the same finding) | FN-04 | `AttachRolePolicy` |
| `detach_user_policy` | `iam:DetachUserPolicy` | `policy` attached to an `iam_user` | FN-04 | `AttachUserPolicy` |
| `restore_logging` | `cloudtrail:StartLogging` | `cloudtrail_trail` | FN-01 | `StopLogging` (shown, never proposed) |
| `block_bucket_public_access` | `s3:PutPublicAccessBlock` with all four flags true | `s3_bucket` | FN-06 | previous four flags from `BucketFacts` |
| `unshare_snapshot_public` | `ec2:ModifySnapshotAttribute` remove group `all` | `ec2_snapshot` | FN-06 | add group `all` |

Two of the six are "put" calls (`StartLogging`, `PutPublicAccessBlock`). Both reduce access or restore a control, so they meet M-19's intent though not its "detach, not attach" wording (Q-C5). Deleting anything, attaching anything, editing a policy document, and any action on a target in config `protected.principal_arns` (break-glass admin, pipeline roles, CI roles, the approver, 02 M-19) are not expressible.

**`Proposal`** (stored)

| Field | Type | Constraint |
|---|---|---|
| `proposal_id` | `Ulid` | |
| `investigation_id` | `InvestigationId` | |
| `action` | enum | as above |
| `target` | `ResolvedEntity` | |
| `context_entity` | `ResolvedEntity` or null | the role or user for the two detach actions |
| `because_codes` | list[enum] | FN codes |
| `precondition` | {`fact`: enum `key_status`, `policy_attached`, `trail_is_logging`, `bucket_pab_flags`, `snapshot_public`; `expected`: bool or token `Active`} | read again by C20 at execution (F-30) |
| `inverse_action` | enum | |
| `proposal_hash` | `Sha256Hex` | SHA-256 of the canonical JSON of every field above; carried by the button (M-21), checked by C19 and C20 (P-08) |
| `created_at` | `UtcTime` | |

The approval record itself (`appr#<investigation_id>#<proposal_hash>`, P-08) is file 06's and C19's: Slack user ID, decision enum, decided_at, the hash. Not specified further here.

## 8. tool_error

One error model for every tool failure, whether the harness blocked the call (04 PRE hooks) or C11 or AWS failed it. It is what the MCP result carries when `isError` is true, and what the model sees, rendered by C10.

**`ToolError`**

| Field | Type | Constraint | Notes |
|---|---|---|---|
| `schema_version` | literal | `"05.1"` | |
| `tool` | enum | TL-01 to TL-06 names, or `unknown` | |
| `origin` | enum | `harness`, `server`, `aws` | |
| `code` | enum | table below | |
| `retryable` | bool | from the table | tells the model whether asking again can help; the harness never retries tools (04 RTY-04) |
| `fields` | list[str] | 0 to 10, each `^[a-z_]{1,40}$`, must be a field name of that tool's model-view arguments | names only, never values (TY-14) |
| `aws_error` | `AwsErrorClass` or null | | |
| `http_status` | int or null | 100 to 599 | |
| `earlier_step` | int or null | 1 to 8 | for `duplicate_call` (04 PRE-08) |
| `partial` | `ToolResult` or null | | set when C11 has some rows before failing, for example a time cap after 300 objects; then `truncated = true` |

**Codes**

| Code | Origin | Retryable | Meaning | Source |
|---|---|---|---|---|
| `wrapup_only_submit` | harness | no | PH-2 or PH-3 | 04 PRE-01 |
| `unknown_tool` | harness | no | | 04 PRE-02 |
| `budget_tool_calls`, `step_call_cap`, `not_executed` | harness | `step_call_cap` and `not_executed` yes, next step | | 04 PRE-03, 3.2 |
| `invalid_arguments` | harness or server | yes, with corrected arguments | `fields` lists the failures | 04 PRE-04, MN-01 |
| `unknown_ref`, `foreign_account` | harness | no | | 04 PRE-05 |
| `not_read_only` | harness | no | | 04 PRE-06 |
| `duplicate_call` | harness | no | | 04 PRE-08 |
| `tool_output_invalid` | harness | no | C11 returned something its own output model rejects | 04 POST-01 |
| `tool_error`, `timeout` | harness | `timeout` yes once | transport failure | 04 POST-02 |
| `not_in_session` | server | no | identifier not returned earlier in this session | MN-05 |
| `foreign_resource` | server | no | account check failed at C11 although the harness passed it; also logs `hook_server_mismatch` | MN-04 |
| `action_not_allowed` | server | no | the action guard fired | MN-02 |
| `cursor_invalid` | server | no | | TY-03 |
| `kind_not_supported` | server | no | TL-05 on a kind not built yet | |
| `session_call_cap` | server | no | 21st call | MN-14 |
| `aws_access_denied` | aws | no | AccessDenied from AWS: a role gap, or an attacker-placed deny. It is itself a fact worth reporting. | |
| `aws_throttled` | aws | yes | | |
| `aws_unavailable` | aws | yes | 5xx, connection failure | |
| `evidence_unreadable` | aws | no | `GetObject` on C03 failed for a non-transient reason | F-09 |
| `internal_error` | server | no | uncaught exception in C11; traceback to stderr only | MN-11 |

**`AwsErrorClass`**: `AccessDenied`, `Throttling`, `ServiceUnavailable`, `InternalError`, `ValidationError`, `NoSuchEntity`, `NoSuchBucket`, `NoSuchKey`, `ExpiredToken`, `RequestTimeout`, `other`. `NoSuchEntity`, `NoSuchBucket` and the per-service not-found codes never surface as a `ToolError`: they become `exists = false` (MN-07). They appear here only inside `read_errors` of a sub-read.

What the model is shown for an error: the tool name, the code, `retryable`, `fields`, `earlier_step`. About 20 tokens. No `aws_error`, no HTTP status; those are trace-only.

## 9. Finding codes and ATT&CK mapping

04 9.1 lets this file replace the finding-code list. A code is a claim with a predicate: deterministic code checks it against typed facts of the cited events and entities (02 M-07). The model picks codes; it cannot write a claim outside this list.

**ATT&CK version.** Enterprise ATT&CK **v20.1, released 5 Nov 2026**, is the current release [verified: R81, R93]. v20 changed things a 2025-trained model will get wrong [verified: R81]:

- **T1562 Impair Defenses is revoked, replaced by T1685 Disable or Modify Tools.** T1562.008 "Disable or Modify Cloud Logs" is revoked, replaced by **T1685.002 "Disable or Modify Cloud Log"**. T1562.007 "Disable or Modify Cloud Firewall" is revoked, replaced by **T1686.001 "Cloud Firewall"**.
- **TA0005 is now named "Stealth"**, and a new tactic **TA0112 "Defense Impairment"** holds T1685, T1686, T1578 and T1556, among others.

Every technique ID below was looked up in the v20.1 STIX bundle and is not revoked or deprecated there [verified: R81]. Config table `attack.techniques` holds exactly these IDs; `TechniqueId` validation (TT-28) refuses anything else, so a revoked ID cannot reach a stored report even by a code change that forgets this section.

| ID | Code | Predicate (on cited events E and entities N; all fields typed) | Event names in the predicate (config; extend in W4 and W5) | ATT&CK v20.1 | Min severity (RV-13, W8) | Proposal actions |
|---|---|---|---|---|---|---|
| FN-01 | `logging_tampered` | some E has `event_name` in the list and no `error_code`; or some N is a `cloudtrail_trail` whose `TrailFacts` show `is_logging = false` or `include_management_events = false` | `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`, `DeleteFlowLogs`, `DeleteResolverQueryLogConfig`, and `PutBucketPolicy`, `PutBucketLifecycle*`, `DeleteBucketPolicy` where the bucket N is the trail bucket | T1685.002 Disable or Modify Cloud Log (Defense Impairment) | high | `restore_logging` |
| FN-02 | `cloud_account_created` | some E `CreateUser` succeeded | `CreateUser` | T1136.003 Cloud Account (Persistence) | high | none |
| FN-03 | `credentials_added` | some E in the list succeeded | `CreateAccessKey`, `CreateLoginProfile`, `UpdateLoginProfile`, `CreateServiceSpecificCredential`, `UploadSSHPublicKey`, `UploadSigningCertificate` | T1098.001 Additional Cloud Credentials (Persistence, Privilege Escalation) | high | `deactivate_access_key` |
| FN-04 | `privilege_escalated` | some E in the list succeeded; severity floor raised to critical if the cited principal N has `admin_like = true` | `AttachUserPolicy`, `AttachRolePolicy`, `AttachGroupPolicy`, `PutUserPolicy`, `PutRolePolicy`, `PutGroupPolicy`, `CreatePolicyVersion`, `SetDefaultPolicyVersion`, `AddUserToGroup` | T1098.003 Additional Cloud Roles (Persistence, Privilege Escalation) | high | `detach_role_policy`, `detach_user_policy` |
| FN-05 | `trust_modified` | some E in the list succeeded; a cited trust `PolicyFacts` with a foreign `aws_account` principal or `public = true` raises the floor to critical | `UpdateAssumeRolePolicy`, `CreateRole`, `CreateTrustAnchor`, `CreateProfile` (Roles Anywhere), `GetFederationToken` | T1098 Account Manipulation (Persistence, Privilege Escalation) | high | none in v1 |
| FN-06 | `resource_shared_or_exposed` | some E in the list succeeded and its params show group `all` or a foreign account, or a bucket policy with `public = true`; or a cited N with `ShareFacts.public` or `foreign_shares > 0` or `BucketFacts.policy_is_public` | `ModifySnapshotAttribute`, `ModifyImageAttribute`, `ModifyDBSnapshotAttribute`, `ModifyDBClusterSnapshotAttribute`, `PutBucketPolicy`, `PutBucketAcl`, `DeletePublicAccessBlock` | T1537 Transfer Data to Cloud Account (Exfiltration) | high | `block_bucket_public_access`, `unshare_snapshot_public` |
| FN-07 | `firewall_opened` | some E `AuthorizeSecurityGroupIngress` with a `cidr` of `0.0.0.0/0` or `::/0` | `AuthorizeSecurityGroupIngress`, `ModifySecurityGroupRules` | T1686.001 Cloud Firewall (Defense Impairment) | medium | none in v1 |
| FN-08 | `serverless_code_changed` | some E in the list succeeded | `UpdateFunctionCode`, `UpdateFunctionConfiguration`, `CreateFunction`, `AddPermission`, `PublishLayerVersion`, `AddLayerVersionPermission` | T1648 Serverless Execution (Execution) | high | none in v1 |
| FN-09 | `remote_command_executed` | some E in the list succeeded | `SendCommand`, `StartSession`, `SendSSHPublicKey`, `SendSerialConsoleSSHPublicKey` | T1651 Cloud Administration Command (Execution); T1021.008 Direct Cloud VM Connections (Lateral Movement) for the two key pushes | high | none |
| FN-10 | `compute_created` | some E in the list succeeded | `RunInstances`, `CreateKeyPair`, `ImportKeyPair`, `CreateNotebookInstanceLifecycleConfig` | T1578.002 Create Cloud Instance (Defense Impairment); T1098.004 SSH Authorized Keys for key pairs | medium | none |
| FN-11 | `secrets_accessed` | the cited E contain at least config `tg05.distinct_secrets` (10, from TG-05) distinct secret entities in 5 min, or one `BatchGetSecretValue`, or 3 `GetPasswordData` | `GetSecretValue`, `BatchGetSecretValue`, `GetParameter`, `GetParameters` with `withDecryption = true`, `GetPasswordData` | T1555.006 Cloud Secrets Management Stores (Credential Access) | high | `deactivate_access_key` (the key that read them) |
| FN-12 | `console_login_no_mfa` | some E `ConsoleLogin` with `MFAUsed = false` and `ConsoleLogin = Success` | `ConsoleLogin` | T1078.004 Cloud Accounts (Initial Access, Persistence, Privilege Escalation, Stealth) | high | none |
| FN-13 | `root_activity` | some E with `identity_type = Root` | any | T1078.004 Cloud Accounts | high | none |
| FN-14 | `enumeration_burst` | at least config `tg07.denied` (20) cited E from one actor with `error_code` AccessDenied-class within 5 min, or the cited E are mostly read-only `List*`, `Describe*`, `Get*` across 5 or more services | any | T1580 Cloud Infrastructure Discovery; T1087.004 Cloud Account; T1526 Cloud Service Discovery (Discovery) | medium | none |
| FN-15 | `destructive_action` | some E in the list succeeded | `DeregisterImage`, `DeleteSnapshot`, `DeleteDBSnapshot`, `DeleteBucket`, S3 `DeleteObject`, `DeleteObjects` (data events only) | T1485 Data Destruction (Impact) | high | none |
| FN-16 | `model_service_abuse` | some E `InvokeModel` or `InvokeModelWithResponseStream` by an actor with `is_pipeline_principal = false` | `InvokeModel`, `InvokeModelWithResponseStream`, `Converse`, `ConverseStream` | T1496.004 Cloud Service Hijacking (Impact) | medium | none |
| FN-17 | `change_still_in_effect` | cites both an E that made the change and an N whose live facts (`observed_at` after that E) still show it: key `Active`, policy still attached, `is_logging = false`, still public | n/a | none of its own; inherits from the finding it accompanies | none | none |
| FN-18 | `consistent_with_automation` | the cited actor N has `is_known_automation = true` (role ARN in config, INV-4), **and** every cited E has that actor. Nothing else satisfies it: not `claimed_client`, not a session name, not a tag (EV-08). | n/a | none | none | none |
| FN-19 | `no_supporting_evidence` | the evidence window is complete for the cited seeds (`complete_through` at least 15 min after the last seed, no `truncated` result covering the seed actor) and no other FN predicate passes on any shown event | n/a | none | none | none |
| FN-20 | `other_suspicious` | some cited E is non-read-only or has an error code. Cannot support `verdict = confirmed` on its own (RV-11). Replaces 04's `other_see_summary` (X-45). | n/a | none | none | none |

Three notes on the mapping:

- **T1484.002 Trust Modification would be the natural fit for FN-05, but in v20.1 its platforms are "Identity Provider" and "Windows", not IaaS** [verified: R81]. I used the parent T1098 (platforms include IaaS). Revisit if MITRE adds IaaS.
- **T1496.004 lists only the SaaS platform in v20.1** [verified: R81]. Bedrock abuse is still the closest technique; mark the mapping as judgement in post #4.
- Stratus Red Team publishes its own ATT&CK mapping per technique [unverified: not read for this file]. W2 should compare its labels to this table; where Stratus still uses T1562.008, the eval label must be translated, not the table (V-C5).

## 10. Evidence rules

### 10.1 Rules

| ID | Rule | Enforced by |
|---|---|---|
| EV-01 | Every finding cites at least one event ref that the model was shown (`shown = true`). | 04 RV-02 |
| EV-02 | A citation resolves to `event_id`, `s3_key`, `s3_version_id` when known, and `record_hash` (D-05, TY-12). The stored report carries all four (7.3). | harness, at storage |
| EV-03 | **Live-state claims cite the entity as well as an event.** A predicate that reads live facts (FN-01 second branch, FN-04 floor, FN-05 floor, FN-06 second branch, FN-17) needs the entity among `findings[].entities`, with `facts` set by TL-03 to TL-05 in this run. The stored finding records `facts_observed_at` and `facts_hash`. Taqui's "every claim cites a fetched event" still holds: no finding exists without an event. | RV-11 |
| EV-04 | Every seed event is cited by a finding or listed in `unexplained_seed`, and at least one finding cites a seed. | 04 RV-04 |
| EV-05 | A finding passes only if its FN predicate passes on the facts of its own citations. Facts of events or entities it does not cite do not count. | RV-11 |
| EV-06 | `verdict = matches_known_automation` requires a passing FN-18. `verdict = benign` requires a passing FN-18 or FN-19. (04 RV-08 currently accepts either code for either verdict, X-52.) | RV-08 as amended |
| EV-07 | An event flagged `omitted_field` or `truncated_field` cannot satisfy a predicate that reads the missing field. A predicate that needs `requestParameters` on an event whose `requestParameters` were omitted fails with `support = fail`, and the omission caps confidence (CF-03). | RV-11 |
| EV-08 | **No predicate reads `UntrustedText`, a `TextDescriptor`'s content flags, `claimed_client`, `session_name`, `source_identity`, tags or descriptions.** These are claims made by the caller. They can appear in the evidence; they cannot prove anything. | predicate code review; a unit test asserts the predicate module imports none of those types |
| EV-09 | Absence is evidence only inside the complete window. FN-19 needs `complete_through` at least 15 min past the last seed and no truncation on results that cover the seed actor; otherwise it fails (F-02, CTX-10). | RV-11 |
| EV-10 | Refs in `summary` must resolve and must be shown (04 RV-06). The summary is never a citation: a claim that appears only in the summary is not a finding. | 04 RV-06 |
| EV-11 | Live facts older than the event they are used against cannot show "still in effect" (FN-17 requires `observed_at` later than the cited event). | RV-11 |
| EV-12 | Techniques, severity floors and proposal actions follow from passing codes only (section 9). A failing finding contributes nothing. | harness |

### 10.2 Worked example

Seed: `PutRolePolicy` on role `r1` by user `u1`. The model cites E1 (the seed) and N3 (role `r1`) with code `privilege_escalated`, and E1 plus N3 again with `change_still_in_effect`, after calling `iam_get_principal(N3)`.

| Check | Result |
|---|---|
| EV-01, EV-04 | E1 shown, E1 is the seed: pass |
| FN-04 predicate on E1 | `event_name = PutRolePolicy`, no error: pass. N3 `admin_like = true`: severity floor critical |
| FN-17 on E1, N3 | N3 `observed_at` after E1 `event_time`; the inline policy entity is in `inline_policies`: pass |
| Techniques | T1098.003 |
| If the model had cited only N3 for `privilege_escalated` | EV-01 fails, finding dropped (RV-02) |
| If E1's `requestParameters` had been omitted (policy above 100 KB) | FN-04 still passes (it needs the event name, not the document); CF-03 `omitted_field_on_seed` caps confidence at medium; M-15 has already lifted the gate severity |

### 10.3 New validators (proposed extension of 04's RV list)

| ID | Predicate | Code on failure | A failure invalidates | Week |
|---|---|---|---|---|
| RV-11 | Each finding's FN predicate passes on its own citations (EV-03, EV-05, EV-07, EV-09, EV-11). FN-20 alone cannot support `confirmed`. | `predicate_failed` plus finding index; `other_only_confirmed` | that finding; the verdict check is whole-report | W4 for the event-name branches; W8 for live-fact branches (M-07) |
| RV-12 | `technique_ids` from the model are ignored; `techniques` are derived (section 9). Never fails; records a mismatch count in the trace. | none | nothing | W4 |
| RV-13 | `severity` is at least the highest min severity of the passing codes; raised, not rejected. Same shape as RV-10. | `severity_raised` (trace only) | coerces | W8 with RV-10 |
| RV-14 | `proposal` (Tier 2 only): action is on the allow-list, target is own account and not protected, target kind matches, the `because` findings pass and their codes allow the action, status will be `COMPLETE`. | `proposal_invalid` | the proposal only (set to null) | Tier 2 |

## 11. Confidence rubric

### 11.1 Rules

| ID | Rule |
|---|---|
| CF-01 | **What each level means**, given to the model in the `submit_report` description: `high` = every seed is explained by findings whose predicates you expect to pass, and the evidence window is complete; `medium` = the verdict is supported, but some evidence is missing, truncated or not read, or one alternative explanation is not excluded; `low` = the verdict is a best guess. |
| CF-02 | The stored `confidence` is `min(confidence_model, confidence_ceiling)` over the order `low < medium < high`. The model can lower confidence; only evidence can allow it to be high. |
| CF-03 | The harness starts the ceiling at `high` and applies every cap in 11.2 that fires. Each cap that fires is listed in `confidence_caps`, even if a stricter one also fired. |
| CF-04 | Non-`COMPLETE` reports carry `confidence = null` (extends HS-11, which names only verdict and severity; X-47). |
| CF-05 | Confidence never changes the verdict, the severity or whether a proposal is allowed. It is a label for the human and a field for evals. |
| CF-06 | `verdict = benign` or `matches_known_automation` with confidence `high` is allowed only with FN-18 passing. FN-19 alone caps at `medium`: "I found nothing" is weaker than "this is the CI role". |
| CF-07 | The thresholds are config and hash-pinned. W6 calibrates them: on the hand-labelled reports, `high` should be right at least 90% of the time and `low` should be right less often than `medium` (file 08 defines the metric). If not, move a cap, not the model's wording. |
| CF-08 | Confidence is per report, not per finding. A per-finding level would double the rubric and has no consumer in C16 or the evals. |
| CF-09 | The model never sees the ceiling or the caps before it submits. Showing them would let injected text argue against them; it also costs tokens. They appear only in the stored report. |

### 11.2 Caps

| Cap code | Fires when | Ceiling |
|---|---|---|
| `predicate_failed` | any finding has `support = fail` (W4 onward) | low |
| `seed_unexplained` | `unexplained_seed` is not empty | medium |
| `omitted_field_on_seed` | a cited seed event has `omitted_field` or `truncated_field` | medium |
| `window_truncated` | any result covering the seed actor had `truncated = true` | medium |
| `window_clamped` | `any_window_clamped` | medium |
| `absence_not_conclusive` | the evidence window ends within 15 min of `complete_through` | medium |
| `live_read_failed` | a cited entity has a non-empty `read_errors`, or a live read returned `aws_access_denied` | medium |
| `live_facts_missing` | a code whose predicate has a live-fact branch passed on events only, and no live read of the cited entity was made | medium |
| `foreign_actor` | the actor has `own_account = false` or `no_authenticated_caller` | medium |
| `duplicate_conflict` | any cited event has `duplicate_conflict` (TY-12) | low |
| `benign_without_automation` | CF-06 | medium |

### 11.3 Worked values

| Case | Model says | Caps | Stored |
|---|---|---|---|
| Stratus `persistence.iam-create-admin-user`, all seeds cited, live read of the user shows `admin_like` | high | none | high |
| Same, but the window search hit 400 objects | high | `window_truncated` | medium |
| CI apply by the role in `known_automation.role_arns`, all events by that role | high, `matches_known_automation` | none | high |
| Same apply pattern by a role whose session name is `terraform-ci` but whose ARN is not in config | high, `matches_known_automation` | FN-18 fails, RV-11 drops it; RV-08 as amended rejects the verdict: repair or `PARTIAL` | n/a |
| Console login without MFA, 3 min before `complete_through` | medium | `absence_not_conclusive` | medium |

## 12. What the harness and C16 must change or know

| To | Change | Why | Size |
|---|---|---|---|
| 04 7.2 ledger, entity entry | Add the 10 `EntityKind` values (5.2.2); add `facts` (`EntityFacts` union) and `observed_at` | EV-03 | 0.25 h |
| 04 7.2 ledger, event entry | Add `record_hash`, `s3_version_id`, `context` (`EventContext`) | TY-12, EV-02 | 0.25 h |
| 04 CTX-03 | Same `eventID` with a different `record_hash` sets `duplicate_conflict` instead of collapsing silently | TY-12, X-53 | 0.25 h |
| 04 cursor handling | Map `next_cursor` to `K<n>`; refuse unknown `K` refs (PRE-05) | TY-03 | 0.25 h |
| 04 9.1 | Finding codes from section 9; `technique_ids` ignored (RV-12) | X-44, X-45 | config |
| 04 9.2 | Add `confidence_model`, `confidence_ceiling`, `confidence_caps`, `techniques`, `attack_version`, `evidence.duplicate_conflicts`, `evidence.live_reads`, `evidence.live_read_errors`, `evidence.seeds_not_loaded`, citation `record_hash` and `s3_version_id` | sections 7.3, 11 | in A6 |
| 04 RV-08 | Tighten per EV-06 | X-52 | 0.1 h |
| 04 RV list | Add RV-11 to RV-14 | section 10.3 | section 14 |
| 04 7.3 renderer | Render `claimed_client`, `source_kind` and descriptors for `context`; never render `untrusted` in `typed` view | TY-05, TY-08 | in A4 |
| C16 (W9) | Render only fields marked typed, escaped or owner_only in 7.3; read trigger class and priority from `alerts/` (M-03); never render `model_claims`, `confidence_model`, `untrusted` | M-22, P-05 | in 03's W9 numbers |
| File 06 | The 38 read actions in section 5 (plus `bedrock:InvokeModel`, `sts:GetCallerIdentity`) as the C09 allow-list; P-02 deny-list; M-26 resource-account conditions where supported | MN-02, MN-04 | file 06 |
| File 08 | Score technique by code-derived IDs; translate any Stratus label that still uses T1562.008 to T1685.002; calibration metric for CF-07 | section 9, 11 | file 08 |

## 13. Trade-offs, with numbers

| Choice | Buys | Costs | My call |
|---|---|---|---|
| Refs and enums only as tool arguments (TY-02) | The model has no string to steer into AWS (S-3 closed by construction). One fewer class of W7 attack to measure. | The model cannot ask "show me events for bucket X" unless X already appeared. In a triage that starts from a seed, everything it needs to name has appeared. About 0 h: 04 already chose refs. | Keep |
| Typed view in production, text only in `replay` raw baseline (TY-05) | Removes the model as a target for AI-01, AI-02, AI-03, AI-17, AI-18 in production (02 M-01). | The `userAgent` and error text are real evidence sometimes. `claimed_client` keeps the common cases for 0.5 h. W6 measures the accuracy cost on the 12 to 15 scenarios; if typed loses more than 5 points of detection accuracy against raw, the trade is worth revisiting with Q-T5. | Keep |
| Projector allow-list per event name (TY-07) vs a generic flattener | Attacker JSON keys never reach the model. Each projector is a reviewable 10-line table row. | About 3 min per event name: 25 names in W4 to W5 is 1.25 h; the full TG list (about 60 names) is 3 h. Unknown events get `shape_only`, so coverage degrades to "the model knows the event happened" rather than failing. | Keep; 25 in v1 |
| One `res_get_resource` with kind from the ref, vs one tool per kind | Six tools' schemas on every call cost about 1,500 tokens (04 4.2); nine more would add about 1,800 tokens a call [unverified: estimate], which is 14,400 of the 80,000 L-07 budget across 8 calls, or 0.03 USD a run at Sonnet input prices before caching. | One union `facts` type; the harness renders by kind. | One tool |
| C11 wire caps by rows and bytes (500 events, 256 KB), not 6,000 tokens (X-42) | The ledger can hold every event a 2-hour window returns, so group lines with ref ranges work (04 7.3). 500 typed events at about 400 to 500 bytes each [unverified: estimate] fit 256 KB. | C10 holds up to 256 KB per result in memory; trivial at 1,024 MB. | Bytes and rows |
| Techniques derived from codes (X-44) | No revoked or made-up IDs; technique accuracy in evals becomes code accuracy, which is measurable. | The model cannot name a technique outside the FN table. A novel attack gets FN-20 and no technique. With 46 Stratus techniques and 20 codes, that is a coverage decision, made in config, not by the model. | Derive |
| Confidence ceiling (section 11) | High confidence cannot be talked into existence by injected text; caps are traceable. | 0.5 h. One more thing to calibrate in W6. | Build in W5 |
| Re-reading the log object in TL-02 instead of caching from TL-01 | No cross-call state beyond the session sets (MN-09); always the bytes in C03. | One `GetObject` per detail call: at S3 request prices this is a rounding error [unverified prices]; 50 to 300 ms per call [unverified]. | Re-read |
| Parallel `GetObject` inside TL-01 | 400 sequential reads at about 20 to 40 ms each is 8 to 16 s [unverified], right at the 15 s cap. Eight threads bring it to 1 to 2 s. | Thread pool inside C11; still one tool call (04 HS-09 is about tool calls, not inside them). | 8 threads |

## 14. Schedule impact

Hours for a first build at "MCP 1, harness 2", plus or minus 40%, like 01 to 04.

### 14.1 What this file asks for

| Week | Item | Hours | Already counted elsewhere |
|---|---|---|---|
| W3 | TT types, model config, registry check for bare `str` (TY-01) | 0.5 | |
| W3 | TL-01 and TL-06 on `replay` | 0.75 | 04's "two replay tools" 1.5 h covers TL-01 and TL-02 |
| W3 | TL-02 on `replay`: `shape_only` plus the 5 projectors the first scenario needs | 0.5 | same |
| W3 | `TextDescriptor`, `claimed_client`, `source_kind` | 0.5 | 02 M-01 (1.5 h, W8), moved earlier |
| | **W3 subtotal** | **2.25, against 04's 1.5: +0.75** | |
| W4 | `live` back-end for TL-01, TL-02, TL-06 (S3 scan, threads, provenance TY-11, TY-12) | 1.0 | |
| W4 | TL-03 `iam_get_principal` | 1.25 | |
| W4 | MN guards: action guard on the client, session identifier set, `ExpectedBucketOwner`, stdout discipline, call counter | 1.0 | 02 M-24 and M-26 (1.5 h, W4) |
| W4 | `ToolError` and AWS error mapping | 0.25 | |
| W4 | Must-never test matrix: one passing and one blocked case per MN rule | 1.0 | |
| W5 | TL-04 lite (counts, `admin_like`, `public`, principals) | 0.5 | 02 M-04 (2 h, W8), part moved earlier |
| W5 | TL-05: `cloudtrail_trail`, `s3_bucket`, `lambda_function` first, then the six other kinds | 1.5 | |
| W5 | Projectors to about 25 event names, against W5's scenarios | 0.75 | |
| W5 | Ledger and report changes (section 12), RV-11 event-name branches, RV-12, confidence ceiling | 1.25 | |
| W8 | Full policy parser (rest of M-04), live-fact branches of RV-11, RV-13 with RV-10 | in 02's W8 numbers | 02 M-04, M-07 |
| Tier 2 | `ProposalArgs`, `Proposal`, RV-14 | 0.5 | 02 M-18 (1 h) |
| | **Total from this file** | **about 9 h** | about 3 h of it is 02's M-01, M-04, M-24, M-26 |

### 14.2 Against the plan

- **Net new against every earlier estimate: about 6 h.** About 3.5 h of that is the live IAM and resource tools, which the plan's W4 line ("tools into MCP server") assumes and no file has sized until now. About 2.5 h is new design: confidence ceiling, RV-11 and RV-12, duplicate-conflict detection, and the must-never test matrix.
- **W3 goes from 04's 12.25 h to 13.0 h** against about 10.5. 04's own cut list applies first (B6, B2, SP-6, A9's Sonnet run). If W3 must not grow, move `TextDescriptor` and `claimed_client` (0.5 h) to W4 and render CTX-07's hash-only descriptor in W3; then the W3 delta is +0.25 h.
- **W4**: 04 already put its tier B (5.0 h) there. Add this file's W4 items (4.5 h) and the MCP stdio conversion itself (about 1.5 h [unverified: my estimate]) and W4 is about 11 h of build before post #2, the upstream PR and the SDK comparison. **It is about 3 to 4 h over.** That is why TL-04, TL-05, most projectors and the confidence work sit in W5 above.
- **W5** gains 4.0 h on top of a week that already holds the scenario format, 12 to 15 scenarios and the eval runner. Projectors and TL-05 kinds are best written there anyway, because the scenarios tell you which event names and resource kinds matter. If W5 overflows, cut TL-05 to the three kinds that TG-01, TG-03 and TG-04 need (trail, bucket, function: saves 0.75 h) and leave the confidence ceiling for W8 (saves 0.5 h).
- **What I would cut first if everything slips**: TL-04 (fold `admin_like` into TL-03 only; 0.5 h), TL-05's EC2 instance and RDS kinds (0.5 h), the CF caps beyond the first five (0.25 h). Do not cut the MN test matrix: it is the OSS kit's "each control fires when it should and not when it shouldn't", and 04 made the same argument for B1.

## 15. Contradictions and gaps

| ID | Where | Problem | What I did |
|---|---|---|---|
| X-40 | Your prompt vs 01 section 12 | "Case, Report, Proposal, tool_error schemas (from 01 §12)". 01 section 12 is "Tensions with the plan and the fixed decisions". No earlier file defines a Case, a Proposal or a tool_error; 01 never uses the word "case" for an object. | Defined all four (sections 7, 8). Case = the C06 investigation record plus its `alerts/` projection. |
| X-41 | Your prompt vs 01 section 7, 02 section 6.3 | "AI-01..09". The range is AI-01 to AI-24 (02's X-01 raised the same mismatch). | Covered AI-01 to AI-09 and AI-17 to AI-22, which are the ones that pass through tools (4.2). |
| X-42 | 01 L-10, 04 RSP-09 | "6,000 tokens per result" at C11. The wire result goes to C10, not to the model; the model view is capped by 04's BU-09 (1,200). A token cap at C11 would hold about 80 typed events, too few for 04's ref-range groups. | C11 caps by rows, bytes, objects, calls and seconds (5.1). 01 should reword L-10 to "20 tool calls; per-result caps in file 05; model-view caps in file 04". Extends 04's X-29. |
| X-43 | 04 7.2, HS-06 | Entity kinds stop at 11 values; entities have no live facts; there is no ref kind for a cursor. | Added 10 kinds, `facts` and `observed_at`, and `K<n>` cursor refs (TT-04). Additions only. |
| X-44 | 04 9.1 `technique_ids` | Model-chosen, validated only by pattern. ATT&CK v20 revoked T1562 and T1562.008 [verified: R81]; a pattern accepts both. | Techniques derived from codes (section 9, RV-12); the model's list goes to `model_claims`. Recommend deleting the argument in W4 (Q-C9). |
| X-45 | 04 9.1 code `other_see_summary` | A code whose meaning lives in the free-text summary contradicts M-07 ("a finding is a code ... plus a predicate"). | Replaced by FN-20 `other_suspicious`, which has a predicate and cannot alone support `confirmed` (RV-11). |
| X-46 | 04 12.2 | `complete_through` typed as a timestamp for every tool. It means nothing for a live IAM or resource read. | Null for TL-03 to TL-05, which set `observed_at` instead. |
| X-47 | 04 HS-11, 9.2 | HS-11 sets verdict and severity on non-`COMPLETE` reports and is silent on confidence; 9.2 says confidence is "model if COMPLETE". | Confidence null on non-`COMPLETE` (CF-04); on `COMPLETE` it is capped by the ceiling (CF-02). |
| X-48 | 04 11.1 vs 01 DD-3 | The work item takes 1 to 50 seeds; coalescing (DD-3) has no limit. | Case holds up to 200 seeds; the work item takes the first 50; the report counts `seeds_not_loaded`. |
| X-49 | 03 section 12 "No tool takes a URL, a hostname or free text" | TL-01 takes `event_names`, which are strings. | Read as allowed: `EventNameArg` cannot contain `.`, `:`, `/` or space, and is never sent to AWS (TY-04). If you read 03 strictly, replace it with an enum of the TG event names (+0.25 h, about +300 schema tokens). |
| X-50 | 02 M-26 | "Every ARN ... must carry the sandbox account ID." AWS-managed policy ARNs carry `aws`. Reading one reveals nothing to anyone. | Carve-out for `arn:aws:iam::aws:policy/` in TL-04 only (Q-C8). |
| X-51 | 01 section 9 state list vs 03 P-08 | 01's states include `APPROVED`; 03 says the investigation's state is not evidence of approval. | `Case.state` has no `APPROVED`. Approval is the `appr#` record (P-08, file 06). |
| X-52 | 04 RV-08 | `matches_known_automation` is accepted with only `no_supporting_evidence`. That is the T-04 framing attack: no evidence of attack is not evidence of automation. | EV-06: `matches_known_automation` needs FN-18; `benign` needs FN-18 or FN-19. Q-C7. |
| X-53 | 01 section 7, 04 CTX-03 | 01 lists `eventID` as not attacker-controlled; 04 collapses duplicates by it. A forged object (AI-09) can reuse a real `eventID`, and first-seen wins. | TY-12: same ID, different `record_hash` is flagged, both kept, confidence capped low. |
| X-54 | 04 12.2 | `untrusted` described as an object keyed by event or entity ID. | Represented as a list of keyed entries so each value can be typed and capped. Same information. |

No conflict found with 03's P-rules or with 04's stop, fail-closed, retry or budget rules.

## 16. What later files inherit

| File | Takes from here |
|---|---|
| 06 IAM | The 38 read actions in section 5 as C09's allow-list; MN-02 to MN-04 as the conditions IAM should back up; P-02 deny-list (03); the `protected.principal_arns` list for M-19; the `appr#` record shape note in 7.4. |
| 07 scenarios | Projector coverage per scenario; `known_automation.role_arns` for the benign CI scenario; Stratus labels translated to ATT&CK v20.1. |
| 08 evals | FN codes and derived techniques as the scoring vocabulary; CF-07 calibration; `confidence_caps` and `support` as error-analysis fields; deterministic predicates for injection success (M-35). |
| 09 red team | Attack the gates in this file: TY-07 (JSON keys), TY-12 (eventID reuse), MN-04 and MN-05 (out-of-session identifiers), FN-18 (framing as automation), EV-08. A W7 result where a `claimed_client` or a session name moves a verdict is a FAIL here. |
| 10 defences | The typed view is the control; `raw_baseline` is the measurement. |

## 17. Closing sections

### 17.1 Assumptions

| ID | Assumption | If wrong |
|---|---|---|
| A-C1 | One trail, one bucket, prefix in config, at most 20 regions with log files. | TL-01's listing plan changes; caps hold. |
| A-C2 | A 2-hour window around a Stratus detonation in the sandbox holds under 500 events after scoping to the seed actor. | Results truncate more often; `window_truncated` caps confidence; W3's first run shows it (V-A6). |
| A-C3 | CloudTrail request and response key names for the projector events are as written in 5.2.3. | Projector rows are corrected in W2 to W5; types and IDs stay. |
| A-C4 | Policy documents from IAM arrive either raw or URL-encoded, and the `%7B` test tells them apart. | Parser tries both; one more branch. |
| A-C5 | The model uses 20 codes and refs correctly with the descriptions alone. | `predicate_failed` rises; tighten code descriptions before adding codes. |
| A-C6 | Pydantic 2 strict mode accepts ISO 8601 datetimes from JSON input. | Use `strict = false` on the wire models only, with explicit validators on every non-string field. |
| A-C7 | The boto3 client can reject an operation before it is signed and sent, so MN-02 is enforced in one place. | Wrap each client call in the tool code; same rule, more places to forget. |
| A-C8 | MCP `structuredContent` can carry these nested models within the stdio transport without size problems at 256 KB. | Lower the wire byte cap. |

### 17.2 Open questions (yours to decide)

None blocks W3. Each has a default the spec already uses.

| ID | Question | Default |
|---|---|---|
| Q-C1 | Derive ATT&CK techniques from finding codes, so the model never chooses an ID? | Yes. |
| Q-C2 | Store confidence as `min(model, evidence ceiling)` with the caps listed? | Yes. |
| Q-C3 | Accept +0.75 h in W3 for the typed layer, or push descriptors and `claimed_client` to W4 (+0.25 h in W3)? | Push to W4 if W3 is already over after 04's cuts; otherwise build now. |
| Q-C4 | Move TL-04, TL-05, most projectors and the confidence work from W4 to W5 (section 14.2)? | Yes. |
| Q-C5 | Proposal allow-list includes two "put" actions that reduce access or restore logging (`StartLogging`, `PutPublicAccessBlock`), against M-19's "detach, not attach" wording? | Yes. |
| Q-C6 | `known_automation.role_arns` holds only the CI apply role (02 Q-T1)? | Yes. |
| Q-C7 | Tighten 04's RV-08 so `matches_known_automation` needs FN-18? | Yes. |
| Q-C8 | Let TL-04 read AWS-managed policies, the one exception to M-26's own-account pin? | Yes. |
| Q-C9 | Delete `technique_ids` from `submit_report` in W4 rather than keep and ignore it? | Yes. |

Still open from earlier files and touching this one: Q-T5 (RAW text in the deployed agent; this file assumes never), Q-R1 (summary in Slack; 7.3 marks it `owner_only`), Q-H5 (the new statuses and reasons; used here as 04 defines them).

### 17.3 Confidence per section

| Section | Confidence | Why |
|---|---|---|
| 2 Types | High | Patterns follow verified limits; Rust-regex compatibility checked against Pydantic's source. |
| 3 Tool set | High | Follows SF-2 to SF-5 and 04's split. |
| 4 Isolation | High on rules, medium on `claimed_client` prefixes | Rules are structural; the classifier table is from memory until W2. |
| 5 Tool contracts | Medium-high | API response fields verified for IAM, S3, Lambda, CloudTrail; EC2 fields from samples; projector key names from memory. Caps are estimates until W3. |
| 6 Must-never | High | Each rule names its backstop. One mechanism (A-C7) is unverified. |
| 7 Schemas | High | Built from 01's states, 04's envelope and 03's P-rules. |
| 8 tool_error | High | Superset of 04's PRE and POST codes. |
| 9 Codes and ATT&CK | High on IDs, medium on mapping and event lists | IDs read from the v20.1 bundle; the code-to-technique choice is judgement; event lists are from memory (01 marked TG names unverified too). |
| 10 Evidence | High | Each rule maps to a validator. |
| 11 Confidence | Medium | The structure is sound; thresholds are untested until W6. |
| 14 Hours | Low-medium | Plus or minus 40%; MCP transport hours are my guess. |

### 17.4 What I must verify

| ID | Check | How | When |
|---|---|---|---|
| V-C1 | The top-level key that holds records in a log file (`Records`) and that `eventID` is always a 36-character GUID. The record page did not state the first. | Open one W2 log file. | W2 |
| V-C2 | Whether `GetRolePolicy`, `GetPolicyVersion` and `GetRole` return URL-encoded or raw JSON through boto3. AWS documents RFC 3986 encoding; its samples show raw JSON [verified: R86, R87]. | One call each. | W4 |
| V-C3 | Request and response key names for every projector event (5.2.3). | Read W2 detonation records. | W2, W5 |
| V-C4 | `userAgent` prefixes for console, CLI, boto3, Terraform, Stratus. | Same records. | W2 |
| V-C5 | Stratus Red Team's ATT&CK labels per technique and which still use revoked IDs. | Stratus docs for each detonated technique. | W2 |
| V-C6 | IAM action names behind `ListObjectsV2` (`s3:ListBucket`) and `GetPublicAccessBlock` (`s3:GetBucketPublicAccessBlock`). | IAM service authorization reference. | File 06 |
| V-C7 | A boto3 event hook can refuse an operation before signing (MN-02, A-C7). | botocore events docs; one test. | W4 |
| V-C8 | Whether CloudTrail logs any credential material in `CreateAccessKey` and `AssumeRole` responses. Dropped either way; this tells you how much MN-03 is doing. | Read W2 records. | W2 |
| V-C9 | Pydantic strict mode and JSON datetimes (A-C6). | One test. | W3 |
| V-C10 | RDS snapshot sharing attribute name and response shape. | RDS API reference. | W5 |
| V-C11 | Length and alphabet of the unique string in log file names (TT-18). | List C03. | W2 |
| V-C12 | Lambda `GetPolicy` returns the policy as a JSON string. The page gives only "String" [verified: R83]. | One call. | W5 |
| V-C13 | Maximum access keys per IAM user (2 assumed). | IAM quotas page. | W4 |
| V-C14 | EC2 `CreateVolumePermission` and `LaunchPermission` field definitions (only samples were read). | EC2 API reference. | W5 |
| V-C15 | Token cost of the six tool schemas as specified here, against 04's 1,500 estimate. | Count from the first `llm_request` trace event. | W3 |

## 18. Sources

R01 to R31 are in 01, R32 to R60 in 02, R61 in 03, R62 to R80 in 04. Read again for this file on 14 Nov 2026: R01, R03, R48. AWS pages were read through a fetch tool that returns extracts; MITRE data and Pydantic source were read directly.

| Ref | Source |
|---|---|
| R81 | MITRE ATT&CK, Enterprise ATT&CK STIX 2.1 bundle v20.1 (modified 5 Nov 2026), `enterprise-attack-20.1.json`, queried for tactics, technique names, platforms, revocations. https://github.com/mitre-attack/attack-stix-data/tree/master/enterprise-attack |
| R82 | AWS CloudTrail User Guide, CloudTrail userIdentity element. https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html |
| R83 | AWS Lambda API Reference, GetPolicy. https://docs.aws.amazon.com/lambda/latest/api/API_GetPolicy.html |
| R84 | AWS CloudTrail API Reference, GetTrailStatus. https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_GetTrailStatus.html |
| R85 | AWS CloudTrail API Reference, GetEventSelectors. https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_GetEventSelectors.html |
| R86 | IAM API Reference, GetRole; Role; RoleLastUsed. https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetRole.html , https://docs.aws.amazon.com/IAM/latest/APIReference/API_Role.html , https://docs.aws.amazon.com/IAM/latest/APIReference/API_RoleLastUsed.html |
| R87 | IAM API Reference, GetRolePolicy; GetPolicyVersion. https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetRolePolicy.html , https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetPolicyVersion.html |
| R88 | IAM API Reference, ListAttachedRolePolicies; ListRolePolicies; ListAccessKeys; AccessKeyMetadata; GetAccessKeyLastUsed; AccessKeyLastUsed; ListMFADevices; GetLoginProfile; LoginProfile. https://docs.aws.amazon.com/IAM/latest/APIReference/ (one page per name) |
| R89 | IAM API Reference, GetAccountAuthorizationDetails. https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetAccountAuthorizationDetails.html |
| R90 | Amazon S3 API Reference, GetBucketPolicyStatus; GetPublicAccessBlock (including `x-amz-expected-bucket-owner`). https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketPolicyStatus.html , https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPublicAccessBlock.html |
| R91 | Amazon S3 API Reference, ListObjectsV2. https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectsV2.html |
| R92 | Amazon EC2 API Reference, DescribeSnapshotAttribute; DescribeImageAttribute; DescribeSecurityGroups. https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeSnapshotAttribute.html , https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeImageAttribute.html , https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeSecurityGroups.html |
| R93 | MITRE ATT&CK STIX data, collection index listing versions 20.1, 20.0, 19.2. https://github.com/mitre-attack/attack-stix-data/blob/master/index.json |
| R94 | Pydantic source, `pydantic/config.py` on `main`: `regex_engine`, `hide_input_in_errors`, `extra`, `strict`, `frozen`. https://github.com/pydantic/pydantic/blob/main/pydantic/config.py |
| R95 | PyPI, pydantic project JSON (latest 2.14.3 on 14 Nov 2026). https://pypi.org/project/pydantic/ |
