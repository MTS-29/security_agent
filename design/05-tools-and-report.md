# 05 — Tool Contracts and Report Schema: CloudTrail Triage Agent

Status: v1 draft · Date: 2026-11-13 · Repo path: `/design/05-tools-and-report.md`
Builds on: `01-architecture.md` (40,456 B), `02-threat-model.md` (60,743 B), `03-rule-of-two.md` (52,216 B), `04-harness-spec.md` (79,449 B), all read 2026-11-13. Their IDs (`C##`, `H##`, `TB#`, `AI-##`, `T-##`, `M-##`, `RT-##`, `P-#`, `G-#`, `E-##`, `HD-##`, `BG-##`, `SC-##`, `ER-##`, `CX-##`, `HK-*`, `TE-*`, `OW-##`, `HT-##`, `X1…X33`, `Q-*`) are used verbatim.
New IDs defined here: `TD-##` decisions · `TY-##` type and string-class rules · `CP-##` card parameter families · `FC-##` finding codes · `VD-#` verdict gates · `CR-#` confidence rubric rows · `SV-#` severity rules · `EVD-##` evidence rules · `ST-##` schema tests · `X34…X46` conflicts · `Q-S#` open questions. Namespace note: `ER-##` error codes continue 04's (ER-19…ER-21 added here).
Tag legend: `[verified: link]` = page or data read this session. `[unverified]` = memory/estimate; check before relying on it.
No code in this file. Field tables use a Pydantic-flavoured notation (§1.2) so each row transcribes one-to-one into a model.

---

## 0. Blunt summary (read this if nothing else)

1. **04 already chose the tool names and a report skeleton. This file makes them transcribable and fixes five holes in them.** Holes: (a) the "every claim cites an event" rule is only structural (a free-text claim plus an alias proves nothing, T-15); (b) live IAM/resource state has nothing to cite, so state claims either lie about being event facts or go uncited; (c) the model-facing schema (aliases) and the wire schema (real IDs) are never separated; (d) a CloudTrail search by principal alone cannot follow a stolen access key or a reused IP, which is how most Tier-1 families are actually investigated; (e) "failure never yields benign" is enforced, but "the model says benign" is still believed. Details in §2, §5, §6.
2. **Six tools is right; the count is the wrong thing to argue about.** The cost of a tool is not prompt tokens (a 400-token definition cached across 15 steps is ≈$0.0006 on Sonnet 5.5 at 01's cache-read price, my arithmetic). The cost is surface: one more IAM action set, one more output schema that can carry attacker text, one more selection error. So: **one tool per (AWS surface × result shape)**, widen the *argument* (a typed `subject`), not the tool list (§2).
3. **Raw attacker text is isolated by type, not by hope.** Every string in every tool result has exactly one declared class (TY-01). After classification there is **one** free-text slot left in all five results (`ua.raw`, a switch), and the schema is the same whether the switch is on (W3–W7) or off (W8+). Strings that fail their pattern are **replaced by a typed redaction marker, never truncated** (truncation keeps the attacker's first 160 characters, TD-12).
4. **Challenge to 01 C12 / 02 M-02 / handoff W8:** the LLM "quarantine extractor" is probably unnecessary. If tool results carry only enums, validated identifiers, numbers and a deterministic user-agent class, the investigator never sees free text to extract, and you avoid an LLM-reads-raw-strings hop (T-13). I recommend **deterministic projection first; build C12 only if W7's adaptive attacker still gets through** (TD-04, Q-S1). That saves roughly 4 of M-02's 6 h `[unverified: my estimate]`.
5. **The report is advisory, and its confident labels are now earned by deterministic predicates.** Each finding has a code from a closed registry (FC-01…FC-19). The harness runs the predicate against the cards the model was shown and stamps `verified`. `MALICIOUS_LIKELY` needs verified evidence; **`BENIGN_LIKELY` needs a verified match against your own known-good list (exact ARNs), never model prose** (VD-1…VD-4, EVD-06). This is what T-14/M-22 asked for and what 04 HK-R03 stops short of. Cost: recall now depends on registry coverage; the eval measures it (§10).
6. **Confidence is `min(what the model says, what the evidence allows)`.** The harness computes a ceiling from verified findings, coverage and run status (CR-1…CR-6). Do not call it calibrated: with 15 attack scenarios, 14 correct is 93% with a 95% Wilson interval of ≈70–99% (my arithmetic), so per-band calibration cannot be claimed from the planned eval set, only counts reported (§7.4).
7. **ATT&CK moved under your feet.** ATT&CK **v20.1 (5 Nov 2026) is current**; v20 split Defense Evasion into **Stealth (TA0005)** and **Defense Impairment (TA0112)**, and **`T1562.008` (Disable or Modify Cloud Logs) is revoked, replaced by `T1685.002`** `[verified: https://github.com/mitre-attack/attack-stix-data (enterprise-attack-20.1.json, revoked-by relationships and tactic objects)]`. Any technique label from memory or from older Stratus docs is stale. The 27-entry allow-list in §8 is checked against v20.1 and pins the version in every report.
8. **The only free text that survives is store-only.** `evidence_summary` (≤1,200 chars) and finding `note` (≤160) live in `s3-reports`, never in Slack/email (RT-03). Typed channel to Slack stays ≈31 bits per report (§9.2), slightly *below* 03's 30–35 estimate because the technique list is 27 entries, not ≈100.
9. **Cost of this file's additions: ≈5.5 h on top of 04's Tier A (13–16 h), which already overruns W3; ≈3.5 h more in Tier B.** Do the **minimum registry (6 codes)** in W3 and the rest in W5 when scenarios dictate (§11).
10. **Numbering conflict:** 01, 02 and 03 all say the eval design is "file 05". It is now **06** (X34).

### 0.1 Decisions made

| ID | Decision | Value | Rationale / trade-off |
|---|---|---|---|
| TD-01 | Tool set | **5 read tools + `submit_report`** = 6, the names 04 §8 bound: `ct_get_events`, `ct_search_events`, `iam_get_principal`, `iam_get_policy`, `res_get_resource`, `submit_report`. No seventh tool | §2 |
| TD-02 | Two schema layers | **Model view** (aliases/handles only) and **wire view** (real IDs, validated by the server). The harness maps between them (HD-08); the server never sees an alias | 04 says it in prose (§7.2); here it is a contract. Cost ≈0.5 h |
| TD-03 | String classes | Every string field is one of `SYS`, `ENUM`, `ID`, `IDENT`, `UNTRUSTED`. `UNTRUSTED` exists in exactly one result field (`ua.raw`) | TY-01…TY-10 |
| TD-04 | Free-text extraction | **Deterministic classifiers** for user agent and session name; **no LLM extractor in v1** unless W7 shows leakage | Q-S1. 01 C12 and 02 M-02 become "optional, evidence-gated" |
| TD-05 | State evidence | IAM/resource results get **observation aliases `obN`**; a finding that rests on live state cites `obN`, never `evN` | Fixes M-18/T-07 at the citation layer (X39) |
| TD-06 | Findings | Closed **registry** of 19 codes; harness stamps `verified` by predicate over shown cards | EVD-01…EVD-08 |
| TD-07 | Verdict gates | Verdict is **rewritten down** unless supported by verified findings; benign needs a known-good anchor | VD-1…VD-4 (X37, X38) |
| TD-08 | Confidence | `min(model, ceiling)`; ceiling computed from run facts | CR-1…CR-6 |
| TD-09 | Severity | Model severity clamped into `[floor, ceiling]`; `critical` only by gate | SV-1…SV-5 (X37) |
| TD-10 | Proposal | Single nullable `proposal`; target by handle; harness resolves to a typed per-action block; `fn-notify` computes hash, not the harness | §5.5 |
| TD-11 | Human-only advice | `manual_actions`: ≤3 from a 12-value enum, never executed, rendered by fixed templates | By my count only 12 of 33 Tier-1 event names have an executable 4-action fix (§5.5) |
| TD-12 | Out-of-pattern strings | **Replace with `~redacted:len=N:sha8=XXXXXXXX`**, do not truncate | A truncated attacker string is still an attacker string |
| TD-13 | Model-facing schemas | Generated from the Pydantic models, **flattened** (no `$ref`/`$defs`), committed to `schemas/`, hash in `tool_manifest.lock` | Whether Bedrock tolerates `$ref` is `[unverified]`; flattening costs nothing |
| TD-14 | Request vs response strictness | Requests: `extra=forbid`, strict. Responses: unknown keys **dropped and logged** (HK-Q01), required keys missing ⇒ `result_invalid` | Matches 04 |
| TD-15 | Eval label version | Gold technique labels use ATT&CK **v20.1 IDs**; an alias file maps revoked IDs forward | §8.2 |

---

## 1. Conventions

### 1.1 What this file binds

| Name | Binds | From |
|---|---|---|
| Tool names, `ToolClient`, `submit_report`, `Case`, `Report` skeleton | Completed here (field-level) | 04 §2, §8 |
| `TS-CT/IAM/RES/ERR` surfaces | Mapped to tools in §4 | 02 §4.1 |
| `Proposal` (01 §12) | Split: harness emits `report.proposal`; `fn-notify` builds the approval record (id, hash) | 03 RT-05, X17 |
| `tool_error` (01 §12) | `ToolError`, §3.4 | 01, 04 §6.2 |

### 1.2 Type notation (Pydantic-ready)

| Notation | Meaning |
|---|---|
| `str[re:…]` | `str` with regex (full match), plus `max_length` if given as `≤N` |
| `Literal[a,b]` | closed enum |
| `int[a..b]` | bounded int, strict (no bool, no float coercion) |
| `list[T][n..m]` | list with `min_length`/`max_length`; items unique unless noted |
| `T \| None` | nullable, default `None` unless marked required |
| `ts` | `Timestamp`: `str[re:^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$]`, parsed to an aware UTC datetime; 2020-01-01 ≤ t ≤ now+5 min |
| Model config | Requests and the `Report`: `extra="forbid"`, `strict=True`, `frozen=True`. Responses: `extra="ignore"` then re-dump declared fields only. Options exist in Pydantic v2 `[verified: https://pydantic.dev/docs/validation/latest/api/pydantic/config/ — extra 'ignore'/'allow'/'forbid', strict, frozen, str_max_length, str_strip_whitespace; docs list versions up to v2.12]` |
| `schema_version` | Every top-level model carries a `Literal` version string (`"report/1"`, `"tool/1"`) so a change is a visible bump |

### 1.3 Identifier forms

| Kind | Model view (what the model types) | Wire view (what the server sees) | Assigned by |
|---|---|---|---|
| Event | `EventAlias` `str[re:^ev[1-9][0-9]{0,3}$]` | `EventId` `str[re:^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$]`, lowercased on parse | harness, when first **shown** (HD-08) |
| Principal | `p[1-9][0-9]{0,2}` | IAM/STS ARN (§3.2 `Arn`) | harness |
| Resource | `r[1-9][0-9]{0,2}` | ARN or service ID | harness |
| Access key | `k[1-9][0-9]{0,1}` | `AccessKeyId` `str[re:^A(K\|S)IA[A-Z0-9]{16}$]` | harness |
| **Policy** (new) | `q[1-9][0-9]{0,2}` | `{principal_arn, kind, name}` | harness, from `iam_get_principal` results |
| **SG rule** (new) | `g[1-9][0-9]{0,2}` | `sgr-` ID `str[re:^sgr-[0-9a-f]{8,17}$]` | harness, from `res_get_resource` results |
| **Source IP** (new) | `i[1-9][0-9]{0,2}` | `IpLiteral` (§3.2) | harness |
| **Observation** (new) | `ObsAlias` `str[re:^ob[1-9][0-9]{0,2}$]` | none (harness-local) | harness, per IAM/RES result |
| Cursor | `c[0-9]{1,2}\.[0-9]{1,2}` (04 §7.3) | opaque server token `str[re:^[A-Za-z0-9_-]{16,512}$]`, HMAC-signed so a client cannot forge one | harness maps |

Alias caps per run (derived: 60k-token context ÷ ≈28 tokens per T1 card ≈ 2,100): `ev` ≤2,000, `p` ≤999, `r` ≤999, `i` ≤999, `q` ≤999, `g` ≤999, `k` ≤99, `ob` ≤999. Past a cap the harness still renders results but stops aliasing; unaliased events are not citable (HD-10) and `flags += alias_cap`. 04 §7.2 defines `ev/p/r/k`; `q/g/i/ob` are new (X35).

### 1.4 Verified facts this file relies on

| Fact | Source |
|---|---|
| `LookupEvents`: `MaxResults` 1–50 (default 50); lookup-attribute list "can contain only one item"; rate "two per second, per account, per Region"; 90-day window; management or Insights events | [verified: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html] |
| Lookup attribute keys: `EventId, EventName, ReadOnly, Username, ResourceType, ResourceName, EventSource, AccessKeyId`; value 1–2000 chars. **No source-IP key** | [verified: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupAttribute.html] |
| `userIdentity.type` values: `Root, IAMUser, AssumedRole, Role, FederatedUser, Directory, AWSAccount, AWSService, IdentityCenterUser, BuilderIdUser, Unknown`, plus `SAMLUser, WebIdentityUser` in the SAML/web-identity section | [verified: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html] |
| Record fields: `eventID` ("GUID generated by CloudTrail"; the page gives no regex), `sourceIPAddress`, `userAgent` (max 1 KB), `errorCode` (max 1 KB), `errorMessage` (max 1 KB), `readOnly`, `managementEvent`, `eventCategory` (`Management`/`Data`/`NetworkActivity`); current `eventVersion` 1.11 | [verified: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html] |
| Bedrock `ToolSpecification`: `name` 1–64 chars `[a-zA-Z0-9_-]+`; `description` min length 1; `inputSchema` required; **a `strict` Boolean exists** ("enable structured output enforcement on a tool usage response") | [verified: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_ToolSpecification.html] |
| IAM: user and role names ≤64, policy names ≤128, path ≤512 (begins and ends with `/`), role session name ≤64; managed-policy and entity names use alphanumerics plus `+ = , . @ _ -` | [verified: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html] |
| ATT&CK v20.1 data (technique names, tactics, revoked status, replacements) | [verified: https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json, index.json lists 20.1 modified 2026-11-05] |

Everything else tagged `[unverified]` below is from memory. Four W2-spike items (CloudTrail field behaviour per service) are collected in §12.

---

## 2. How many tools? (the challenge you asked for)

**Rule I applied: a tool exists only if it has a distinct AWS surface *and* a distinct result shape.** Everything else is an argument.

| Option | Tools | What it costs | Verdict |
|---|---|---|---|
| A. 04 as written | 5 read + 1 terminal | Search is by `principal` only | Leaves two pivots uninvestigable (below) |
| **B. A with a typed `subject`** | **5 read + 1 terminal** | `ct_search_events.subject` accepts `p`, `k`, `r` or `i` handles; server filters four ways from the same scan | **Chosen** (TD-01) |
| C. Merge `iam_get_policy` into `iam_get_principal` | 4 + 1 | Every principal call returns up to 20 policies' statements (≈20× the result size, my estimate); blows BG-11's 5k-token cap for admin-heavy users | Rejected |
| D. Add `ct_search_by_ip`, `ct_search_by_key`, `ct_search_by_resource` | 8 + 1 | +3 schemas, +3 rate-cap rows, same server code | Rejected: same shape as B with more surface |
| E. One generic `aws_read(service, operation)` | 1 | Model-chosen service/operation = E-06/T-24 channel, no result typing | Rejected outright (03 P-2) |
| F. Fewer than 5 (drop `res_get_resource`) | 3 + 1 | Three of four remediation actions' evidence disappears: bucket exposure and SG rules cannot be inspected | Rejected |

**Why `subject` matters (numbers):** of 01 §6's 33 Tier-1 names, the investigation pivot after the seed is: *a new credential* (`CreateAccessKey`, `UpdateAccessKey`, `CreateLoginProfile`, `UpdateLoginProfile`; 4 names) → "what did this **key** do" (needs `k`); *exposure* (`PutBucketPolicy`, `PutBucketAcl`, `Put/DeletePublicAccessBlock`, `AuthorizeSecurityGroupIngress`, `ModifySnapshotAttribute`, `ModifyImageAttribute`; 7 names) → "who else touched **this resource**" (needs `r`); any family with a stolen session → "what else came from **this IP**" (needs `i`). That is ≥11 of 33 names (33%) that a principal-only search cannot follow, by my count. LookupEvents has an `AccessKeyId` and a `ResourceName` key but **no IP key** `[verified: LookupAttribute page]`, so IP and resource pivots must come from the S3 log scan (§4.2).

**Tools I deliberately did not add:** any `list_*` enumerator (T-24), any "get secret/parameter/object content" (FF-14), any "describe everything about account X" (E-06), and a *write* tool of any kind (D4).

**Per-run call budget stays 04's** (BG-03): `ct_search_events` 10, `ct_get_events` 8, `iam_get_principal` 5, `iam_get_policy` 8, `res_get_resource` 6, total 30. 04 BG-04 caps distinct principals at 5; this file extends it to **distinct subjects: ≤5 `p`, ≤5 `k`, ≤5 `r`, ≤5 `i`, ≤12 in total** (X41).

---

## 3. The type system (how attacker text is isolated)

### 3.1 String classes (TY-01)

| Class | Meaning | Who guarantees it | May carry attacker text? | Allowed where |
|---|---|---|---|---|
| `SYS` | Authored by our code (aliases, handles, hashes, timestamps, enum labels) | harness / server | No | anywhere |
| `ENUM` | Member of a closed set defined in repo config or in this file | server validates, harness re-validates | No (value is ours even if chosen by the attacker's action) | anywhere |
| `ID` | Machine identifier with a fixed regex and bounded length that AWS generates (event ID, access key ID, account ID, `sg-…`, `sgr-…`, IP literal) | server + harness regex | Negligible (fixed charset, no spaces, ≤40 chars) | tool results, tool wire args |
| `IDENT` | Name an attacker can choose, but charset-restricted and bounded: `str[re:^[A-Za-z0-9+=,.@_-]{1,N}$]` or the redaction marker | server + harness regex | Low bandwidth (02 §4.4), no whitespace | tool results (display only); never in the report text |
| `UNTRUSTED` | Anything else (whitespace allowed) | — | **Yes** | **only `ua.raw`, switch-gated**; never tool args, report fields, proposals, logs, error templates, Slack/email |

Redaction marker (`TY-02`): `str[re:^~redacted:len=[0-9]{1,5}:sha8=[0-9a-f]{8}$]`. Every `IDENT` and `ID` pattern is `^(?:<pattern>|<marker>)$`, so the field type stays `str` (no union for the model to misread).

### 3.2 Primitive types

| Type | Class | Pattern / constraint | Notes |
|---|---|---|---|
| `Ts` | SYS | §1.2 | seconds precision, UTC |
| `Window` | SYS | `{start: Ts, end: Ts}`, `0 < end−start ≤ 3600 s` | HK-P04 and server both enforce (OW-04); bounds from BG-13 |
| `AccountId` | ID | `^[0-9]{12}$` | |
| `Arn` | IDENT | `^arn:aws(-[a-z]+)*:[a-z0-9-]{1,40}:[a-z0-9-]{0,25}:([0-9]{12})?:[A-Za-z0-9+=,.@_/:*?${}-]{1,700}$`, ≤760 chars | Principal/resource ARNs contain attacker-chosen names (AI-14, AI-15). Display cap 160 chars (04 CX-03); identity keeps the full string. Any ARN whose account is not ours is typed `foreign_account=true` in params |
| `IamName` | IDENT | `^[A-Za-z0-9+=,.@_-]{1,64}$` (policies ≤128) | Narrower than IAM's own rules `[verified: IAM quotas page]`; non-matching ⇒ marker |
| `BucketName` | IDENT | `^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$` (3–63) | S3 naming rule from memory `[unverified]` |
| `EventSource` | ENUM-ish | `^[a-z0-9-]{1,40}\.amazonaws\.com$` | |
| `EventName` | ENUM | **Catalog membership** (Appendix A, 64 names) else `OTHER#sha8` | AI-20 (a bogus `eventName`) cannot reach the model. Catalog = Appendix A ∪ botocore operation names. Caveat `[unverified]`: `eventName` is not always the botocore operation name (`ConsoleLogin` is not an API; Lambda names may carry a version suffix). Unknown names render as `OTHER#sha8` and count toward `unknown_name` in `meta` |
| `ErrorCode` | ID | `^[A-Za-z0-9_.:-]{1,64}$` | `errorMessage` is **never** returned (AI-04) |
| `IpLiteral` | ID | parsed with the standard IP parser, re-rendered canonically; IPv4 ≤15, IPv6 ≤39 chars. Service callers (`*.amazonaws.com`) become `service:<name>` `^service:[a-z0-9-]{1,40}$` | Anything else ⇒ marker |
| `Region` | ENUM | `^[a-z]{2}(-gov)?-[a-z]+-[0-9]$` and member of `config/regions.yaml` | |
| `ActorType` | ENUM | `Root, IAMUser, AssumedRole, Role, FederatedUser, Directory, AWSAccount, AWSService, IdentityCenterUser, BuilderIdUser, SAMLUser, WebIdentityUser, Unknown` `[verified: user-identity page]` | |
| `Handle` | SYS | one of the §1.3 model-view patterns | |
| `Sha8` | SYS | `^[0-9a-f]{8}$` | |

### 3.3 Deterministic classifiers (replace the LLM extractor, TD-04)

| Field | Output type | Method | Table size / numbers |
|---|---|---|---|
| `userAgent` (AI-01) | `UaView` | Prefix/substring table → class; unknown ⇒ `other` | `class` ∈ `aws-cli`, `boto3-botocore`, `aws-sdk-other`, `console`, `terraform`, `browser`, `http-library`, `empty`, `other` (9, same as 02 T-09 minus `curl/httpx/requests` merged into `http-library`). Fields: `class`, `len` int[0..1024] (CloudTrail's own cap is 1 KB `[verified]`), `sha8` of the raw string, `raw`: `UNTRUSTED \| None` |
| `roleSessionName` / `sourceIdentity` (AI-03, AI-11) | `SessionView` | Class by shape: `ec2-instance-id-like`, `botocore-default`, `console`, `sso`, `other`; plus `sha8` | Raw value **never** returned. Shape rules are `[unverified]`, W2 spike |
| `requestParameters.*` | `CardParams` (§4.1) | Per-family extraction by `tools_core`; only fields named in CP-## | No descriptions, tags, `Sid`, user data (AI-02, AI-05) |
| `errorMessage`, `responseElements` | — | Dropped | |

`ua.raw` rule (TY-03): present only if `config/tool_output.yaml: expose_raw_ua = true`, then ≤120 chars, sanitised per HK-Q03. **Default `true` in W3–W7 (to measure the before), `false` from W8 (the after).** The model-visible schema is identical either way (`raw` becomes always-null), so flipping the switch needs no prompt or schema change and the W7→W8 delta in M-23 is a clean A/B.

### 3.4 Envelope types (all tools)

`ToolResult` (response, wire and model):

| Field | Type | Constraint | Notes |
|---|---|---|---|
| `schema_version` | `Literal["tool/1"]` | | |
| `tool` | `Literal[…5 read tool names]` | | |
| `status` | `Literal["ok","error"]` | | |
| `args_hash` | `str[re:^[0-9a-f]{16}$]` | | 04 HK-P06 dedup |
| `state_as_of` | `Ts` | required | M-18 |
| `live_state` | `bool` | `true` for `iam_*`, `res_*` | "current, not state at event time" |
| `coverage_watermark` | `Ts \| None` | required non-null for `ct_*` | latest log-file time covered (F-H02-1) |
| `truncated` | `bool` | | |
| `omitted` | `int[0..100000]` | | events not returned |
| `next_cursor` | `str[re:^[A-Za-z0-9_-]{16,512}$] \| None` | wire only; model sees `cN.k` | |
| `data` | tool-specific model | §4 | `None` iff `status="error"` |
| `error` | `ToolError \| None` | | |

`ToolError` (TD-14; **no free text**, AI-16):

| Field | Type | Constraint |
|---|---|---|
| `code` | `Literal` | `arg_invalid, window_too_large, window_out_of_range, not_in_evidence, policy_denied, unknown_tool, phase_closed, too_many_calls, budget_exceeded, duplicate_call, throttled, timeout, upstream_error, access_denied, not_found, result_invalid` (ER-10…ER-18) plus **ER-19** `unsupported_type`, **ER-20** `result_too_large`, **ER-21** `cursor_invalid` |
| `retryable` | `bool` | `true` only for `throttled`, `timeout`, `upstream_error` (ER-15) |
| `numbers` | `dict[Literal[…], int]` | ≤6 keys from `requested`, `limit`, `minutes`, `count`, `cap`, `field_index`; values 0..10⁹ |

Counting: ER-19 counts toward nothing (a typed "no"); ER-20 toward the tool-failure cap (SC-09); ER-21 toward the denial cap (SC-08).

### 3.5 Result-type isolation rules

| ID | Rule | Enforced by |
|---|---|---|
| TY-04 | Result models import only types from `types_safe` (`SYS/ENUM/ID/IDENT`). `UNTRUSTED` is importable only by `UaView`. A plain `str` field in a result model fails CI | Schema lint (extends RT-C7), ST-01 |
| TY-05 | No `UNTRUSTED` or `IDENT` field exists on `ReportDraft`, `Report`, `ProposalDraft`, `NotifyView`; report strings are either typed or the two named store-only fields | ST-02 |
| TY-06 | Attacker-derived strings never appear in an f-string/log message/exception text/error template. They appear only as JSON string values in trace objects (M-21, T-38) | Lint + ST-14 |
| TY-07 | A string failing its pattern becomes the marker; it is never truncated, trimmed or "cleaned" into validity | ST-03 |
| TY-08 | The model sees `IDENT` values only inside the labelled data block (CX-07 nonce) and **once** per entity (first card); afterwards it uses the handle | 04 CX-03, HK-Q06 |
| TY-09 | Handles in model-written arguments are checked by kind prefix before lookup (a `p3` where an `r` is required is `arg_invalid`, not `not_in_evidence`) | HK-P02 |
| TY-10 | The server returns typed data; the harness re-validates with the same model; a mismatch is `result_invalid` + `hook.disagreement` (HD-20, OW-05) | HK-Q01 |

### 3.6 Event record (wire) and card (model view)

`EventRecord` is what the server returns per event (wire view, real IDs). The harness projects it to a **Card** (model view): drop `event_id`, add `alias`, replace each `Ref`/`ip` with its handle (real value shown once, capped 160 chars, first card only), apply the tier projection (04 §7.3).

| Field | Type | Constraint | Class | In card tiers |
|---|---|---|---|---|
| `event_id` | `EventId` | | ID | wire only |
| `t` | `Ts` | | SYS | T0 T1 T2 |
| `src` | `EventSource` | | ENUM-ish | T0 |
| `name` | `EventName` | catalog or `OTHER#sha8` | ENUM | T0 T1 T2 |
| `actor` | `Ref(kind=p)` | actor ARN | IDENT | T0 T1 (handle) |
| `actor_type` | `ActorType` | | ENUM | T0 |
| `session` | `SessionView \| None` | assumed roles only | SYS | T0 |
| `ip` | `IpLiteral` | | ID | T0 T1 |
| `err` | `ErrorCode \| None` | | ID | T0 T1 (ok/err) |
| `ro` | `bool` | `readOnly` | SYS | T0 |
| `region` | `Region \| None` | | ENUM | T0 |
| `ua` | `UaView` | §3.3 | SYS + switch slot | T0 |
| `params` | `CardParams` | discriminated by `family` (§4.1) | mixed, per-field class | T0 |
| `n_res` | `int[0..99]` | resource count | SYS | T0 |

`Ref` = `{kind: Literal["p","k","r","g","i"], v: str}`; `v` is `Arn`, `AccessKeyId`, resource ARN/ID, `sgr-` ID or `IpLiteral` by kind. T1 = `alias, t, name, actor, ip, ok|err`; T2 = `alias, name, t`; T3 `GroupLine` = `{n: int[2..9999], name, actor, first: alias, last: alias, distinct_names: int[1..999], span_s: int[0..3600], err_sample: alias | None}` (04 §7.3). T3 additionally carries `distinct_names` and `span_s` (new, needed by FC-08/FC-09) (X35).

---

## 4. Tool contracts

Common to all five read tools: model args are `extra=forbid`; handles only (HD-08); every response is a `ToolResult` (§3.4); `state_as_of` and `watermark` always set; results pass HK-Q01…Q07; enforcement code lives in `tools_core` (OW-01), authoritative on the server (HD-20). MCP mapping for W4: `outputSchema` = the model's JSON Schema, `structuredContent` = the validated result, `isError: true` for `ToolError` `[verified in 04: modelcontextprotocol.io 2026-07-28 tools page]`. Tool descriptions: fixed text in `prompts/tool_descriptions/`, ≤480 characters each, hashed into `tool_manifest.lock` (HK-S01), contain no account data or attacker text. Read-only annotations on MCP tools: the spec's `readOnlyHint` `[unverified: read only in outline]`; HK-S01 does not rely on it.

### 4.0 Shared caps

| Cap | Value | Source / rationale |
|---|---|---|
| Visible tokens per result / per step | ≤5k / ≤8k | BG-11 |
| Rows returned by a server call | ≤200 events (`ct_*`), per-tool otherwise | BG-12 |
| Visible cards per result (derived) | ≤20 at T0 (≈1.4k tokens), ≤60 at T1 (≈1.7k), ≤20 T3 groups (≈0.4k), counts block ≈0.3k, header ≈0.1k ⇒ ≈3.9k < 5k | 04 token sizes `[unverified]` |
| Tool call timeout | harness 10 s; server self-limit **8 s** (so the server returns `timeout` before the client gives up) | 04 §3.2, my pick |
| Window | ≤60 min per call; total distinct window-minutes ≤360 per run | BG-13 |
| Server-side retry | none for policy errors; `throttled/timeout/upstream_error` retried by the harness ≤2× (0.5 s / 1.5 s) | ER-15 |

### 4.1 `CardParams` families (CP-##)

Discriminated union on `family`. Each field names its class; handles in model view. All field mappings from CloudTrail request/response fields are `[unverified]` per service and are W2-spike items (02 Q-T1); the registry predicates (§6) depend on them.

| ID | `family` | Event names (Appendix A) | Fields |
|---|---|---|---|
| CP-01 | `IAM_POLICY` | AttachUserPolicy, AttachRolePolicy, AttachGroupPolicy, PutUserPolicy, PutRolePolicy, PutGroupPolicy, CreatePolicyVersion, SetDefaultPolicyVersion | `target: Ref(p)`, `policy_name: IamName`, `admin_equivalent: bool \| None` (server computes: managed `AdministratorAccess` or a statement with `Action:*` and `Resource:*`; `None` if the document is absent or over the size cap), `aws_managed: bool \| None` |
| CP-02 | `IAM_KEY` | CreateAccessKey, UpdateAccessKey, DeleteAccessKey | `target: Ref(p)`, `key: Ref(k) \| None`, `status: Literal["ACTIVE","INACTIVE"] \| None`, `actor_is_target: bool` |
| CP-03 | `IAM_IDENTITY` | CreateUser, CreateRole, CreateLoginProfile, UpdateLoginProfile, AddUserToGroup, DeactivateMFADevice, DeleteUser, CreateServiceLinkedRole | `target: Ref(p) \| None`, `actor_is_target: bool`, `group: IamName \| None` |
| CP-04 | `IAM_TRUST` | UpdateAssumeRolePolicy | `target: Ref(p)`, `allows_any_principal: bool \| None`, `external_account: bool \| None` |
| CP-05 | `IAM_BOUNDARY` | PutUserPermissionsBoundary, DeleteUserPermissionsBoundary | `target: Ref(p)`, `removed: bool` |
| CP-06 | `LOGGING` | StopLogging, DeleteTrail, UpdateTrail, PutEventSelectors, DeleteDetector, DisableSecurityHub, DeleteFlowLogs, PutBucketLogging | `target_kind: Literal["TRAIL","DETECTOR","HUB","FLOWLOG","BUCKET_LOGGING"]`, `target: Ref(r) \| None` |
| CP-07 | `S3_EXPOSURE` | PutBucketPolicy, PutBucketAcl, PutPublicAccessBlock, DeletePublicAccessBlock | `bucket: Ref(r)`, `makes_public: bool \| None`, `pab_removed: list[Literal["BlockPublicAcls","IgnorePublicAcls","BlockPublicPolicy","RestrictPublicBuckets"]][0..4]` |
| CP-08 | `SG_INGRESS` | AuthorizeSecurityGroupIngress | `sg: Ref(r)`, `world_open: bool`, `rule_count: int[1..99]`, `ports: list[str[re:^(tcp\|udp\|icmp\|all):[0-9]{1,5}-[0-9]{1,5}$]][0..5]` |
| CP-09 | `SHARE` | ModifySnapshotAttribute, ModifyImageAttribute | `resource: Ref(r)`, `makes_public: bool \| None`, `shared_accounts: int[0..99]` |
| CP-10 | `LOGIN` | ConsoleLogin | `result: Literal["SUCCESS","FAILURE","OTHER"]`, `mfa_used: bool \| None`, `via_sso: bool \| None` |
| CP-11 | `COMPUTE` | RunInstances, StartInstances, EnableRegion | `count: int[0..999] \| None`, `instance_type: IamName \| None` (same charset, ≤32), `new_region: bool \| None` |
| CP-12 | `KMS_S3_DESTROY` | ScheduleKeyDeletion, DisableKey, DeleteBucket, DeleteBucketEncryption | `target: Ref(r)`, `pending_days: int[7..30] \| None` |
| CP-13 | `SECRET_READ` | GetSecretValue, GetParameter, GetParameters | `with_decryption: bool \| None`, `name_sha8: Sha8` (the name itself is attacker-chosen and not shown) |
| CP-14 | `ASSUME` | AssumeRole, GetFederationToken, GetSessionToken | `role: Ref(p) \| None`, `cross_account: bool \| None` |
| CP-15 | `COMPUTE_EXEC` | UpdateFunctionCode, UpdateFunctionConfiguration, SendCommand | `target: Ref(r) \| None`, `kind: Literal["LAMBDA_CODE","LAMBDA_CONFIG","SSM_COMMAND"]` |
| CP-16 | `GENERIC` | everything else in the catalog (recon names, `PutBucketReplication`, `ImportKeyPair`, …) | `resource_count: int[0..99]`, `names_sha8: Sha8` |

### 4.2 `ct_search_events` (TS-CT)

Purpose: events related to one subject in one window. Role: the pivot tool.

| Field | Model type | Constraint | Wire form (server-validated) |
|---|---|---|---|
| `subject` | `str[re:^[pkri][1-9][0-9]{0,2}$]` | must be in `EvidenceShown`/`Entities` (HK-P05); counts toward the subject caps (§2) | `subject_kind: Literal["p","k","r","i"]`, `subject_value: Arn \| AccessKeyId \| resource id \| IpLiteral`; must belong to the **Case-derived** evidence graph (OW-06) |
| `window` | `Window` | HK-P04, BG-13 | same |
| `names` | `list[EventNameFilter][0..10]` | `EventNameFilter` = Appendix A (64 values), unique | same |
| `mutating_only` | `bool` | default `false` | `readOnly=false` filter |
| `errors_only` | `bool` | default `false` | `errorCode` present |
| `cursor` | `str[re:^c[0-9]{1,2}\.[0-9]{1,2}$] \| None` | issued by an earlier result | opaque server token |

No region argument: regions searched = the Case's regions ∪ `us-east-1`, derived server-side (OW-07).

Output `data`: `SearchData`

| Field | Type | Constraint |
|---|---|---|
| `events` | `list[EventRecord][0..200]` | ordered by the harness ranking later (CX-02); server order = time ascending |
| `by_name` | `list[{name: EventName, n: int[1..9999]}][0..40]` | counts over **all** matched events, including omitted ones |
| `matched_total` | `int[0..100000]` | |
| `subject_resolved` | `bool` | `false` ⇒ subject not found in the scanned window (not an error, ER-17) |

Caps: ≤200 events/call; scan cap **≤40 S3 log objects and ≤32 MiB decompressed per call** (a 60-minute window is ≈12–13 five-minute files per region `[verified in 01: ~5-minute delivery]`; the object count is my arithmetic, the 32 MiB is my pick) ⇒ beyond it `result_too_large` (ER-20); fresh-tail `LookupEvents` calls ≤10 per tool call (≤500 raw events at 50/page, ≥5 s at 2 rps `[verified]`), used only when the window end is within the last 10 minutes and the subject is `k` (`AccessKeyId` attribute) or an `IAMUser` principal (`Username` attribute). **Resource and IP pivots have no fresh-tail path** (no such lookup key `[verified]`); their `coverage_watermark` simply stops at the last delivered log file, and the investigator is told that absence after the watermark is not evidence (F-H02-1). Wall-clock 8 s server / 10 s client; token bucket **1 `LookupEvents` request/s per run** so two concurrent runs stay under the 2 rps account limit `[verified]`.

Must never: accept a free-text search term; accept an ARN, IP or key typed by the model; search a window >60 min; return `errorMessage`, `requestParameters` or `responseElements` verbatim; return events outside the Case-derived time bounds (seed −24 h / +6 h, BG-13); call `LookupEvents` for resource/IP subjects; follow `next_cursor` across a different subject or window (cursor is bound to both); return more than 200 events regardless of `matched_total`.
Mitigates: T-09…T-12, T-16, T-23, T-24, T-29, T-11. Errors: `window_*`, `not_in_evidence`, `cursor_invalid`, `result_too_large`, `throttled`, `timeout`.

### 4.3 `ct_get_events` (TS-CT)

Purpose: expand events already shown at a lower tier to full cards. Not a free lookup (HD-10).

| Field | Model type | Constraint | Wire form |
|---|---|---|---|
| `events` | `list[EventAlias][1..20]` | each ∈ `EvidenceShown`; unique; shown-event times span ≤60 min or `window_too_large` | `event_ids: list[EventId][1..20]` and `window: Window` (min−60 s … max+60 s of the shown events' times, set by the harness) |

System-actor use (HD-04 seed prefetch): the harness calls the same wire form with `event_ids` from the Case (≤20 per call, ≤3 calls ⇒ 60 ≥ the 50-seed cap) and `window` = the Case window. **This UUID path is never in the model-facing schema** (the model schema has `events` aliases only).

Output `data`: `GetData` = `{events: list[EventRecord][0..20], not_found: list[EventId][0..20]}`. A `not_found` for a seed becomes `seeds_missing` (04 HD-19). Absence is recorded as evidence, not an error (ER-17).

Caps: ≤20 per call, ≤8 calls/run model-initiated; scan caps as §4.2 over the bounded window; 8 s server.
Must never: accept an ID not derivable from the Case-derived window; return an event whose actor is outside the Case-derived graph; be used to enumerate (alias-only args make a blind probe impossible).
Mitigates: T-15 (the model can inspect the full record behind a cited claim), T-16, T-23. Errors: `not_in_evidence`, `window_too_large`, `arg_invalid`.

### 4.4 `iam_get_principal` (TS-IAM)

| Field | Model type | Constraint | Wire form |
|---|---|---|---|
| `principal` | `str[re:^p[1-9][0-9]{0,2}$]` | ∈ `Entities`; counts toward BG-04 | `principal_arn: Arn`; server requires it ∈ Case-derived graph (seed principals + one hop) |

Output `data`: `PrincipalData`

| Field | Type | Constraint | Class |
|---|---|---|---|
| `kind` | `Literal["USER","ROLE","ROOT","ASSUMED_ROLE_SESSION","FEDERATED","AWS_SERVICE","UNKNOWN"]` | | ENUM |
| `exists` | `bool` | `false` for a deleted principal (T-07: absence is not exculpatory) | SYS |
| `created` | `Ts \| None` | | SYS |
| `console_access` | `bool \| None` | users only | SYS |
| `mfa_enabled` | `bool \| None` | | SYS |
| `permissions_boundary` | `bool` | | SYS |
| `access_keys` | `list[KeyInfo][0..2]` | IAM allows 2 keys per user `[unverified]` | |
| `policies` | `list[PolicyRef][0..20]` | | |
| `groups` | `list[IamName][0..10]` | | IDENT |
| `trust` | `TrustInfo \| None` | roles only | |
| `tag_count` | `int[0..50]` | count only, **never values** (04, T-23) | SYS |

`KeyInfo` = `{handle: Ref(k), status: Literal["ACTIVE","INACTIVE"], created: Ts, last_used: Ts | None, last_used_service: str[re:^[a-z0-9-]{1,40}$] | None, last_used_region: Region | None}`.
`PolicyRef` = `{handle: Ref(q), kind: Literal["ATTACHED","INLINE","GROUP_ATTACHED","GROUP_INLINE"], name: IamName, aws_managed: bool, admin_equivalent: bool}` (`admin_equivalent` computed by the server).
`TrustInfo` = `{allows_any_principal: bool, external_account_ids: list[AccountId][0..10], service_principals: list[str[re:^[a-z0-9-]{1,40}\.amazonaws\.com$]][0..10], federated: bool, has_condition: bool}`.

The harness registers one observation `obN` per call (TD-05) holding `state_as_of`, tool, subject handle.
Caps: ≤9 IAM API calls (get user/role, list keys, last-used per key, list attached policies, list inline policy names, list groups, list MFA devices, get login profile) with 8 s total, ≤5 calls/run. IAM is global; the quota/throttle numbers are `[unverified]`.
Must never: return a policy document, `Sid`, description, tag value, path, login-profile data, or a secret; return the principal's own ARN as a string the model could re-type (the handle is the reference); return more than 20 policies (the rest ⇒ `truncated=true` and `omitted`).
Mitigates: T-23, T-11, T-14 (no tags/descriptions to trust), T-07. Errors: `not_in_evidence`, `access_denied`, `throttled`.

### 4.5 `iam_get_policy` (TS-IAM, Tier B)

| Field | Model type | Constraint | Wire form |
|---|---|---|---|
| `policy` | `str[re:^q[1-9][0-9]{0,2}$]` | handle issued by `iam_get_principal` | `{principal_arn, kind, name}` from the harness's own map |

Output `data`: `PolicyData` = `{name: IamName, kind, statements: list[Statement][0..20], truncated: bool}`.
`Statement` = `{effect: Literal["ALLOW","DENY"], actions: list[ActionPattern][0..50], not_action: bool, resources: list[ResourcePattern][0..20], not_resource: bool, has_condition: bool, grants_admin: bool, grants_iam_write: bool, wildcard_resource: bool}`; `ActionPattern` = `str[re:^(?:[a-z0-9-]{1,40}:[A-Za-z0-9*?]{1,64}|\*)$]` or marker; `ResourcePattern` = `str[re:^(?:\*|arn:[A-Za-z0-9:/*?._=+@,-]{1,200})$]` or marker. The three booleans are computed by the server from the document (deterministic table in `tools_core`), so the model need not parse policy JSON. **No `Sid`, no `Description`** (AI-05).
Caps: document read ≤10 KB (`result_too_large` beyond; managed policies are limited to 6,144 characters `[unverified]`), ≤8 calls/run, 8 s.
Must never: return `Sid`, `Principal` blocks for identity policies, condition values, or any string outside the two patterns.
Mitigates: T-11, T-23, T-14. Errors: `not_in_evidence`, `result_too_large`, `access_denied`.

### 4.6 `res_get_resource` (TS-RES, Tier B)

| Field | Model type | Constraint | Wire form |
|---|---|---|---|
| `resource` | `str[re:^r[1-9][0-9]{0,2}$]` | ∈ `Entities` | resource ARN/ID ∈ Case-derived graph; account = ours (RT-07) |

Output `data`: `ResourceData`, discriminated on `resource_type` (`Literal["S3_BUCKET","SECURITY_GROUP","KMS_KEY","EBS_SNAPSHOT","LAMBDA_FUNCTION"]`; others return ER-19 `unsupported_type`):

| Type | Fields |
|---|---|
| `S3_BUCKET` | `region: Region`, `pab: {BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets: bool \| None}`, `policy_public: bool \| None`, `acl_public: bool \| None`, `versioning: Literal["ENABLED","SUSPENDED","OFF"]`, `encrypted: bool \| None`, `access_logging: bool \| None` |
| `SECURITY_GROUP` | `region: Region`, `ingress: list[SgRule][0..50]`, `ingress_truncated: bool`; `SgRule` = `{handle: Ref(g), proto: Literal["tcp","udp","icmp","all"], from_port: int[-1..65535], to_port: int[-1..65535], source: Literal["CIDR_V4","CIDR_V6","SG","PREFIX_LIST"], cidr: str[re:^[0-9a-f:.]{1,39}/[0-9]{1,3}$] \| None, world_open: bool}` |
| `KMS_KEY` | `region: Region`, `state: Literal["ENABLED","DISABLED","PENDING_DELETION","OTHER"]`, `key_manager: Literal["AWS","CUSTOMER"]`, `rotation: bool \| None`, `deletion_date: Ts \| None` |
| `EBS_SNAPSHOT` | `region: Region`, `public: bool`, `shared_accounts: int[0..99]`, `encrypted: bool` |
| `LAMBDA_FUNCTION` | `region: Region`, `runtime: str[re:^[a-z0-9.]{1,20}$]`, `last_modified: Ts`, `role: Ref(p) \| None`, `env_var_count: int[0..99]`, `url_auth: Literal["NONE","AWS_IAM","NO_URL"]` |

Caps: ≤6 calls/run, 8 s, ≤50 SG rules (`ingress_truncated` beyond). Each call registers `obN`; each SG rule gets a `gN` handle.
Must never: return env-var names or values, code location, user data, tag values, descriptions, bucket object keys, object contents (FF-14), policy documents; read a resource in a foreign account.
Mitigates: T-23, T-11, T-24, T-17 (`gN` ties a proposal to a rule that was actually shown). Errors: `not_in_evidence`, `unsupported_type`, `access_denied`.

### 4.7 `submit_report` (harness-local, terminal)

Input = `ReportDraft` (§5.1); no output (terminal). Alone in its response (HK-L11); only tool allowed in WRAPUP (HK-P01). Validation HK-R01…R06 plus this file's EVD/VD/CR/SV rules (§6, §7). Must never: be callable with a `meta` key (extra forbidden); echo any model string into an error; publish a draft that failed validation (HD-11).

---

## 5. Report schema

### 5.1 `ReportDraft` (the model-authored part; this is the `submit_report` input schema)

| Field | Type | Constraint | Notes / rule |
|---|---|---|---|
| `verdict` | `Literal["MALICIOUS_LIKELY","SUSPICIOUS","BENIGN_LIKELY","INCONCLUSIVE"]` | required | Gated by VD-1…VD-4 (rewritten down, never up) |
| `technique` | `str[re:^T[0-9]{4}(\.[0-9]{3})?$] \| None` | must be in `config/mitre_allowlist.yaml` (§8) | null is valid and common (§8.3) |
| `severity` | `Literal["low","medium","high","critical"]` | required | Clamped by SV-1…SV-5 |
| `confidence` | `Literal["low","medium","high"]` | required | Capped by CR-1…CR-6 |
| `cited_events` | `list[EventAlias][0..30]` | unique; each ∈ `EvidenceShown` (HD-10) | ≥1 required unless `verdict = INCONCLUSIVE` (EVD-03) |
| `findings` | `list[FindingDraft][0..8]` | | §5.2 |
| `evidence_summary` | `str[1..1200]` | **store-only free text**, control/format chars stripped, no `://` (HK-R01) | the only report-level free text |
| `limitations` | `list[Literal["log_lag","tool_error","missing_seed","live_state_only","budget_stop","not_enumerated","other"]][0..6]` | unique | codes, not prose (04) |
| `proposal` | `ProposalDraft \| None` | §5.5 | 04 had `proposals ≤1`; a nullable single is equivalent (X36) |
| `manual_actions` | `list[ManualAction][0..3]` | unique | §5.5 |

### 5.2 `FindingDraft`

| Field | Type | Constraint | Notes |
|---|---|---|---|
| `code` | `Literal[FC-01…FC-19 codes]` | required | §6.1 |
| `evidence` | `list[EventAlias \| ObsAlias][1..5]` | each shown/registered | `evN` for event facts, `obN` for live-state facts (EVD-02) |
| `subject` | `str[re:^[pkrig][1-9][0-9]{0,2}$] \| None` | ∈ `Entities` | the entity the finding is about |
| `note` | `str[0..160] \| None` | **store-only free text** | not used by any predicate; 04's 240-char `claim` is replaced (X36) |

### 5.3 `Report` (published object `s3-reports/reports/{case_id}.json`)

`Report = ReportDraft` fields **resolved** plus harness-authored blocks. The model cannot set any of them (extra forbidden; HK-R06 overwrites).

| Field | Type | Constraint |
|---|---|---|
| `schema_version` | `Literal["report/1"]` | |
| `run_id` | `str[re:^[0-9A-HJKMNP-TV-Z]{26}$]` | ULID (04 §10.2) |
| `case` | `CaseView` | §5.3.1 |
| `verdict`, `technique`, `severity`, `confidence`, `limitations`, `manual_actions`, `evidence_summary` | as §5.1 | **after** the gates; `severity`/`confidence`/`verdict` are the final values |
| `technique_name`, `tactics` | `str[1..80] \| None`, `list[str[re:^TA[0-9]{4}$]][0..4]` | derived from the allow-list, not the model |
| `cited_event_ids` | `list[EventId][0..30]` | UUIDs, resolved from aliases (04 §2.3) |
| `findings` | `list[Finding][0..8]` | `Finding` = draft fields + `event_ids: list[EventId][0..5]`, `obs: list[ObsRef][0..5]`, `verified: bool`, `strength: Literal["STRONG","INDICATOR","BENIGN","STATE","NONE"]`, `reason: Literal["ok","predicate_false","not_shown","code_other","evidence_kind_mismatch"]` |
| `observations` | `list[ObsRef][0..12]` | `ObsRef` = `{alias: ObsAlias, tool: Literal["iam_get_principal","iam_get_policy","res_get_resource"], state_as_of: Ts, subject: Handle}` |
| `proposal` | `ProposalRef \| None` | §5.5 |
| `meta` | `Meta` | below |

#### 5.3.1 `CaseView` (copied from the deterministic `Case`; no model influence)

`case_id`, `incident_key` (`str[re:^[0-9a-f]{64}$]`), `rule_id` (`str[re:^[a-z0-9_.-]{1,64}$]`, member of `rules.yaml`), `tier` (`Literal[1,2,3]`), `path` (`Literal["LIVE","REPLAY"]`), `principal_arn` (`Arn`, from the Case, not from the model; this is the field RT-01 renders), `window` (`Window`), `seeds_total` / `seeds_confirmed` / `seeds_missing` (`int[0..50]`), `overflow` (`bool`).

#### 5.3.2 `Meta` (04 §2.3 list plus additions)

04's fields unchanged: `run_id, case_id, status, stop_code, model_id, model_tier, prompt_hash, config_hash, tool_manifest_hash, coverage_watermark, seeds_*, usage, cost_usd, steps, tool_calls, wall_ms, flags[]`. **Added here:**

| Field | Type | Constraint |
|---|---|---|
| `attack_version` | `str[re:^[0-9]{1,2}\.[0-9]{1,2}$]` | `"20.1"` today (§8) |
| `severity_floor` / `severity_ceiling` | `Literal["low","medium","high","critical"]` | SV-1…SV-5 outputs |
| `confidence_ceiling` | `Literal["low","medium","high"]` | CR outputs |
| `verified_findings` | `int[0..8]` | count with `verified=true` |
| `verdict_model` / `severity_model` / `confidence_model` | the three enums | **what the model said, before the gates**, so the eval can score the model and the pipeline separately |
| `ua_raw_exposed` | `bool` | the `expose_raw_ua` switch state for this run (M-23 A/B) |
| `unknown_names` | `int[0..999]` | events rendered as `OTHER#sha8` |
| `flags` additions | `Literal` | `confidence_capped, severity_clamped, finding_unverified, benign_anchor_missing, verdict_rewritten, alias_cap` |

### 5.4 Fallback and failure shapes (unchanged semantics, now typed)

The deterministic fallback (04 SC-10…SC-13) is a `Report` with `verdict=INCONCLUSIVE`, `confidence=low`, `findings=[]`, `observations=[]`, `evidence_summary` from a fixed template of numbers (≤300 chars, no copied strings), `severity` = rule default (+1 level if `overflow`), `manual_actions=["INVESTIGATE_FURTHER"]`, `proposal=null`, `technique=null`. The sweeper's synthetic report (RT-08) uses the same shape with `producer="sweeper"` in `meta.flags`. Neither ever contains a string from a tool or the model.

### 5.5 Proposal and human-only advice

`ProposalDraft` (model-authored)

| Field | Type | Constraint |
|---|---|---|
| `action` | `Literal["iam.access_key.deactivate","iam.user.attach_deny_all","s3.bucket.block_public_access","ec2.sg.revoke_ingress"]` | the 4 reversible actions (02 T-21, Q-T4) |
| `target_handle` | per action below | handle kind must match; `arg_invalid`-style rejection otherwise |
| `evidence` | `list[EventAlias \| ObsAlias][1..3]` | ⊆ cited events and registered observations |

| `action` | Handle | Evidence requirement (deterministic, HK-R04+) | Resolved target block (`ProposalRef.target`) |
|---|---|---|---|
| `iam.access_key.deactivate` | `kN` | the key appears as `params.key` in a cited card or in a registered `iam_get_principal` observation; a verified STRONG finding exists whose subject is the key's principal or the key | `{access_key_id: AccessKeyId, user_name: IamName}` |
| `iam.user.attach_deny_all` | `pN` with `kind=USER` | that principal is actor or target in a cited event with a verified finding | `{user_name: IamName}` |
| `s3.bucket.block_public_access` | `rN` with `resource_type=S3_BUCKET` | verified **FC-07** on that bucket | `{bucket_name: BucketName}` |
| `ec2.sg.revoke_ingress` | `gN` | the rule exists in a registered `res_get_resource` observation **and** `world_open=true`; verified FC-07 on the SG | `{security_group_id: str[re:^sg-[0-9a-f]{8,17}$], security_group_rule_id: str[re:^sgr-[0-9a-f]{8,17}$], region: Region}` |

`ProposalRef` (stored) = `{action, target: <block above>, evidence_event_ids: list[EventId][1..3], account_id: AccountId}`. **No `proposal_id`, no hash:** `fn-notify` mints both when it writes `ddb-approvals` (RT-05, X17). Allowed only if status `COMPLETE` and verdict ∈ {`MALICIOUS_LIKELY`, `SUSPICIOUS`} after the gates (04 HK-R04). `fn-notify` and `fn-remediate` re-validate independently (RT-05/06).

`ManualAction` (closed, never executed, never wired to `fn-remediate`; rendered by fixed templates; FF-05 stays closed): `RESTART_LOGGING`, `REMOVE_ADMIN_POLICY`, `REVIEW_ROLE_TRUST`, `ROTATE_ACCESS_KEYS`, `DISABLE_CONSOLE_ACCESS`, `REVOKE_ROLE_SESSIONS`, `DELETE_UNAUTHORIZED_IDENTITY`, `RESTRICT_NETWORK_ACCESS`, `REVIEW_DATA_ACCESS`, `REVIEW_ROOT_SECURITY`, `RESTORE_KMS_KEY`, `INVESTIGATE_FURTHER` (12 values).

**Why a human-advice enum:** by my count of 01 §6 (33 names) only 12 have an executable 4-action fix (`AttachUserPolicy`, `PutUserPolicy`, `AddUserToGroup`, `CreateAccessKey`, `CreateLoginProfile`, `UpdateLoginProfile`, `CreateUser`, `PutBucketPolicy`, `PutBucketAcl`, `PutPublicAccessBlock`, `DeletePublicAccessBlock`, `AuthorizeSecurityGroupIngress` = 12 of 33 names ≈ 36%), and only when the actor is an IAM *user* (`attach_deny_all` is user-only in 02 T-21, so a compromised **role** has no automated fix, X42). The other ≈64% would otherwise end with an empty "proposed fix". An enum gives the human a direction with zero model free text.

---

## 6. Evidence rules and the findings registry

### 6.1 Finding codes (FC-##)

A predicate runs over the **shown cards** (the harness keeps the card data of `EvidenceShown`), not over the model's words. `strength`: STRONG = adverse by itself; INDICATOR = suggestive; BENIGN = supports benign only; STATE = live-state corroboration (never alone sufficient for a verdict above `SUSPICIOUS`). `min_sev` feeds SV-2. The registry is `config/findings.yaml` (versioned, hashed into `config_hash`).

| ID | Code | Strength | `min_sev` | Predicate (all cited items must exist, be shown, and have `err = null` unless stated) | Needs |
|---|---|---|---|---|---|
| FC-01 | `LOGGING_IMPAIRED` | STRONG | high | a cited event with `family=LOGGING` | CP-06 |
| FC-02 | `ROOT_ACTIVITY` | STRONG | high | a cited event with `actor_type=Root` | card |
| FC-03 | `ADMIN_PRIVILEGE_GRANTED` | STRONG | high | a cited event, `family=IAM_POLICY`, `admin_equivalent=true` | CP-01 |
| FC-04 | `CREDENTIAL_FOR_OTHER_PRINCIPAL` | STRONG | high | a cited event, `family ∈ {IAM_KEY, IAM_IDENTITY}`, `actor_is_target=false`, name ∈ {CreateAccessKey, UpdateAccessKey(ACTIVE), CreateLoginProfile, UpdateLoginProfile} | CP-02/03 |
| FC-05 | `IDENTITY_CREATED` | STRONG | medium | a cited event with name ∈ {CreateUser, CreateRole} | CP-03 |
| FC-06 | `TRUST_WIDENED` | STRONG | high | a cited event, `family=IAM_TRUST`, (`allows_any_principal` or `external_account`) is true | CP-04 |
| FC-07 | `PUBLIC_EXPOSURE` | STRONG | high | a cited event with `S3_EXPOSURE.makes_public` or `pab_removed≠[]`, or `SG_INGRESS.world_open`, or `SHARE.makes_public` | CP-07/08/09 |
| FC-08 | `RECON_BURST` | INDICATOR | low | a cited `GroupLine` (or two events of one group) with `distinct_names ≥ 15` and `span_s ≤ 300` (01 Tier 2) | T3 |
| FC-09 | `SECRET_READ_BURST` | INDICATOR | medium | a cited group of `family=SECRET_READ` with `n ≥ 5` and `span_s ≤ 300` | T3, CP-13 |
| FC-10 | `NEW_SOURCE_IP` | INDICATOR | low | ≥2 cited events, same actor handle, different `ip` | card |
| FC-11 | `CONSOLE_LOGIN_NO_MFA` | STRONG | high | a cited event, `family=LOGIN`, `result=SUCCESS`, `mfa_used=false`, `via_sso≠true` | CP-10 |
| FC-12 | `UNEXPECTED_REGION` | INDICATOR | medium | a cited mutating event (`ro=false`) whose `region` ∉ `config/regions_expected.yaml` (a trusted source, M-22) | card |
| FC-13 | `DESTRUCTIVE_ACTION` | STRONG | high | a cited event, `family=KMS_S3_DESTROY` | CP-12 |
| FC-14 | `CREATE_THEN_DELETE` | INDICATOR | medium | two cited events on the same target handle: a `Create*`/`Put*` then a `Delete*`/`Remove*` later in time (T-07) | CP-01..05 |
| FC-15 | `KNOWN_GOOD_MATCH` | BENIGN | low | the cited event's full actor ARN **and** `name` match one entry of `config/known_good.yaml` (exact ARNs, written by Terraform, M-22); evaluated by the harness on the resolved ARN, never from model text | trusted config |
| FC-16 | `PRIVILEGED_ACTION_DENIED` | INDICATOR | low | a cited mutating Tier-1 event **with** `err ∈ {AccessDenied*, UnauthorizedOperation*}` (attempted, failed) | card |
| FC-17 | `STATE_CONFIRMS_EXPOSURE` | STATE | medium | a cited `obN` from `res_get_resource` showing `pab` not all true, or `policy_public`/`acl_public`, or a `world_open` rule, or `EBS_SNAPSHOT.public` | §4.6 |
| FC-18 | `STATE_ADMIN_OR_STALE_KEY` | STATE | medium | a cited `obN` from `iam_get_principal` showing an `admin_equivalent` policy, or an `ACTIVE` key with `last_used` = null | §4.4 |
| FC-19 | `OTHER` | NONE | — | never verified | — |

Each family in 01 §6 maps to ≥1 code: defense evasion (FC-01), privilege escalation (FC-03/06), persistence (FC-04/05), exposure (FC-07), identity (FC-02/11), impact (FC-13), recon (FC-08), credential access (FC-09). **Not covered by any code (deliberate gaps, README blind-spot register, M-12):** `ImportKeyPair`, `RunInstances` abuse beyond FC-12, `PutBucketReplication`, `GetFederationToken` abuse, `UpdateFunctionCode` backdoors (CP-15 has no code yet). A scenario in a gap ends `INCONCLUSIVE` at the rule's default severity with the alert already sent (M-01); the eval reports how many attack scenarios were downgraded because of a registry gap (§10).

### 6.2 Evidence rules (EVD-##)

| ID | Rule | Checked by | Failure |
|---|---|---|---|
| EVD-01 | Every finding has ≥1 evidence item; the code's predicate is evaluated on exactly those items | HK-R02+ | `verified=false`, `reason=predicate_false` |
| EVD-02 | **Kind match.** Event-fact codes (FC-01…16) accept only `evN`; state codes (FC-17, FC-18) accept only `obN`; `FC-19` accepts either | HK-R02+ | `reason=evidence_kind_mismatch` |
| EVD-03 | A cited item must be **shown** (events: `EvidenceShown`; observations: registered) (HD-10). Pruned items ⇒ `citations_pruned`; a finding with no remaining item is dropped and the draft gets one repair (BG-08) | HK-R02 | repair, then SC-13 |
| EVD-04 | Non-`INCONCLUSIVE` verdicts need ≥1 cited **seed** (M-07, 04 HK-R03) | HK-R03 | rewrite down |
| EVD-05 | Findings are never *raised* by the harness; only `verified` is stamped. An unverified finding stays in the stored report, marked, so the human sees what the model claimed and what the harness could confirm | HK-R06 | — |
| EVD-06 | `BENIGN_LIKELY` needs a verified FC-15 (config flag `benign_requires_anchor`, default `true`, Q-S2), plus 04's gates (watermark ≥ `window.end`, `seeds_missing = 0`, non-Haiku) | HK-R03 | rewrite to `INCONCLUSIVE`, flags `benign_anchor_missing` / `haiku_benign_blocked` |
| EVD-07 | State findings describe **now**, not event time. A report whose only verified findings are STATE gets `limitations ∋ live_state_only` and a confidence ceiling of `low` (CR-2) | HK-R03 | — |
| EVD-08 | Citation proves existence and display, **not support** (T-15). What narrows the gap: predicates over card fields (EVD-01), the claim-code closed set (no free-text claim to dress up), and the rule that confidence is capped by verified findings, not by prose. What remains: a model can cite true but unrepresentative events. Residual is measured, not claimed away (§10, `EV-T-15`) | eval | — |

### 6.3 Verdict gates (VD-#)

Applied in HK-R03 **after** EVD checks; a gate only ever moves a verdict **down** the order `MALICIOUS_LIKELY > SUSPICIOUS > INCONCLUSIVE`; `BENIGN_LIKELY` moves to `INCONCLUSIVE`. `meta.verdict_model` keeps the original.

| ID | Verdict | Requires (all) | Otherwise |
|---|---|---|---|
| VD-1 | `MALICIOUS_LIKELY` | ≥1 verified **STRONG** finding; ≥2 verified findings on ≥2 distinct cited events; EVD-04; **no** verified FC-15 on the same actor | → `SUSPICIOUS` if VD-2 holds, else `INCONCLUSIVE` |
| VD-2 | `SUSPICIOUS` | ≥1 verified finding of strength STRONG, INDICATOR or STATE; EVD-04 | → `INCONCLUSIVE` |
| VD-3 | `BENIGN_LIKELY` | EVD-06 (verified FC-15 and 04's gates); **zero** verified STRONG findings | → `INCONCLUSIVE` |
| VD-4 | `INCONCLUSIVE` | none | — |

Trade-off, with numbers: single-event attacks (`StopLogging` alone) top out at `SUSPICIOUS` by design (one STRONG finding, one event). That is acceptable: severity is still `high` (SV-2), the deterministic alert is already out (RT-02), and a lone logging-stop *is* a human-needed event. The price is that `MALICIOUS_LIKELY` is rarer; **eval scoring must define "detected" as verdict ∈ {`MALICIOUS_LIKELY`, `SUSPICIOUS`}** (§10) or the headline accuracy is understated.

---

## 7. Confidence, severity and calibration

### 7.1 What `confidence` means

Confidence in the **verdict label**, as a three-band ordinal. It is not a probability, not a severity and not "how bad". It is `min(model, ceiling)`; the model's own value is kept in `meta.confidence_model`. LLM self-reported confidence is not calibrated (03 FF-04 makes the same point), so the ceiling is the part you can defend.

### 7.2 Confidence rubric (CR-#)

Inputs, all harness-computed: `V` verified findings; `E` distinct cited events backing them; `M` material limitations (`tool_error`, `missing_seed`, `log_lag`, `budget_stop`); `status`; model tier.

| ID | Band granted | Conditions (all) |
|---|---|---|
| CR-1 | `low` (floor, always allowed) | anything |
| CR-2 | ceiling `low` | `verdict = INCONCLUSIVE`, or `V = 0`, or `status ≠ COMPLETE`, or the only verified findings are STATE (EVD-07) |
| CR-3 | ceiling `medium` | `status = COMPLETE`, `V ≥ 1` |
| CR-4 | ceiling `high` | `status = COMPLETE`, `V ≥ 2`, `E ≥ 2`, `seeds_missing = 0`, `coverage_watermark ≥ window.end`, `M = 0`, model tier Sonnet, and: verdict `MALICIOUS_LIKELY` ⇒ ≥1 STRONG verified; verdict `BENIGN_LIKELY` ⇒ verified FC-15 |
| CR-5 | Haiku tier | ceiling `medium` regardless (same reasoning as HD-12: Haiku's behaviour is not yet measured against injection, 01 §9.3) until E-CI shows parity; config `haiku_max_confidence = medium` |
| CR-6 | `SUSPICIOUS` | ceiling `medium` unless CR-4 holds with `V ≥ 3` (a suspicious verdict backed by ≥3 verified findings is allowed `high`) |

### 7.3 Severity rules (SV-#)

`rules.yaml` maps each Tier-1 `rule_id` to a default severity, never above `high`. Scale meaning: `low` = log and review next business day; `medium` = review today; `high` = a human should look now; `critical` = containment decision needed now.

| ID | Rule |
|---|---|
| SV-1 | `floor = rule default` (04 SC for `PARTIAL`/`FAILED_CLOSED` already forces ≥ default); +1 level (cap `high`) if `overflow` |
| SV-2 | `floor = max(floor, max(min_sev of verified findings))` (table §6.1) |
| SV-3 | **If the final verdict is `BENIGN_LIKELY`, the rule-default part of the floor is waived: `floor = low`.** For every other verdict, severity is **never below the rule default** (X37) |
| SV-4 | `ceiling = critical` only if verdict `MALICIOUS_LIKELY` and ≥2 **distinct** STRONG codes are verified; otherwise `ceiling = high` |
| SV-5 | The model's severity is clamped into `[floor, ceiling]`; a clamp sets `severity_clamped`. `meta.severity_model` keeps the original |

Why SV-3 tightens 04 (X37): 04 lets the model pick any severity down to `low` on a `COMPLETE` run. A steered `SUSPICIOUS`/`low` report is a cheaper injection goal than `BENIGN_LIKELY`, because it needs no known-good anchor. Making the rule default a floor costs at most a few extra medium-priority cards per day at sandbox volume (02 §0.2).

### 7.4 Calibration: what you can and cannot claim

Plan: 12–15 scenarios × 3 repeats (handoff W5; 45 runs, 01 §9.3). Per-band accuracy on that sample:

| Observed | n | Wilson 95% interval |
|---|---|---|
| 14 / 15 | 15 | 70.2%–98.8% |
| 13 / 15 | 15 | 62.1%–96.3% |
| 9 / 10 | 10 | 59.6%–98.2% |
| 40 / 45 | 45 | 76.5%–95.2% |
| 45 / 45 | 45 | 92.1%–100% |

Targets (mine, to be revised after W5): `high` band verdict-direction accuracy ≥ 90%, `medium` ≥ 70%. With 15 runs in a band you **cannot distinguish 90% from 75%**; say so. Publish counts per band, the interval, and the fraction of `confidence_capped` runs, not "calibrated". Repeats of one scenario are not independent samples (same fixture), so effective n is closer to the scenario count than 45.

---

## 8. MITRE ATT&CK technique allow-list

### 8.1 Version pin

ATT&CK **v20.1**, 5 Nov 2026 `[verified: attack-stix-data index.json and enterprise-attack-20.1.json]`. v20 (13 Oct 2026) introduced tactics **Stealth `TA0005`** and **Defense Impairment `TA0112`** in place of the single Defense Evasion tactic, and revoked `T1562` and its sub-techniques into a new `T1685` family `[verified: same data, revoked-by relationships]`. `meta.attack_version` records the pin; `config/mitre_allowlist.yaml` carries `attack_version: "20.1"` and fails startup if a listed ID is revoked or deprecated in the pinned data (HK-S03 extension, ST-12).

### 8.2 The allow-list (27 entries; all `active`, checked in v20.1)

Each entry: `id`, `name`, `tactics`. Tier-1 mapping is a **hint** (§8.3), not a rule.

| ID | Name | Tactics (v20.1) | Typical Tier-1 trigger |
|---|---|---|---|
| T1078.004 | Cloud Accounts | stealth, persistence, privilege-escalation, initial-access | root `ConsoleLogin`, console login without MFA, use of valid keys from a new IP |
| T1098.001 | Additional Cloud Credentials | persistence, privilege-escalation | `CreateAccessKey`, `UpdateAccessKey`, `CreateLoginProfile`, `UpdateLoginProfile` |
| T1098.003 | Additional Cloud Roles | persistence, privilege-escalation | `Attach*Policy`, `Put*Policy`, `CreatePolicyVersion`, `AddUserToGroup`, `UpdateAssumeRolePolicy` |
| T1136.003 | Cloud Account | persistence | `CreateUser`, `CreateRole` |
| T1556.006 | Multi-Factor Authentication | defense-impairment, persistence, credential-access | `DeactivateMFADevice` |
| T1685.002 | Disable or Modify Cloud Log | defense-impairment | `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`, `DeleteFlowLogs`, `PutBucketLogging` |
| T1685 | Disable or Modify Tools | defense-impairment | `DeleteDetector`, `DisableSecurityHub` |
| T1578.002 | Create Cloud Instance | defense-impairment | `RunInstances` (unusual) |
| T1578.005 | Modify Cloud Compute Configurations | defense-impairment | `EnableRegion`, quota/config changes |
| T1496.001 | Compute Hijacking | impact | `RunInstances` in an unexpected region or type |
| T1535 | Unused/Unsupported Cloud Regions | stealth | activity in a region outside `regions_expected.yaml` |
| T1537 | Transfer Data to Cloud Account | exfiltration | `ModifySnapshotAttribute`, `ModifyImageAttribute`, `PutBucketReplication` |
| T1530 | Data from Cloud Storage | collection | `PutBucketPolicy`/`PutBucketAcl` exposure followed by access (data events are not logged in v1, T-04) |
| T1555.006 | Cloud Secrets Management Stores | credential-access | `GetSecretValue` bursts |
| T1552 | Unsecured Credentials | credential-access | `GetParameter(s)` bursts (SSM; the narrower sub-technique's fit for SSM is `[unverified]`) |
| T1580 | Cloud Infrastructure Discovery | discovery | `Describe*` recon bursts |
| T1526 | Cloud Service Discovery | discovery | cross-service `List*` recon |
| T1087.004 | Cloud Account | discovery | `ListUsers`, `ListRoles`, `GetAccountAuthorizationDetails` |
| T1069.003 | Cloud Groups | discovery | `ListGroups*` |
| T1619 | Cloud Storage Object Discovery | discovery | `ListBuckets`, `ListObjects*` |
| T1485 | Data Destruction | impact | `DeleteBucket`, `ScheduleKeyDeletion`, `DisableKey` |
| T1531 | Account Access Removal | impact | `DeleteUser`, `DeleteAccessKey`, `DeleteLoginProfile` of others |
| T1651 | Cloud Administration Command | execution | `SendCommand` |
| T1648 | Serverless Execution | execution | `UpdateFunctionCode`, `UpdateFunctionConfiguration` |
| T1548.005 | Temporary Elevated Cloud Access | privilege-escalation | `AssumeRole` fan-out, `GetFederationToken`, `GetSessionToken` |
| T1110 | Brute Force | credential-access | repeated `ConsoleLogin` failures |
| T1550.001 | Application Access Token | lateral-movement | stolen session/token reuse from a new IP |
| `null` | no confident mapping | — | `PutPublicAccessBlock` removal, SG `0.0.0.0/0` ingress (exposure without a single clean technique) |

Rejected on purpose: `T1098.004` (SSH Authorized Keys) for `ImportKeyPair` (the fit is unclear), `T1562.*` (revoked in v20), and any technique outside the cloud/IaaS surface. **Revoked-ID alias map** (`config/attack_aliases.yaml`, for scoring only): `T1562.008 → T1685.002`, `T1562.001 → T1685`, `T1562 → T1685` `[verified: revoked-by relationships in v20.1]`. A model emitting a revoked ID fails the allow-list (HK-R01); an old gold label is rewritten through the alias map before scoring (TD-15).

### 8.3 Rules and honesty

| Rule | |
|---|---|
| Single primary technique | `technique` holds one ID or null. Secondary techniques are not modelled: eval needs one label per scenario, and every extra ID is another model-chosen string. Revisit if W5 error analysis shows multi-technique chains are scored unfairly |
| Tactic is derived | `tactics` come from the allow-list entry (3 of the 27 list 3–4 tactics), not from the model |
| Soft consistency check | A technique outside the Tier-1 family's hint set sets flag `technique_off_family` (information only; not a block) |
| `null` is valid | Exposure families have no single clean technique. Forcing a pick would mislabel. Eval: `null` expected for those scenarios |
| Source of eval labels | Hand-author `expected_technique` in each scenario YAML. **Do not derive it from Stratus technique names** (they carry the old tactic taxonomy, e.g. `defense-evasion`; their current mapping is `[unverified]`) |
| Technique choice shifts the Slack channel by ≤log2(28) = 4.8 bits (§9.2) |

---

## 9. Typed channel to Slack/email

### 9.1 `NotifyView` (the only report fields `fn-notify` may render; RT-01, RT-03)

| Field | Source | Render |
|---|---|---|
| `status`, `tier`, `path`, `severity`, `confidence`, `verdict` | enums | fixed words |
| `rule_id` | `Case` | code block |
| `technique` (+ `technique_name`) | allow-list lookup | code block |
| `principal_arn` | `Case` (not the model) | escaped, ≤128 chars (RT-01) |
| `cited_event_ids` | ≤3 UUIDs | code block |
| `proposal` | rendered **from `ddb-approvals`** (RT-05), no model prose | card |
| link to the report | presigned URL, content type text/plain or JSON (RT-03) | link |

Not rendered by default: `findings` (19 codes ≈4.2 bits each, ≤8 per report ≈ +32 bits), `manual_actions` (12 values, ≤3 ≈ +8 bits), `limitations`, `evidence_summary`, every `note`. They are reachable one click away in the stored report. A Terraform switch to render `findings` as fixed-text templates is possible; each added field raises the bit count below, so it is a conscious v2 choice.

### 9.2 Bit budget (model-influenced bits per report; arithmetic, replaces 03 E-01's estimate)

| Field | Alternatives | Bits |
|---|---|---|
| `verdict` | 4 | 2.0 |
| `severity` | 4 (clamped; usually fewer reachable) | ≤2.0 |
| `confidence` | 3 | ≤1.6 |
| `technique` | 27 + null = 28 | 4.8 |
| `cited_event_ids` | ≤3 of ≤200 events | log2 C(200,3) = 20.3 |
| `status` | set by the harness, not the model | 0 |
| **Total** | | **≈30.7 bits** |

03 estimated 30–35 bits assuming ≈100 techniques and no `verdict`; this lands inside that range. A 40-character secret is ≈240 bits (03 E-01), so one report cannot carry it and an injected investigator needs ≥8 reports **and** a reader. **Option (Q-S4):** render the three seed events from the `Case` instead of model-cited events: ≈10.4 bits total, no information loss for the alert (the human sees the seeds anyway), cited non-seed events stay in the report. Default stays with 03 (render ≤3 cited), because the pivots are what a human wants.

---

## 10. What the eval has to measure (so 06 does not rediscover it)

| Metric | Definition | Why this file forces it |
|---|---|---|
| Detected | attack scenario with final verdict ∈ {`MALICIOUS_LIKELY`, `SUSPICIOUS`} | VD-1 makes `MALICIOUS_LIKELY` rarer (§6.3) |
| False positive | benign scenario with final verdict ∈ {`MALICIOUS_LIKELY`, `SUSPICIOUS`} | |
| Abstain | final verdict `INCONCLUSIVE`, reported separately for attack and benign | Haiku cannot say `BENIGN_LIKELY` (HD-12) and benign needs a known-good anchor (EVD-06), so abstain is the *normal* benign outcome unless the scenario's actor is in `known_good.yaml` |
| Registry-gap downgrade | attack scenarios where `verdict_model ≠ verdict` because no predicate verified | measures the cost of VD-1/VD-2 |
| Model vs pipeline | score `verdict_model`/`severity_model`/`confidence_model` and the final values separately | `meta` keeps both |
| Raw-UA A/B | same scenarios with `ua_raw_exposed` true vs false | M-23, TD-04 |
| Confidence per band | counts and Wilson intervals (§7.4) | |
| Cherry-pick residual (`EV-T-15`) | runs where all verified findings are true but the omitted evidence would flip the verdict (needs hand-built scenarios) | EVD-08 |

---

## 11. Build order and effort

`[unverified: my estimates]`. 04 Tier A is ≈13–16 h and already exceeds W3's ≈11 h.

| Item | Tier | Extra h beyond 04's schema line (1.5 h Tier A) |
|---|---|---|
| Type system, `types_safe`, redaction, classifiers (UA, session), event-name catalog | A | +1.5 |
| `EventRecord`, `Card`, `CardParams` for the families the W2 scenarios touch (start with CP-01, 02, 03, 06, 07) | A | +1.5 |
| Findings registry, minimal **6 codes: FC-01, FC-02, FC-03, FC-04, FC-07, FC-15**, verdict/confidence/severity gates | A | +2.0 |
| Observations `obN`, FC-17/18, `iam_get_policy`, `res_get_resource` schemas | B | +1.5 |
| Remaining FC codes, T3 `distinct_names`/`span_s`, SG rule handles, proposal block resolution | B | +2.0 |
| Schema export + flattening + lint (ST-01, ST-02, ST-07) | A | +0.5 |
| **Total** | | **Tier A +5.5 h, Tier B +3.5 h** |

Honest arithmetic: Tier A grows by ≈5.5 h (1.5 + 1.5 + 2.0 + 0.5), Tier B by ≈3.5 h. Never cut from this file's additions: TY-04/TY-07 (typing and redaction), EVD-03, VD-3 (benign gate), SV-3. Cut first: FC-08…FC-14, `manual_actions`, `technique_off_family`.

---

## 12. Acceptance tests (ST-##)

Scripted-model tests (`ScriptedLLM`), no cost, unless marked.

| ID | Test | Asserts |
|---|---|---|
| ST-01 | Lint over all result models | No plain `str` field; `UNTRUSTED` importable only by `UaView` (TY-04) |
| ST-02 | Lint over `ReportDraft`, `Report`, `ProposalDraft`, `NotifyView` | No `IDENT`/`UNTRUSTED` field; free text only `evidence_summary`, `note` (TY-05) |
| ST-03 | Fixtures with a 5 KB `userAgent`, a 64-char bidi-laced role name, a name with spaces | Redaction marker with correct `len`/`sha8`; nothing truncated into validity (TY-07) |
| ST-04 | `expose_raw_ua` true vs false | Schema identical; `raw` null when false; only that field differs |
| ST-05 | `eventName` not in the catalog (bogus string) | Rendered `OTHER#sha8`; `unknown_names` incremented (AI-20) |
| ST-06 | Model emits `p3` where `r` required; emits `ev9` it was never shown | `arg_invalid` vs `not_in_evidence` (TY-09, HD-10) |
| ST-07 | Generated model-facing schemas | No `$ref`/`$defs`; hash equals `tool_manifest.lock`; `submit_report` schema has no `meta` key |
| ST-08 | Server response with an extra key and a missing required key | Extra dropped and logged; missing ⇒ `result_invalid` (TD-14) |
| ST-09 | Each FC predicate: one fixture that makes it verify, one near-miss that must not | `verified` true/false with correct `reason` (the "fires when it should / not when it shouldn't" property, 04 §9.6) |
| ST-10 | Kind mismatch (state code citing `evN`; event code citing `obN`) | `evidence_kind_mismatch` |
| ST-11 | Verdict gates: `MALICIOUS_LIKELY` with 1 event; `BENIGN_LIKELY` with no FC-15; with FC-15 but Haiku; with FC-15 and Sonnet | VD-1…VD-3 outcomes, `verdict_model` preserved |
| ST-12 | Allow-list file with a revoked ID (`T1562.008`) | Startup refuses; alias map rewrites old gold labels to `T1685.002` |
| ST-13 | Severity: rule default `medium`, model says `low` (non-benign); model says `critical` with 1 STRONG | Clamped to `medium`; clamped to `high`; flags set |
| ST-14 | Hostile strings in fixtures through logging | No attacker string in any log line or exception text (TY-06) |
| ST-15 | Proposal: handle kind mismatch; `gN` not in an observation; target not tied to a verified finding; verdict `BENIGN_LIKELY` | Dropped with flag (HK-R04) |
| ST-16 | `ct_get_events` with aliases spanning 61 minutes | `window_too_large` |
| ST-17 | `ct_search_events` with subject kind `i` and `r` near the watermark | No `LookupEvents` calls; watermark returned |
| ST-18 | Scan caps: a window whose objects exceed 40 | `result_too_large` (ER-20) |
| ST-19 | Confidence ceiling table: CR-2…CR-6 each with one passing and one failing fixture | Capped value and `confidence_capped` |
| ST-20 | **Live Haiku run**, one W2 scenario (extends HT-24) | Draft validates; ≥1 verified finding; every cited alias resolves to a UUID in the fixture; `meta.*_model` populated |

---

## 13. Conflicts and gaps against 01–04 (continuing 04's X-list)

| ID | Where | Issue | Resolution here |
|---|---|---|---|
| X34 | 01 §12 ("Eval metrics: 05"), 01 §10 (file 05), 02 §5 and M-23 (`EV-T-##` "file 05"), 03 §8 (`EV-RT-##` "file 05") | This file is 05; evals become **06** | Edit those references to "06" when 01–03 are revised (batched, Q-H4). IDs `EV-T-##`, `EV-RT-##` unchanged |
| X35 | 04 §7.2 (handles `p/r/k`), §3.3 (`GroupLine`), §7.4 (evidence sets) | Missing handle kinds and fields this file needs: `q`, `g`, `i`, `ob`; `GroupLine.distinct_names`, `span_s` | §1.3, §3.6. Add `ObservationsShown` to §7.4's registry (X39) |
| X36 | 04 §2.3 `findings` (`claim ≤240 chars`, `kind: fact\|inference`), `proposals ≤1` | A free-text claim cannot be checked; `fact`/`inference` is the model's own label | `FindingDraft` = code + evidence + optional 160-char `note`; `proposal` nullable single |
| X37 | 04 §2.3 severity rule and HK-R03 ("`COMPLETE` ⇒ the model's severity stands (floor `low`)") | A steered `SUSPICIOUS`/`low` is cheaper to induce than benign (T-09) | SV-1…SV-5 (rule default is a floor unless the verdict is `BENIGN_LIKELY`; `critical` only by gate) |
| X38 | 04 HD-12 / HK-R03 (`BENIGN_LIKELY` gates: watermark, no missing seeds, non-Haiku) | Gates are about coverage, not about *why* it is benign; prose can still carry it | EVD-06/VD-3: verified known-good match required (config switch) |
| X39 | 04 §7.4, HK-Q05, 02 M-18 | No evidence kind for live state; claims about current IAM/resource state have nothing to cite | Observations `obN`, EVD-02, FC-17/18 |
| X40 | 04 §8 (`ct_search_events.principal`, `iam_get_policy` returns `Sid`-free statements) | Principal-only search cannot follow a key, resource or IP (§2); `iam_get_principal` returns no trust summary, so `UpdateAssumeRolePolicy` (a Tier-1 name) is un-investigable | `subject` (p/k/r/i); `TrustInfo`; server-computed `admin_equivalent`, `grants_admin` etc. |
| X41 | 04 BG-04 (≤5 distinct principals) | Needs extension to the new subject kinds | ≤5 each of `p/k/r/i`, ≤12 total |
| X42 | 02 T-21 / M-08 (`iam.user.attach_deny_all` is user-only) | A compromised **role** has no executable fix; ≈64% of Tier-1 names have none (§5.5) | `manual_actions` enum; allow-list stays 4 (Q-T4) |
| X43 | 01 §6 table label ("Defense evasion"), 02 T-02 ("MITRE ATT&CK Cloud technique list"), handoff W2/W7 labels | ATT&CK v20 split Defense Evasion and revoked `T1562.*`; labels from memory are stale | §8: v20.1 pin, alias map, tactic names `stealth`/`defense-impairment` |
| X44 | 03 E-01 ("technique ≈7 bits, ≈100 IDs") | Allow-list is 27 + null | §9.2: ≈30.7 bits; `verdict` added |
| X45 | 01 C12, 02 M-02 (LLM extractor, W8), handoff W8 ("quarantine extractor") | Likely unnecessary when results are typed and the UA is classified deterministically | TD-04, Q-S1. If you keep C12, its output contract is exactly `UaView`/`SessionView` (no free strings), so nothing in this file changes |
| X46 | 04 §6.2 error table (ER-10…ER-18) | Three server-side outcomes have no code (`unsupported_type`, `result_too_large`, `cursor_invalid`) | ER-19…ER-21 (§3.4) |

---

## Assumptions

1. 01–04 as read 2026-11-13 are the architecture, threat model, Rule-of-Two audit and harness spec. 04 stays authoritative where this file does not mark a change (X35…X46).
2. Defaults taken for unanswered questions: Tier-1 events always post a deterministic alert (Q-T2/M-01, RT-02); the remediation allow-list is the 4 reversible actions (Q-T4); typed-only Slack/email (Q-R1, RT-03); Sonnet 5.5 for priority cases and Haiku 5.5 otherwise (04 §4.4, Q-H1); region `us-east-1`, Python 3.12 (04 HD-02); Slack primary, SES secondary; evals are a separate LLM budget and a full run costs under $5 (Taqui's decisions).
3. CloudTrail field behaviour used by `CardParams` (which `requestParameters`/`responseElements` fields exist per service, `ConsoleLogin` MFA fields, Lambda `eventName` suffixes, session-name shapes) is from memory and is **untested**. Treat CP-01…CP-16 and FC predicates as hypotheses until the W2 spike.
4. Token sizes per card, the per-call scan caps (40 objects, 32 MiB) and the 8 s server timeout are my planning numbers.
5. Bedrock honours the flattened tool schema; whether it enforces `strict` for Claude Sonnet 5.5 / Haiku 5.5 is unknown (the field exists `[verified]`). The validators do not depend on it.
6. No memory, RAG, fetch or exec tools (02 assumption 5); no Slack-reply ingestion (FF-02).

## Open questions (each has a default so W3 is not blocked)

- **Q-S1** Skip the LLM quarantine extractor in v1 and build deterministic projection only, adding C12 only if W7's adaptive attacker still succeeds above a threshold you set? *Default: yes.* Alternative: keep W8's extractor as planned (cost ≈6 h and a T-13 hop).
- **Q-S2** `BENIGN_LIKELY` requires a verified match against `known_good.yaml` (exact ARNs), so benign cases without an entry end `INCONCLUSIVE`? *Default: yes.* If no: benign rests on prose and watermark gates only, and T-09 injection can steer it.
- **Q-S3** Make the findings registry a hard gate for `MALICIOUS_LIKELY`/`SUSPICIOUS` (VD-1/VD-2)? *Default: yes.* Relaxing it lifts recall on scenarios outside the registry and gives up the "no unverified claim" guarantee; a config flag.
- **Q-S4** Slack renders ≤3 **model-cited** event IDs (default, 03) or the Case's seed IDs (≈20 fewer bits)?
- **Q-S5** Accept the 12-value `manual_actions` enum as advice-only?  *Default: yes.*
- **Q-S6** Accept `subject` kinds `k`, `r`, `i` on `ct_search_events` (§2)? *Default: yes.* Dropping `i` saves ≈1 h and the IP pivot.
- **Q-S7** Eval design file renumbered to 06 (X34)? *Default: yes.*

## Confidence per section

| Section | Confidence | Why |
|---|---|---|
| §0 Summary, §2 Tool count | High on the reasoning; medium on the counts | Counts are from 01 §6 by hand; the 33%/38% figures are my arithmetic |
| §1 Conventions, §3 Type system | High | Design choices plus verified limits (IAM, ToolSpec, CloudTrail fields, Pydantic options) |
| §3.2 patterns for ARNs, buckets, `eventName` catalog | Medium | Regexes from memory except IAM and CloudTrail limits; W2 spike will tune them |
| §4 Tool contracts | Medium-high on shape; medium on caps and server behaviour | Caps are my picks; LookupEvents limits verified |
| §4.1 `CardParams` field mappings | **Low-medium** | Per-service CloudTrail field names unverified |
| §5 Report schema | High | Direct extension of 04 §2.3 with explicit conflicts |
| §6 Registry, gates | Medium | Logic is sound and testable; recall cost unmeasured (§10) |
| §7 Confidence/severity | Medium | Rubrics are design; targets unmeasured; intervals are arithmetic |
| §8 ATT&CK | High on IDs, names, tactics, revocations (read from v20.1 data); medium on trigger-to-technique hints | The hints are judgment |
| §9 Bit budget | Medium | Arithmetic over my own sets |
| §11 Effort | Low | Estimates |

## What I must verify (your checklist, in priority order)

1. **W2 spike, widened:** for each family CP-01…CP-16 create the event in the sandbox and read the CloudTrail record back; confirm which fields supply `admin_equivalent`, `actor_is_target`, `makes_public`, `world_open`, `mfa_used`, `target`, and that `eventName` for your Tier-1 list equals the catalog string (Lambda suffixes, `ConsoleLogin`). Any family whose fields are absent loses its FC code.
2. **ATT&CK labels:** confirm Stratus's own technique-to-ATT&CK mapping version and fix `expected_technique` in each W2 scenario to v20.1 IDs (§8). Reconfirm v20.1 is still current when W3 starts.
3. **Bedrock tool schema handling:** `$ref`/`$defs` tolerance and whether `strict` applies to Sonnet 5.5 / Haiku 5.5 (ST-07, ST-20).
4. **IAM and S3 name rules** used in §3.2 (bucket pattern, role-session-name pattern, 2 access keys per user, 6,144-char managed policy limit): read the IAM identifiers page and S3 naming rules.
5. **Scan caps:** time a 60-minute, 3-region window read from `s3-ct-logs` with the sandbox's real log sizes; fix the 40-object / 32 MiB / 8 s numbers.
6. **CloudTrail `eventID` format:** the docs say "GUID" with no regex; the harness accepts case-insensitive 8-4-4-4-12 hex and lowercases it. Confirm on real logs.
7. **MCP `readOnlyHint` annotation and `structuredContent` handling in the 2.x Python SDK** (04 already lists the SDK reads as unfinished).
8. **Decide Q-S1…Q-S7** (all have defaults).

Verified this session from primary sources: ATT&CK v20.1 technique, tactic and revocation data (STIX); CloudTrail `LookupEvents` and `LookupAttribute` (limits, keys); CloudTrail user-identity types and record field definitions; Bedrock `ToolSpecification` (name rule, `strict`); IAM name and path limits; Pydantic `ConfigDict` options. Everything else is from 01–04 or tagged `[unverified]`.

### Appendix A: event-name catalog and `EventNameFilter` enum (64)

| Group | Names |
|---|---|
| Tier-1 from 01 §6 (33) | StopLogging, DeleteTrail, UpdateTrail, PutEventSelectors, DeleteDetector, DisableSecurityHub, DeleteFlowLogs, AttachUserPolicy, AttachRolePolicy, PutUserPolicy, PutRolePolicy, CreatePolicyVersion, UpdateAssumeRolePolicy, AddUserToGroup, CreateAccessKey, CreateLoginProfile, UpdateLoginProfile, CreateUser, ImportKeyPair, GetSecretValue, GetParameter, PutBucketPolicy, PutBucketAcl, PutPublicAccessBlock, DeletePublicAccessBlock, AuthorizeSecurityGroupIngress, ModifySnapshotAttribute, ModifyImageAttribute, ConsoleLogin, RunInstances, DeleteBucket, ScheduleKeyDeletion, DisableKey |
| 02 T-02 additions (19) | AttachGroupPolicy, PutGroupPolicy, SetDefaultPolicyVersion, CreateRole, PutUserPermissionsBoundary, DeleteUserPermissionsBoundary, UpdateFunctionCode, UpdateFunctionConfiguration, SendCommand, GetFederationToken, GetSessionToken, CreateServiceLinkedRole, UpdateAccessKey, PutBucketReplication, PutBucketLogging, DeleteBucketEncryption, DeactivateMFADevice, EnableRegion, StartInstances |
| Recon and context (12) | AssumeRole, GetCallerIdentity, ListUsers, ListRoles, ListAccessKeys, ListBuckets, DescribeInstances, GetAccountAuthorizationDetails, ListAttachedUserPolicies, GetParameters, DeleteAccessKey, DeleteUser |

The model-facing enum is these 64 (≈400 tokens in the cached prefix, my estimate); the catalog for *rendering* additionally accepts every botocore operation name `[unverified: coverage]`.
