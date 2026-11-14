# 06 - Least-privilege IAM

| | |
|---|---|
| File | `/design/06-iam.md` in `MTS-29/security_agent` |
| Status | v1 of the restarted design set, 14 Nov 2026. Written from the post-restart 01 to 05 only. |
| Purpose | Minimal permissions for every role in 01, each allowed action mapped to a tool (TL-##) or pipeline step (H##, DD-#, L-##), with explicit denies, permission boundaries, and a validation procedure. |
| Done when | No allowed action lacks a mapped use. Checked in section 11: 0 orphans across 14 roles. |
| Fixed inputs | us-east-1. Python 3.12. Slack primary. Tool server on stdio until W8, separate-Lambda decision in W9 (D-13). Evals: own USD 10/month budget; CI evals on Haiku (or Gemini), Sonnet only for the frozen run. Runtime model Sonnet 5.5 on Bedrock through the `us.` inference profile (D-07), no in-region inference in us-east-1 (01 section 10.3). |

## 0. ID scheme

IDs from earlier files are reused verbatim: C01 to C29, H01 to H26, TB0 to TB10, AI-01 to AI-24, TG-01 to TG-09, DD-1 to DD-5, L-01 to L-14, F-##, INV-#, D-##, T-01 to T-39, M-01 to M-40, P-01 to P-14, S-1 to S-9, FF-##, HS/PRE/RUN/FC-## (04), TL-01 to TL-07, MN-01 to MN-16, FN-## (05). R01 to R95 stay with their files.

| Prefix | Meaning | Section | Range used here |
|---|---|---|---|
| `RL-##` | IAM role | 2 | RL-01 to RL-14 |
| `AL-###` | Allow statement (one row = one use) | 4, 5 | AL-001 to AL-129 (gaps between role blocks) |
| `DN-##` | Explicit deny | 7 | DN-01 to DN-24 |
| `PB-#` | Permission boundary policy | 7.3 | PB-1 to PB-3 |
| `RP-##` | Resource-based policy | 8, 5.5 | RP-01 to RP-12 |
| `SR-#` | Class of SecurityAudit content removed for role-tools | 4.3 | SR-1 to SR-8 |
| `VC-##` | Validation check | 10 | VC-01 to VC-16 |
| `X-##` | Contradiction with, or gap in, 01 to 05. Continues 05's numbering. | 13 | X-55 to X-66 |
| `A-I#`, `Q-I#`, `V-I#` | Assumption, open question, item to verify (I = this file) | 15 | |
| `R##` | Source | 16 | R96 to R110 |

Claim tags: `[verified: R##]` means the source was read on 14 Nov 2026. `[verified in 0n: R##]` means an earlier file read it. `[unverified]` means from memory; every one that matters is repeated in section 15.4.

Placeholders: `<acct>` = sandbox account ID. `<p>` = `secagent-sbx-`. `<regions>` = config `trail.regions` (05 TL-01; at most 20). `BR3` = `us-east-1`, `us-east-2`, `us-west-2`, the destination regions of the `us.` profile [verified in 01: R15].

## 1. Verdict in ten lines

1. **Do not attach SecurityAudit to anything.** It is version 95, last edited 13 Nov 2026, about 500 action entries over about 98 services [verified: R96]. It contains 37 of the 38 actions 05 needs and **misses the one the agent uses most**, `s3:GetObject` (TL-01, TL-02, TL-06) [verified: R96]. It also grants `ec2:Describe*`, which includes `DescribeInstanceAttribute` (returns user data, MN-03), plus `codebuild:BatchGetProjects`, `ecs:Describe*`, `cloudformation:GetTemplate`, `iam:GetAccountAuthorizationDetails` and `iam:Get*` [verified: R96]. AWS edits it without asking you, so it is a moving allow-list. Role-tools is 38 exact actions on scoped resources (section 4.3).
2. **IAM cannot deliver M-24 for Lambda.** `lambda:GetFunctionConfiguration` is on 05's list (TL-05) and returns environment variable values (02 T-22 [verified in 02: R48]). No IAM condition removes a response field. Either C11's projector is the only control (MN-03), or you drop the `lambda_function` kind from TL-05. Q-I1; my default keeps it.
3. **`sts:GetCallerIdentity` does not belong in an allow-list.** It needs no permission and an explicit deny cannot block it [verified: R99]. 04 X-37 and 05 section 6 asked for it; it goes into TG-09's expected set (section 9) and nowhere else (X-56).
4. **Role-harness and role-tools are two policies on one execution role** until W9 (D-13 option a, which 03 chose). TB4 stays a protocol boundary. Splitting into two roles (option b) is 2 h and buys protection only against code execution inside C10 or C11, not against the model (X-55).
5. **Bedrock needs four ARNs per model**: the `us.` profile ARN in us-east-1 plus the foundation-model ARN in each of the three destination regions, with `bedrock:InferenceProfileArn` so the model can be called only through the profile [verified: R97]. Two models (Sonnet, Haiku) = 8 ARNs in C09's policy. A deny on `aws:RequestedRegion = unspecified` blocks the `global.` profile [verified: R97].
6. **03's P-02 key restriction works**: `dynamodb:LeadingKeys` with `StringLike` gives prefix matches on a string partition key, with `ForAllValues` [verified: R101]. To use it, C09's writes must move out of the Case item into `lease#` and `run#` items, because 05 says C09 never writes the Case but also puts C09's lease and settlement fields on it (X-57). 0.5 h.
7. **CI: the `sub` claim for a job with an environment carries no branch** (`repo:ORG/REPO:environment:NAME`) [verified: R102]. Branch control therefore lives in the GitHub environment's deployment-branch rule, not in the AWS trust policy. Run plan on `push` to branches (`ref:refs/heads/*`), not on `pull_request`, so no fork can ever produce a matching `sub`.
8. **Terraform state**: S3 lock files (`use_lockfile`), not DynamoDB, which is deprecated [verified: R104]. Plan role: `s3:ListBucket` plus `s3:GetObject` on the state key and `-lock=false`; apply role adds `PutObject` on the key and `Get/Put/DeleteObject` on `<key>.tflock` [verified: R104]. Keep Slack secrets out of Terraform entirely so the plan role never needs `ssm:GetParameter` (V-R8).
9. **Validation costs about USD 0.06 a run**: policy validation, external access analysis and policy generation are free; custom policy checks are USD 0.0020 a call; unused-access analysis is USD 0.20 per role per month, so about USD 2.80 for 14 roles, which I would not buy [verified: R106]. Run custom checks only when a policy file changes.
10. **Scope**: about 9.25 h of IAM work (8.75 h without Tier 2), of which about 1.5 h is already in 02 (M-32, M-33). W9 would carry 2.75 h of it on top of a W9 that is already 6 to 6.75 h over (03 section 9.3). Doing the runtime role policies in W6 next to the CI roles moves 1.5 h out of W9 (section 12, Q-I2).

## 2. Role inventory

01 section 14 asks for one role per C05, C09, C16, C19, C20, C23 and C25. Your prompt names six runtime roles and the CI roles; it omits C23 and the eval role (X-62). All are here.

| ID | Name (your label) | Physical name | Component | Trusted principal | Policies | Boundary | Build |
|---|---|---|---|---|---|---|---|
| RL-01 | role-gate | `<p>role-gate` | C05 | `lambda.amazonaws.com`, `aws:SourceArn` = C05 function ARN | pol-gate | PB-1 | W9 |
| RL-02 | role-harness | `<p>role-agent` (shared with RL-03, D-13 a) | C09: C10, C12 | `lambda.amazonaws.com`, `aws:SourceArn` = C09 | pol-harness | PB-1 | W9 |
| RL-03 | role-tools | same physical role as RL-02 until W9 | C09: C11 | same | pol-tools | PB-1 | W4 policy, W9 role |
| RL-04 | role-notify | `<p>role-notify` | C16 | `lambda.amazonaws.com`, `aws:SourceArn` = C16 | pol-notify | PB-1 | W9 |
| RL-05 | role-approve | `<p>role-approve` | C19 | `lambda.amazonaws.com`, `aws:SourceArn` = C19 | pol-approve | PB-1 | Tier 2 |
| RL-06 | role-remediate | `<p>role-remediate` | C20 | `lambda.amazonaws.com`, `aws:SourceArn` = C20 | pol-remediate-dryrun; Tier 3 adds pol-remediate-write | PB-1; PB-2 at Tier 3 | Tier 2 |
| RL-07 | role-canary | `<p>role-canary` | C23 (M-09 moved it to W9) | `lambda.amazonaws.com` | pol-canary | PB-1 | W9 |
| RL-08 | role-dev | `<p>role-dev` | C29 (M-33) | Taqui's IAM identity, MFA present, 1 h session | pol-tools + pol-dev-bedrock | PB-1 | W1 (your plan's "read-only agent IAM role") |
| RL-09 | ci-plan | `<p>ci-plan` | C25 plan job | GitHub OIDC, `sub` `repo:MTS-29/security_agent:ref:refs/heads/*` | pol-ci-plan | none (bootstrap-owned) | W6 |
| RL-10 | ci-apply | `<p>ci-apply` | C25 apply job, image push | GitHub OIDC, `sub` `...:environment:sbx-apply` | pol-ci-plan + pol-ci-apply | none (bootstrap-owned) | W6 |
| RL-11 | ci-eval | `<p>ci-eval` | C25 eval job (Haiku) | GitHub OIDC, `sub` `...:environment:eval` | pol-ci-eval | PB-3 | W6 |
| RL-12 | ci-eval-frozen | `<p>ci-eval-frozen` | C25 frozen Sonnet run | GitHub OIDC, `sub` `...:environment:eval-frozen` | pol-ci-eval-frozen | PB-3 | W10 |
| RL-13 | tf-state access | not a role: C27 bucket policy RP-09 over RL-09, RL-10, RL-14 | C27 | | | | W1 |
| RL-14 | bootstrap admin | Taqui's own admin identity | bootstrap stack | MFA | AWS-managed admin | none | W1 |

Why RL-02 and RL-03 are separate rows if they are one role: the policy documents are separate from day one (0 h), so option (b) or (c) in W9 is a re-attachment, not a rewrite. PRE-06 in 04 and MN-02 in 05 check against pol-tools only.

What the role split would buy, with numbers. Option (b): the C10 parent calls `sts:AssumeRole` into a tools role and hands the child those credentials. Cost about 2 h (01 D-13). Gain: a code-execution bug in C11's parsers (gzip, JSON, the highest-volume attacker-byte path) could no longer call Bedrock (T-28), write `reports/` (which C16 posts), or write C06. Loss: none for the model's path, because the model reaches AWS only through C11 either way (03 section 8). The parent still holds the AssumeRole right, so C10 compromise still reaches everything. My view: 03's ruling stands for W9; revisit if W7 or a dependency advisory shows a C11 parser bug.

## 3. Shared conventions

### 3.1 C06 key prefixes (single table, string partition key `pk`)

01 and 05 used several prefixes without a list. This is the list IAM conditions key on. Prefixes marked "new" are additions (X-57).

| Prefix | Item | Writer | Readers | Source |
|---|---|---|---|---|
| `obj#` | DD-1 log-object lease | RL-01 | RL-01 | 01 DD-1 |
| `evt#` | DD-2 event seen | RL-01 | RL-01 | 01 DD-2 |
| `inc#` | DD-3 incident per actor | RL-01 | RL-01 | 01 DD-3 |
| `inv#` | Case (05 7.1), minus the fields moved below | RL-01 creates; RL-04, RL-05 update `state`, `report_status` | RL-01, RL-04, RL-05, RL-06 | 05 7.1 |
| `lease#` new | DD-4 lease: `lease_until`, `attempts`, `run_ids` | RL-02 | RL-02 | moved from Case (X-57) |
| `run#` new | Run totals: `cost_usd`, `usage_estimated`, `outcome_for_breaker`, `report_status` | RL-02 | RL-04 | moved from Case (X-57) |
| `ctr#` | L-03, L-04, L-05, L-13 counters; breaker counter (04 X-36) | RL-01 (reserve); RL-04 (settle, breaker) | RL-01, RL-04 | 01 8.3 |
| `sent#` | DD-5 output dedup | RL-04 | RL-04 | 01 DD-5 |
| `dig#` new | L-12 hourly digest buffer, M-10 | RL-04 | RL-04 | 01 L-12 |
| `appr#` | Approval record (P-08) | RL-05 only | RL-05, RL-06 | 03 P-08, 05 7.4 |

Settlement moves from C10 to C16: C16 reads `run#` when the report lands (H15) and moves `ctr#budget#<month>` from the reserved USD 0.22 to `cost_usd`, clamped to `[0, reserved]`; on a `work-dlq` failure (H22) it settles at the reserved amount. Effect: C09 never writes a counter. A compromised C09 can still under-report `cost_usd` and free at most USD 0.22 per run, which M-30's invocation alarm catches outside our code.

### 3.2 C14 prefixes

| Prefix | Only writer | Readers | Watched by C15 |
|---|---|---|---|
| `alerts/` | RL-01 | RL-04 | yes |
| `reports/` | RL-02 | RL-04, RL-05, RL-06 | yes |
| `traces/` | RL-02 | Taqui (console) | no; 30-day lifecycle (M-27) |
| `results/` | RL-06 | RL-04 | yes |
| `decisions/` new | RL-05 | Taqui | no (X-58) |

### 3.3 Statement rules

- Every Allow names exact actions. No `*` in an action of a runtime role. Wildcards only in RL-09 and RL-10, only over config reads of `<p>*` resources (section 5.3 rule).
- Every Allow names a resource ARN with `<acct>` in it, except where the action supports no resource-level permission (EC2 `Describe*`, `ecr:GetAuthorizationToken`); those rows say so.
- Regional actions carry `aws:RequestedRegion` in `<regions>` (tools) or `us-east-1` (everything else). Bedrock rows carry `BR3`.
- No `NotPrincipal` anywhere: a `NotPrincipal` deny always denies a principal that has a boundary attached [verified: R109], and every runtime role has one. Resource policies use `aws:PrincipalArn` conditions instead.

## 4. Runtime roles

Column "Use" is the mapping the done-when demands. Every row has one.

### 4.1 RL-01 role-gate (C05)

| ID | Actions | Resource | Conditions | Use |
|---|---|---|---|---|
| AL-001 | `s3:GetObject` | `arn:aws:s3:::<p>trail/AWSLogs/<acct>/CloudTrail/*` | | H05: read one log file. Not `ListBucket`: a missing key then returns 403, not 404 [unverified]; F-09 alerts on both. |
| AL-002 | `s3:PutObject` | `arn:aws:s3:::<p>reports/alerts/*` | | H07 alert write with `If-None-Match` (DD-5 style) |
| AL-003 | `dynamodb:GetItem`, `dynamodb:PutItem`, `dynamodb:UpdateItem` | C06 table ARN | `ForAllValues:StringLike dynamodb:LeadingKeys` in `obj#*`, `evt#*`, `inc#*`, `inv#*`, `ctr#*` | DD-1 to DD-3, Case creation, L-03 to L-05 and L-13 reservation, breaker read |
| AL-004 | `sqs:SendMessage` | C07 `<p>work-queue` ARN | | H08 enqueue with 300 s delay |
| AL-005 | `sqs:SendMessage` | C08 `<p>gate-dlq` ARN | | F-08: async-invoke failure destination. The function role sends to a DLQ [unverified, V-I6] |
| AL-006 | `logs:CreateLogStream`, `logs:PutLogEvents` | `arn:aws:logs:us-east-1:<acct>:log-group:/aws/lambda/<p>gate:*` | | H24. `CreateLogGroup` removed: Terraform creates the group with 14-day retention (M-29) |

Role denies: DN-01 to DN-16 through PB-1, plus DN-17 (no Bedrock: C05 never calls a model, INV-1).

### 4.2 RL-02 role-harness (C10, C12 inside C09)

| ID | Actions | Resource | Conditions | Use |
|---|---|---|---|---|
| AL-010 | `bedrock:InvokeModel` | `arn:aws:bedrock:us-east-1:<acct>:inference-profile/us.anthropic.claude-sonnet-5-5*`, `...:inference-profile/us.anthropic.claude-haiku-5-5*` | | H13 through the `us.` profile; Sonnet runtime (D-07), Haiku for W9 plumbing and M-13 if you say yes |
| AL-011 | `bedrock:InvokeModel` | `arn:aws:bedrock:{BR3}::foundation-model/anthropic.claude-sonnet-5-5*`, same for `haiku-5-5*` (6 ARNs) | `StringLike bedrock:InferenceProfileArn` = the two profile ARNs above | H13: the profile routes to any of BR3, and the foundation model must be allowed in each [verified: R97]. The condition stops direct model calls that bypass the profile [verified: R97] |
| AL-012 | `s3:PutObject` | `arn:aws:s3:::<p>reports/reports/*`, `arn:aws:s3:::<p>reports/traces/*` | | H14 report (`If-None-Match`, DD-5) and per-step traces (04 HS-16) |
| AL-013 | `dynamodb:GetItem`, `dynamodb:PutItem`, `dynamodb:UpdateItem` | C06 table ARN | `ForAllValues:StringLike dynamodb:LeadingKeys` in `lease#*`, `run#*` | DD-4 lease (PH-0) and run totals (PH-4, RUN-07) |
| AL-014 | `sqs:ReceiveMessage`, `sqs:DeleteMessage`, `sqs:GetQueueAttributes` | C07 ARN | | H09 event source mapping. These three are what the mapping needs [unverified: the AWS-managed SQS execution policy, V-I7] |
| AL-015 | `logs:CreateLogStream`, `logs:PutLogEvents` | `/aws/lambda/<p>agent:*` | | H24 (C10 and C11 stderr, MN-06) |

Notes:

- The model IDs end in `*` because the exact Bedrock model ID suffix for Sonnet 5.5 and Haiku 5.5 is not in any earlier file [unverified, V-A10 in 01]. Replace with the exact IDs in W1 when V-A1 runs; the wildcard then disappears.
- No `bedrock:InvokeModelWithResponseStream`: 04 uses InvokeModel only. AWS's example policies use `bedrock:InvokeModel*` [verified: R97]; we do not.
- No `aws-marketplace:*`. The first call to a Marketplace model creates the subscription and needs Marketplace permissions [verified in 01: R27]. Do that once from RL-14 in W1 (V-A1), never from C09 (DN-15).
- `sts:GetCallerIdentity` is used by RUN-01 but is not here: it needs no permission and cannot be denied [verified: R99]. X-56.

### 4.3 RL-03 role-tools (C11): from SecurityAudit to 38 actions

**Method.** Start with SecurityAudit v95 as the universe [verified: R96]. Keep an action only if a TL-## in 05 section 5 calls it. Then scope each kept action's resource. Then add what SecurityAudit lacks.

**What SecurityAudit gives and what it misses**

| | Count | Detail [verified: R96] |
|---|---|---|
| 05's actions that SecurityAudit grants | 37 of 38 | `s3:ListBucket` direct; five bucket reads through `s3:GetBucket*`; six EC2 reads through `ec2:Describe*`; `lambda:GetFunctionConfiguration`, `lambda:GetPolicy` direct; two RDS through `rds:Describe*`; `secretsmanager:DescribeSecret`, `secretsmanager:GetResourcePolicy` direct; three CloudTrail direct; sixteen IAM through `iam:Get*` and `iam:List*` |
| 05's actions it does not grant | 1 | **`s3:GetObject`**, used by TL-01, TL-02, TL-06. A role built on SecurityAudit fails the first tool call. |
| Harness actions it does not grant | 2 | `bedrock:InvokeModel`, `sts:GetCallerIdentity` (the latter needs nothing anyway, R99) |
| Everything else in it | about 500 entries, about 98 services | Removed. Classes below. |

**What to remove and why**

| ID | Class removed | Examples in SecurityAudit v95 [verified: R96] | Why it goes |
|---|---|---|---|
| SR-1 | Services no tool touches | `kafka`, `xray`, `glue`, `apigateway:GET` (scoped statement), `codebuild`, `ecs`, `cloudformation`, `kms:Get*`, `logs:Describe*`, `sqs`, `dynamodb:Describe*`, about 85 services | Done-when rule: no mapped use. Each one is also a read on pipeline resources (C06, C07, C14 config) that a hijacked call path could enumerate. |
| SR-2 | Wildcards over services we do use | `iam:Get*`, `iam:List*`, `ec2:Describe*`, `s3:GetBucket*`, `rds:Describe*` | Replace with the exact 38. `iam:Get*` alone covers `GetAccountAuthorizationDetails` and `GetCredentialReport`; `ec2:Describe*` covers `DescribeInstanceAttribute`. |
| SR-3 | Reads that return secrets or executable content | `ec2:DescribeInstanceAttribute` and `DescribeLaunchTemplateVersions` (user data, through `ec2:Describe*`); `codebuild:BatchGetProjects` and `ecs:DescribeTaskDefinition` (environment variables); `cloudformation:GetTemplate` (parameters, embedded values) | MN-03, M-24, T-22. These are the reason SecurityAudit is not "metadata only". |
| SR-4 | Whole-account dumps | `iam:GetAccountAuthorizationDetails`, `iam:GetCredentialReport` (through `iam:Get*`), `iam:List*` on all principals | One call returns every principal and policy: maximal RAW (AI-08) in one result, and it breaks M-05 scoping. TL-03 reads one principal. |
| SR-5 | Alternative evidence sources | `cloudtrail:LookupEvents` (direct) | 01 D-05: C03 is the citation source; LookupEvents "never the citation source". No tool uses it in v1. If 05 adds it as an index later, it comes back as a P-14 change. |
| SR-6 | List-everything enumeration in used services | `s3:ListAllMyBuckets`, `lambda:ListFunctions`, `secretsmanager:ListSecrets`, `ec2:Describe*` without IDs | Tools take a ref to one entity (05 TY rules). `lambda:ListFunctions` also returns environment variables for every function [unverified]. |
| SR-7 | Object metadata and ACL reads | `s3:GetObjectAcl`, `s3:GetObjectTagging`, `s3:GetObjectVersionAcl` | No tool; TL-05 `s3_bucket` never lists or reads objects (05 "Never" column). |
| SR-8 | Future additions by AWS | v95 was edited 13 Nov 2026 [verified: R96] | An AWS-managed policy changes under you. A customer policy changes only through a reviewed PR (P-14) and CheckNoNewAccess (VC-05). |

**The 38 actions, scoped (pol-tools)**

| ID | Actions | Resource | Conditions | Use |
|---|---|---|---|---|
| AL-020 | `s3:ListBucket` | `arn:aws:s3:::<p>trail` | `StringLike s3:prefix` = `AWSLogs/<acct>/CloudTrail/*` | TL-01, TL-06 ListObjectsV2 per region and day (05 5.1) |
| AL-021 | `s3:GetObject` | `arn:aws:s3:::<p>trail/AWSLogs/<acct>/CloudTrail/*` | | TL-01, TL-02, TL-06 log reads |
| AL-022 | `iam:GetUser`, `iam:GetRole` | `arn:aws:iam::<acct>:user/*`, `arn:aws:iam::<acct>:role/*` | | TL-03 principal facts |
| AL-023 | `iam:ListAttachedUserPolicies`, `iam:ListAttachedRolePolicies`, `iam:ListUserPolicies`, `iam:ListRolePolicies` | same | | TL-03 `include = policies` |
| AL-024 | `iam:GetUserPolicy`, `iam:GetRolePolicy`, `iam:GetGroupPolicy` | `arn:aws:iam::<acct>:user/*`, `role/*`, `group/*` | | TL-03 inline policy parse; TL-04 inline policy |
| AL-025 | `iam:GetPolicy`, `iam:GetPolicyVersion` | `arn:aws:iam::<acct>:policy/*` | | TL-03 customer-managed attached; TL-04 |
| AL-026 | `iam:GetPolicy`, `iam:GetPolicyVersion` | `arn:aws:iam::aws:policy/*` | | TL-04 on AWS-managed policy ARNs (05 X-50). Separate statement: these ARNs have no account, so any resource-account condition must not apply here |
| AL-027 | `iam:ListAccessKeys`, `iam:GetAccessKeyLastUsed` | `arn:aws:iam::<acct>:user/*` | | TL-03 `include = keys` |
| AL-028 | `iam:ListMFADevices`, `iam:GetLoginProfile` | `arn:aws:iam::<acct>:user/*` | | TL-03 `include = mfa_login` |
| AL-029 | `iam:ListGroupsForUser` | `arn:aws:iam::<acct>:user/*` | | TL-03 `include = groups` |
| AL-030 | `cloudtrail:GetTrail`, `cloudtrail:GetTrailStatus`, `cloudtrail:GetEventSelectors` | `arn:aws:cloudtrail:*:<acct>:trail/*` | `aws:RequestedRegion` in `<regions>` | TL-05 `cloudtrail_trail` |
| AL-031 | `s3:GetBucketPolicyStatus`, `s3:GetBucketPublicAccessBlock`, `s3:GetBucketPolicy`, `s3:GetBucketVersioning`, `s3:GetBucketOwnershipControls` | `arn:aws:s3:::*` | `StringEquals s3:ResourceAccount` = `<acct>` [unverified key, V-I3] | TL-05 `s3_bucket`. Bucket ARNs carry no account, so without the condition this reads any bucket in any account that allows it (T-23); `ExpectedBucketOwner` in C11 is the primary control (MN-04) |
| AL-032 | `lambda:GetFunctionConfiguration`, `lambda:GetPolicy` | `arn:aws:lambda:*:<acct>:function:*` | `aws:RequestedRegion` in `<regions>` | TL-05 `lambda_function`. **Returns env var values; IAM cannot stop that (X-61, Q-I1)** |
| AL-033 | `ec2:DescribeSnapshots`, `ec2:DescribeSnapshotAttribute` | `*` (EC2 Describe has no resource-level permission [unverified]) | `aws:RequestedRegion` in `<regions>` | TL-05 `ec2_snapshot` |
| AL-034 | `ec2:DescribeImages`, `ec2:DescribeImageAttribute` | `*` | same | TL-05 `ec2_image` |
| AL-035 | `ec2:DescribeSecurityGroups` | `*` | same | TL-05 `ec2_security_group` |
| AL-036 | `ec2:DescribeInstances` | `*` | same | TL-05 `ec2_instance` |
| AL-037 | `rds:DescribeDBSnapshots`, `rds:DescribeDBSnapshotAttributes` | `arn:aws:rds:*:<acct>:snapshot:*` | same | TL-05 `rds_snapshot` |
| AL-038 | `secretsmanager:DescribeSecret`, `secretsmanager:GetResourcePolicy` | `arn:aws:secretsmanager:*:<acct>:secret:*` | same | TL-05 `secret` |

Count check: 1 + 1 + 2 + 4 + 3 + 2 (AL-025 and AL-026 are the same two actions) + 2 + 2 + 1 + 3 + 5 + 2 + 2 + 2 + 1 + 1 + 2 + 2 = 38 distinct actions. Matches 05 section 6.

**Where IAM cannot pin the account (M-26, T-23).** EC2 `Describe*` on `*` will describe a public snapshot or AMI in another account if C11 passes its ID. The resource-account pin for AL-033 to AL-036 is C11's MN-04 alone. Whether `aws:ResourceAccount` evaluates for EC2 Describe calls is [unverified, V-I3]; I could not read that section of the condition-key reference (R110). Do not add it until a simulator test (VC-11) and a live denied call show it working, because a condition that never matches silently denies everything.

### 4.4 RL-04 role-notify (C16)

| ID | Actions | Resource | Conditions | Use |
|---|---|---|---|---|
| AL-040 | `s3:GetObject` | `<p>reports/alerts/*`, `/reports/*`, `/results/*` | | H15 read the object that triggered it |
| AL-041 | `dynamodb:GetItem` | C06 | `LeadingKeys` in `inv#*`, `run#*`, `ctr#*`, `sent#*`, `dig#*` | DD-5 check, settlement input, M-10 digest, M-12 "TRIAGE OFF" state |
| AL-042 | `dynamodb:PutItem` | C06 | `LeadingKeys` in `sent#*`, `dig#*` | DD-5 `sent#`, L-12 digest buffer |
| AL-043 | `dynamodb:UpdateItem` | C06 | `LeadingKeys` in `inv#*`, `ctr#*`, `dig#*` | Case `state` NOTIFIED / AWAITING_APPROVAL and `report_status` (05 7.1); L-05 settlement and breaker count (3.1) |
| AL-044 | `sqs:ReceiveMessage`, `sqs:DeleteMessage`, `sqs:GetQueueAttributes` | C08 `<p>work-dlq` | | H22 post `FAILED` on the alert thread |
| AL-045 | `sqs:SendMessage` | C08 `<p>notify-dlq` | | F-26 async failure destination [unverified, V-I6] |
| AL-046 | `sns:Publish` | C18 `<p>email-topic` | | H17 typed fallback (P-07) |
| AL-047 | `ssm:GetParameter` | `arn:aws:ssm:us-east-1:<acct>:parameter/<p>slack/bot-token` | | H16 Slack bot token (C21) |
| AL-048 | `logs:CreateLogStream`, `logs:PutLogEvents` | `/aws/lambda/<p>notifier:*` | | H24 |

`kms:Decrypt` is not granted. A SecureString under the AWS-managed `aws/ssm` key is decrypted through SSM, and DN-04 carries a `kms:ViaService` exception for that case only [unverified that the identity policy needs no `kms:Decrypt` for `aws/ssm`, V-I5].

### 4.5 RL-05 role-approve (C19, Tier 2)

| ID | Actions | Resource | Conditions | Use |
|---|---|---|---|---|
| AL-050 | `ssm:GetParameter` | `parameter/<p>slack/signing-secret` | | H18 HMAC check (F-28) |
| AL-051 | `s3:GetObject` | `<p>reports/reports/*` | | M-21: re-read the proposal and compare its hash |
| AL-052 | `s3:PutObject` | `<p>reports/decisions/*` | | M-37 decision copy (X-58) |
| AL-053 | `dynamodb:GetItem` | C06 | `LeadingKeys` in `inv#*` | Check `AWAITING_APPROVAL`, L-14 expiry |
| AL-054 | `dynamodb:PutItem` | C06 | `LeadingKeys` in `appr#*` | P-08 approval record, conditional `attribute_not_exists` |
| AL-055 | `dynamodb:UpdateItem` | C06 | `LeadingKeys` in `inv#*` | H19 `REJECTED` / `EXPIRED` |
| AL-056 | `lambda:InvokeFunction` | C20 function ARN | | H20 async invoke with IDs only |
| AL-057 | `logs:CreateLogStream`, `logs:PutLogEvents` | `/aws/lambda/<p>approval:*` | | H24 |

### 4.6 RL-06 role-remediate (C20)

**Dry-run, Tier 2 (pol-remediate-dryrun).** No write on any monitored resource.

| ID | Actions | Resource | Conditions | Use |
|---|---|---|---|---|
| AL-060 | `s3:GetObject` | `<p>reports/reports/*` | | Read the approved proposal (05 7.4) |
| AL-061 | `dynamodb:GetItem` | C06 | `LeadingKeys` in `appr#*`, `inv#*` | P-08: act only on a matching `appr#` hash |
| AL-062 | `s3:PutObject` | `<p>reports/results/*` | | Dry-run command and precondition (M-20), posted by C16 |
| AL-063 | `iam:ListAccessKeys` | `arn:aws:iam::<acct>:user/*` | | Precondition `key_status` |
| AL-064 | `iam:ListAttachedRolePolicies`, `iam:ListAttachedUserPolicies` | `arn:aws:iam::<acct>:role/*`, `user/*` | | Precondition `policy_attached` |
| AL-065 | `cloudtrail:GetTrailStatus` | `arn:aws:cloudtrail:*:<acct>:trail/*` | `<regions>` | Precondition `trail_is_logging` |
| AL-066 | `s3:GetBucketPublicAccessBlock` | `arn:aws:s3:::*` | `s3:ResourceAccount` = `<acct>` [V-I3] | Precondition `bucket_pab_flags` |
| AL-067 | `ec2:DescribeSnapshotAttribute` | `*` | `<regions>` | Precondition `snapshot_public` |
| AL-068 | `sqs:SendMessage` | `<p>work-dlq` | | Async failure lands where C16 already posts `FAILED` (H22). Avoids a fourth DLQ. |
| AL-069 | `logs:CreateLogStream`, `logs:PutLogEvents` | `/aws/lambda/<p>remediator:*` | | H24 |

**Tier 3 sheet (pol-remediate-write).** Written now so FF-01's "action list enforced in C20's IAM role" is reviewable. **Not attached in the 12 weeks** (Q-A5 default no). Attaching it requires PB-2 and a Q-A5 decision.

| ID | Action | Resource | Conditions | Use (05 7.4) |
|---|---|---|---|---|
| AL-070 | `iam:UpdateAccessKey` | `arn:aws:iam::<acct>:user/*` | DN-20 excludes protected users | `deactivate_access_key`. IAM cannot restrict the status value to `Inactive` [unverified]; C20 template does. |
| AL-071 | `iam:DetachRolePolicy` | `arn:aws:iam::<acct>:role/*` | DN-20 | `detach_role_policy` |
| AL-072 | `iam:DetachUserPolicy` | `arn:aws:iam::<acct>:user/*` | DN-20 | `detach_user_policy` |
| AL-073 | `cloudtrail:StartLogging` | `arn:aws:cloudtrail:*:<acct>:trail/*` | | `restore_logging` |
| AL-074 | `s3:PutBucketPublicAccessBlock` | `arn:aws:s3:::*` | `s3:ResourceAccount` = `<acct>` | `block_bucket_public_access` |
| AL-075 | `ec2:ModifySnapshotAttribute` | `arn:aws:ec2:*:<acct>:snapshot/*` | | `unshare_snapshot_public`. IAM cannot limit it to "remove group all" [unverified]; it can also add. That is why Tier 3 needs P-09's second confirm. |

### 4.7 RL-07 role-canary (C23)

| ID | Actions | Resource | Use |
|---|---|---|---|
| AL-080 | `cloudtrail:GetTrailStatus` | the C02 trail ARN only | M-09 heartbeat: a logged management read the gate must see within 90 min. Not `sts:GetCallerIdentity`: whether it appears in the trail is not stated by name (R100). |
| AL-081 | `logs:CreateLogStream`, `logs:PutLogEvents` | `/aws/lambda/<p>canary:*` | H24 |

C05 recognises the canary by RL-07's role ARN (INV-4), never by session name or user agent.

### 4.8 RL-08 role-dev (C29, M-33)

| ID | Actions | Resource | Use |
|---|---|---|---|
| AL-090 | pol-tools (AL-020 to AL-038), attached unchanged | as there | W3 to W8 local runs on the `live` back-end, with the same 38 actions C11 has in prod |
| AL-091 | `bedrock:InvokeModel` | Haiku and Sonnet profile ARNs | dev loop (Haiku), spot checks on Sonnet |
| AL-092 | `bedrock:InvokeModel` | Haiku and Sonnet foundation-model ARNs in BR3, with `bedrock:InferenceProfileArn` | same, R97 |

Trust: your IAM identity only, `aws:MultiFactorAuthPresent = true`, `MaxSessionDuration` 3,600 s. No `s3:PutObject` (traces stay local, 04 HS-16), no DynamoDB. This is a separate role from RL-02, not "the same role as C09" as M-33 words it (X-59): a human-assumable runtime role is T-28's path. 04 RUN-01 already expects "the read-only dev role locally", so FC-01 is unchanged.

## 5. CI OIDC roles (C25, TB0)

### 5.1 Trust policies

Common to RL-09 to RL-12: federated principal `arn:aws:iam::<acct>:oidc-provider/token.actions.githubusercontent.com`; action `sts:AssumeRoleWithWebIdentity`; `StringEquals token.actions.githubusercontent.com:aud = sts.amazonaws.com` [verified: R102]. AWS does not support custom OIDC claims from GitHub, so `job_workflow_ref` cannot be matched in the trust policy [verified: R102].

| Role | `sub` condition | GitHub-side control | Why this form |
|---|---|---|---|
| RL-09 ci-plan | `StringLike` `repo:MTS-29/security_agent:ref:refs/heads/*` | workflow on `push` to any branch | A `pull_request` job gets `repo:ORG/REPO:pull_request` [unverified: R103 summary only], the same string for every PR. A `push` sub names a branch in this repo, which a fork cannot create. M-32's "fork PRs run no job that holds an AWS role" becomes a property of the trust policy, not of GitHub's token rules. |
| RL-10 ci-apply | `StringEquals` `repo:MTS-29/security_agent:environment:sbx-apply` | environment `sbx-apply`: deployment branches = `main` only; required reviewer = you | With an environment the `sub` has no branch [verified: R102]; the branch rule must be in the environment. |
| RL-11 ci-eval | `StringEquals` `...:environment:eval` | environment `eval`: deployment branches = `main` and `claude/*`; no reviewer | P-12: eval job holds only this role. |
| RL-12 ci-eval-frozen | `StringEquals` `...:environment:eval-frozen` | environment `eval-frozen`: `main` only; required reviewer | The single Sonnet run (USD 4.75 expected, 9.90 worst, 01 8.4) needs a click. |

Immutable subject claims: repositories created after 15 Jul 2026, or opted in, get `sub` values with IDs, such as `repo:octo-org@123456/octo-repo@456789:...` [verified: R102]. If `MTS-29/security_agent` is in that set, every string above changes to the `MTS-29@<owner id>/security_agent@<repo id>` form. Check the first token's `sub` in W6 before writing the trust policy (V-I1). A wrong `sub` fails closed, which is the right failure.

### 5.2 Bootstrap (RL-14, not CI)

The OIDC provider, RL-09 to RL-12, PB-1 to PB-3, the C27 bucket and its policy are a separate Terraform root with its own state key `bootstrap/terraform.tfstate`, applied by you from the laptop with MFA. RL-10 cannot modify any of it (DN-21, DN-22). Reason: an apply role that can edit its own trust policy or its boundary is an admin role with extra steps (T-31).

### 5.3 RL-09 ci-plan (pol-ci-plan)

Rule for wildcards here: a wildcard is allowed only if every action it matches is a configuration read (`Get*`, `List*`, `Describe*`) and the resource is a `<p>*` ARN, and section 7's DN-03, DN-04, DN-05 deny the secret-bearing reads it could match. The use for each row is "refresh of these Terraform resource types". The exact per-resource-type call list of the AWS provider is [unverified, V-I8]; VC-14 narrows these rows with policy generation after 10 plan runs.

| ID | Actions | Resource | Use (Terraform refresh of) |
|---|---|---|---|
| AL-100 | `s3:ListBucket` | `arn:aws:s3:::<p>tfstate` with `s3:prefix` = `sbx/terraform.tfstate` | state read [verified: R104] |
| AL-101 | `s3:GetObject` | `arn:aws:s3:::<p>tfstate/sbx/terraform.tfstate` | state read [verified: R104]; plan runs `-lock=false`, so no lock-file write |
| AL-102 | `iam:GetRole`, `iam:GetRolePolicy`, `iam:ListRolePolicies`, `iam:ListAttachedRolePolicies`, `iam:GetPolicy`, `iam:GetPolicyVersion`, `iam:ListPolicyVersions` | `role/<p>*`, `policy/<p>*` | `aws_iam_role`, `aws_iam_role_policy`, `aws_iam_policy`, attachments (RL-01 to RL-08) |
| AL-103 | `lambda:GetFunction`, `lambda:GetFunctionCodeSigningConfig`, `lambda:ListVersionsByFunction`, `lambda:GetPolicy`, `lambda:GetEventSourceMapping`, `lambda:GetFunctionUrlConfig`, `lambda:GetFunctionEventInvokeConfig` | `function:<p>*`, event-source-mapping `*` | C05, C09, C16, C19, C20, C23 functions, their permissions, H09 mapping, C19 URL. `GetFunction` returns a code download URL; the code is in the repo, so acceptable here and nowhere else |
| AL-104 | `s3:GetBucket*`, `s3:GetLifecycleConfiguration`, `s3:GetEncryptionConfiguration`, `s3:GetReplicationConfiguration`, `s3:GetAccelerateConfiguration`, `s3:ListBucket` | `arn:aws:s3:::<p>trail`, `<p>reports` | `aws_s3_bucket*` for C03, C14 |
| AL-105 | `dynamodb:DescribeTable`, `dynamodb:DescribeTimeToLive`, `dynamodb:DescribeContinuousBackups`, `dynamodb:ListTagsOfResource`, `dynamodb:GetResourcePolicy` | C06 ARN | `aws_dynamodb_table`, RP-05 |
| AL-106 | `sqs:GetQueueAttributes`, `sqs:ListQueueTags` | `<p>work-queue`, `<p>*-dlq` | C07, C08 |
| AL-107 | `sns:GetTopicAttributes`, `sns:ListTagsForResource`, `sns:GetSubscriptionAttributes` | `<p>email-topic` | C18 |
| AL-108 | `events:DescribeRule`, `events:ListTargetsByRule`, `events:ListTagsForResource` | `rule/<p>*` | C04, C15, C23 schedule |
| AL-109 | `cloudtrail:GetTrail`, `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`, `cloudtrail:GetEventSelectors`, `cloudtrail:ListTags` | `trail/<p>trail` | C02 |
| AL-110 | `ecr:DescribeRepositories`, `ecr:GetRepositoryPolicy`, `ecr:GetLifecyclePolicy`, `ecr:ListTagsForResource` | `repository/<p>agent` | C26 |
| AL-111 | `logs:DescribeLogGroups`, `logs:ListTagsForResource` | `log-group:/aws/lambda/<p>*` | C22 log groups |
| AL-112 | `cloudwatch:DescribeAlarms`, `cloudwatch:ListTagsForResource` | `alarm:<p>*` | C22 alarms, M-30 |
| AL-113 | `budgets:ViewBudget` | `budget/<p>*` | C22 budgets at USD 5 and 15 |

What plan cannot do: write state, take the lock, read any data item, object, message, log line or parameter value (DN-03 to DN-05, DN-23). What plan exposes: anything a branch's workflow can read with this role, because any branch push can change the workflow file. That is acceptable only because nothing above returns a secret. The C19 Function URL is in state and in `GetFunctionUrlConfig`; it is not a secret (F-28: the signature is the authentication).

### 5.4 RL-10 ci-apply (pol-ci-plan + pol-ci-apply)

| ID | Actions | Resource | Conditions | Use |
|---|---|---|---|---|
| AL-115 | `s3:PutObject` | `<p>tfstate/sbx/terraform.tfstate` | | state write [verified: R104] |
| AL-116 | `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject` | `<p>tfstate/sbx/terraform.tfstate.tflock` | | `use_lockfile` lock [verified: R104] |
| AL-117 | `iam:CreateRole`, `iam:PutRolePolicy`, `iam:AttachRolePolicy`, `iam:DetachRolePolicy`, `iam:DeleteRolePolicy`, `iam:UpdateAssumeRolePolicy`, `iam:TagRole`, `iam:DeleteRole`, `iam:PutRolePermissionsBoundary` | `role/<p>role-*` | `StringEquals iam:PermissionsBoundary` = PB-1 ARN (PB-2 only after Q-A5 says yes) | RL-01 to RL-08. The boundary condition pattern is verified for users [verified: R109]; applying it to role actions is [unverified, V-I9] |
| AL-118 | `iam:CreatePolicy`, `iam:CreatePolicyVersion`, `iam:DeletePolicyVersion`, `iam:DeletePolicy`, `iam:TagPolicy` | `policy/<p>pol-*` | | pol-gate to pol-canary. Not PB-1 to PB-3 (DN-22) |
| AL-119 | `iam:PassRole` | `role/<p>role-*` | `iam:PassedToService` = `lambda.amazonaws.com` | set each function's execution role |
| AL-120 | `lambda:CreateFunction`, `lambda:UpdateFunctionCode`, `lambda:UpdateFunctionConfiguration`, `lambda:DeleteFunction`, `lambda:AddPermission`, `lambda:RemovePermission`, `lambda:CreateEventSourceMapping`, `lambda:UpdateEventSourceMapping`, `lambda:DeleteEventSourceMapping`, `lambda:CreateFunctionUrlConfig`, `lambda:UpdateFunctionUrlConfig`, `lambda:PutFunctionEventInvokeConfig`, `lambda:TagResource` | `function:<p>*`, event-source-mapping `*` | | C05, C09, C16, C19, C20, C23; H09; RP-06 to RP-08 |
| AL-121 | `ecr:GetAuthorizationToken` | `*` (no resource-level support [unverified]) | | image push login |
| AL-122 | `ecr:BatchCheckLayerAvailability`, `ecr:InitiateLayerUpload`, `ecr:UploadLayerPart`, `ecr:CompleteLayerUpload`, `ecr:PutImage`, `ecr:BatchGetImage`, `ecr:GetDownloadUrlForLayer`, `ecr:CreateRepository`, `ecr:SetRepositoryPolicy`, `ecr:PutLifecyclePolicy` | `repository/<p>agent` | | C26 push; C09 image create needs the creator to read the image [unverified, V-I10] |
| AL-123 | `s3:CreateBucket`, `s3:PutBucketPolicy`, `s3:PutBucketVersioning`, `s3:PutBucketPublicAccessBlock`, `s3:PutBucketNotification`, `s3:PutLifecycleConfiguration`, `s3:PutEncryptionConfiguration`, `s3:PutBucketOwnershipControls`, `s3:PutBucketTagging` | `<p>trail`, `<p>reports` | | C03 (M-16, RP-01), C14 (P-03, RP-02, 30-day `traces/`) |
| AL-124 | `dynamodb:CreateTable`, `dynamodb:UpdateTable`, `dynamodb:UpdateTimeToLive`, `dynamodb:PutResourcePolicy`, `dynamodb:TagResource`; `sqs:CreateQueue`, `sqs:SetQueueAttributes`, `sqs:TagQueue`; `sns:CreateTopic`, `sns:SetTopicAttributes`, `sns:Subscribe`, `sns:TagResource`; `events:PutRule`, `events:PutTargets`, `events:RemoveTargets`, `events:TagResource`; `logs:CreateLogGroup`, `logs:PutRetentionPolicy`, `logs:TagResource`; `cloudwatch:PutMetricAlarm`, `cloudwatch:TagResource`; `budgets:ModifyBudget` | `<p>*` ARNs of each type | | C06, C07, C08, C18, C04, C15, C22. `sns:Subscribe` is needed once for the email subscription; P-07 says nobody subscribes after setup, so RP-04 denies it to everyone but RL-10 |
| AL-125 | `cloudtrail:CreateTrail`, `cloudtrail:UpdateTrail`, `cloudtrail:PutEventSelectors`, `cloudtrail:StartLogging`, `cloudtrail:AddTags` | `trail/<p>trail` | | C02. `StopLogging` and `DeleteTrail` are denied (DN-24); destroying the trail is a bootstrap act |

`terraform destroy` of the runtime stack needs the matching `Delete*` actions, which are included above only where routine updates need them (functions, policies, roles, mappings). A full destroy runs as RL-14. That is deliberate: CI cannot remove the evidence plane.

### 5.5 RL-11 ci-eval and RL-12 ci-eval-frozen (PB-3)

| ID | Role | Actions | Resource | Use |
|---|---|---|---|---|
| AL-126 | RL-11 | `bedrock:InvokeModel` | Haiku profile ARN; Haiku foundation-model ARNs in BR3 with `bedrock:InferenceProfileArn` | CI evals on Haiku (fixed decision), judge on Haiku (01 8.4, M-35) |
| AL-127 | RL-12 | `bedrock:InvokeModel` | Sonnet and Haiku, same pattern | Frozen Sonnet run plus Haiku judge |
| AL-128 | RL-11, RL-12 | `s3:GetObject`, `s3:PutObject` | `arn:aws:s3:::<p>eval/eval-ledger/*`, `arn:aws:s3:::<p>eval/eval-results/*` | 08 EB-09 spend ledger (read before a job, append at job end) and stored eval reports and traces (08 X-99). A separate bucket, not C14: eval output is TB10 material and must not sit where C15 posts to Slack |
| AL-129 | RL-12, only if you accept 08 Q-E1 | `bedrock:InvokeModel` | `global.` Sonnet and Haiku profile ARNs in us-east-1, plus their foundation-model ARNs with region `*` and `bedrock:InferenceProfileArn` [unverified ARN form for global profiles, V-I2] | Frozen run on `global.`, about 10 percent cheaper (01 8.4, 08 X-101). Needs PB-3 to drop DN-14 for RL-12 only. Acceptable because the run sees scrubbed replay data only (P-10), which is 01 Q-A1's default; never for RL-02 |

No AWS reads of the monitored account: evals run on the `replay` back-end (M-33, P-12) with C24 in the repo, scrubbed (P-10). The only S3 access is AL-128 on the eval bucket. If C24 moves to S3, add one `s3:GetObject` row on that prefix. The `<p>eval` bucket gets RP-12: Deny `s3:*` unless `aws:PrincipalArn` in RL-11, RL-12, RL-14; Deny `DeleteObject*` to all but RL-14 (the ledger must not be rewritten to dodge EB-09). If you choose Gemini for CI (Q-H4), RL-11 is not needed at all and the Gemini key goes into a GitHub environment secret on `eval` only.

## 6. Terraform state access (C27, RL-13)

| Principal | List bucket | Read `sbx/terraform.tfstate` | Write it | Lock `.tflock` | Bootstrap key |
|---|---|---|---|---|---|
| RL-09 ci-plan | prefix only | yes | no | no (`-lock=false`) | no |
| RL-10 ci-apply | prefix only | yes | yes | get, put, delete | no |
| RL-14 you | yes | yes | yes | yes | yes |
| everyone else, including every runtime role | denied by RP-09 | denied | denied | denied | denied |

State bucket settings: versioning on (recovers a bad apply), SSE-S3 (D-11: no CMK), Block Public Access on, bucket owner enforced. DynamoDB locking is deprecated [verified: R104], so there is no lock table and nothing to grant on one.

What must never be in state: the Slack bot token and signing secret. The AWS provider's SSM parameter resource reads the value back into state [unverified, 03 V-R8]. Rule: Terraform creates no `aws_ssm_parameter` for C21. You create both parameters once with the CLI under RL-14; Terraform builds the two parameter ARNs from their names for AL-047 and AL-050. Cost 0 h; it removes the only reason the plan role would ever need `ssm:GetParameter`.

## 7. Explicit denies and permission boundaries

### 7.1 Why denies on top of a tight allow-list

An allow-list already denies everything else implicitly. Explicit denies earn their place in three cases: (1) they survive a later mistake, such as someone attaching a broad managed policy to the role; (2) they live in the boundary, which RL-10 cannot remove (AL-117 condition, DN-21); (3) they state P-02 as a testable artefact for VC-04. In a one-account design with no Organizations (D-04), none of this binds an admin (ADV-4). That limit is stated, not solved.

### 7.2 Deny list

"PB-1" in the Where column means the statement is in the shared runtime boundary and so applies to every runtime role.

| ID | Deny | Resource or condition | Where | Closes |
|---|---|---|---|---|
| DN-01 | Every `iam:` action except the 16 reads in AL-022 to AL-029 (AL-063 and AL-064 are a subset) (as `NotAction`) | `*` | PB-1 | P-02 "no write on any monitored resource", T-28 |
| DN-02 | `iam:PassRole`, `sts:AssumeRole`, `sts:AssumeRoleWithWebIdentity`, `sts:GetFederationToken`, `sts:GetSessionToken` | `*` | PB-1 | role chaining from a pipeline credential |
| DN-03 | `secretsmanager:GetSecretValue`, `secretsmanager:BatchGetSecretValue`, `ssm:GetParametersByPath`, `ssm:GetParameterHistory` | `*` | PB-1, RL-09, RL-10 | MN-03, T-22 |
| DN-04 | `kms:Decrypt`, `kms:GenerateDataKey*`, `kms:ReEncrypt*` | `*`, unless `kms:ViaService` = `ssm.us-east-1.amazonaws.com` | PB-1, RL-09, RL-10 | M-24 "no decrypting read"; exception keeps AL-047 and AL-050 working [V-I5] |
| DN-05 | `ec2:DescribeInstanceAttribute`, `ec2:DescribeLaunchTemplateVersions`, `ec2:GetConsoleOutput`, `ec2:GetConsoleScreenshot`, `ec2:GetPasswordData`, `lambda:GetFunction`, `lambda:ListFunctions`, `codebuild:BatchGetProjects`, `ecs:DescribeTaskDefinition`, `cloudformation:GetTemplate`, `iam:GetAccountAuthorizationDetails`, `iam:GetCredentialReport` | `*` | PB-1 (and RL-09 except `lambda:GetFunction`) | SR-3, SR-4: secret-bearing reads, including those SecurityAudit grants |
| DN-06 | `ssm:GetParameter`, `ssm:GetParameters` | `*` except `parameter/<p>slack/*` (as `NotResource`) | PB-1 | P-02 for C21; only RL-04, RL-05 hold an Allow on their one parameter |
| DN-07 | `ssm:GetParameter`, `ssm:GetParameters` | `parameter/<p>slack/*` | identity: RL-01, RL-02, RL-06, RL-07, RL-08 | P-02 "no `ssm:GetParameter` on C21" stated per role |
| DN-08 | `sns:Publish`, `sqs:SendMessage`, `lambda:InvokeFunction`, `lambda:InvokeFunctionUrl` | `*` | identity: RL-02 | P-02 verbatim; P-01's "no send to Slack, SNS, SQS or another function" |
| DN-09 | `s3:PutObject` | `<p>reports/*` except `reports/*` and `traces/*` (as `NotResource`) | identity: RL-02 | P-02, P-03 role half |
| DN-10 | `s3:PutObject`, `s3:DeleteObject*`, `s3:PutObjectAcl`, `s3:PutBucket*`, `s3:DeleteBucket*`, `s3:PutLifecycleConfiguration` | `<p>trail`, `<p>trail/*`, `<p>tfstate`, `<p>tfstate/*` | PB-1 | M-16, T-13; no runtime role touches evidence or state |
| DN-11 | `s3:DeleteObject*`, `s3:PutObjectAcl`, `s3:PutBucket*`, `s3:DeleteBucket*` | `<p>reports`, `<p>reports/*` | PB-1 | T-18: nobody rewrites history in C14; versions stay |
| DN-12 | `dynamodb:Scan`, `dynamodb:DeleteItem`, `dynamodb:BatchWriteItem`, `dynamodb:PartiQL*`, `dynamodb:DeleteTable`, `dynamodb:UpdateTable`, `dynamodb:PutResourcePolicy` | C06 | PB-1 | LeadingKeys cannot constrain Scan [verified: R101]; PartiQL is a second write path; TTL does deletes |
| DN-13 | `dynamodb:*Item` | C06, condition `Null dynamodb:LeadingKeys = true` | PB-1 | R101's guard so no statement grants keyless access |
| DN-14 | `bedrock:InvokeModel*` (Converse calls are authorised as InvokeModel [unverified]) | `*`, condition `aws:RequestedRegion = unspecified` | PB-1, PB-3 | blocks `global.` routing [verified: R97]; keeps TB6 inside BR3 (Q-A1 default `us.` for runtime) |
| DN-15 | `bedrock:Put*`, `bedrock:Create*`, `bedrock:Delete*`, `bedrock:Update*`, `aws-marketplace:*` | `*` | PB-1, PB-3 | M-27 (invocation logging stays off), model access changes, T-28 |
| DN-16 | Any action except global services (`iam:*`, `sts:*`) as `NotAction` | `*`, condition `aws:RequestedRegion` not in `<regions>` plus `us-east-1` | PB-1 | MN-13 backstop for regional services. A cross-region Bedrock call is requested in us-east-1 and processed elsewhere (R98), so it passes [unverified that `aws:RequestedRegion` is us-east-1 there; VC-12 shows it] |
| DN-17 | `bedrock:*` | `*` | identity: RL-01, RL-04, RL-05, RL-06, RL-07 | INV-1: the deterministic plane never calls a model |
| DN-18 | `dynamodb:PutItem`, `dynamodb:UpdateItem` | C06, `ForAnyValue:StringLike dynamodb:LeadingKeys` = `appr#*` | identity: every role except RL-05 | P-08: only C19 writes approvals (X-21) |
| DN-19 | `cloudtrail:StopLogging`, `cloudtrail:DeleteTrail`, `cloudtrail:UpdateTrail`, `cloudtrail:PutEventSelectors`, `cloudtrail:PutInsightSelectors` | `*` | PB-1 | F-01; even Tier 3 C20 may only `StartLogging` |
| DN-20 | `iam:UpdateAccessKey`, `iam:DetachRolePolicy`, `iam:DetachUserPolicy` | `role/<p>*`, `role/<break-glass>`, `user/<approver>` (config `protected.principal_arns`, 05 7.4) | PB-2 and pol-remediate-write | M-19 protected list in IAM, not only in C20's code |
| DN-21 | `iam:DeleteRolePermissionsBoundary`; `iam:PutRolePermissionsBoundary` when `iam:PermissionsBoundary` is not PB-1 (or PB-2) | `*` | RL-10 | boundary stays on [pattern verified for users: R109] |
| DN-22 | Every `iam:` write | `oidc-provider/*`, `role/<p>ci-*`, `policy/<p>pb-*` | RL-10 | T-31: CI cannot edit its own trust, its siblings or the boundaries [pattern: R109] |
| DN-23 | `s3:GetObject` | `*` except the state key and lock file (as `NotResource`) | RL-09, RL-10 | plan and apply read no evidence, reports or traces |
| DN-24 | `cloudtrail:StopLogging`, `cloudtrail:DeleteTrail`, `s3:DeleteBucket` on `<p>trail` and `<p>tfstate`, `iam:CreateUser`, `iam:CreateAccessKey`, `iam:CreateLoginProfile` | `*` | RL-10 | CI cannot blind the pipeline or mint long-lived credentials; no IAM users in the stack |

### 7.3 Permission boundaries

| ID | Attached to | Allows (ceiling) | Denies | Purpose |
|---|---|---|---|---|
| PB-1 `<p>pb-runtime` | RL-01 to RL-08 | The union of AL-001 to AL-069 and AL-080 to AL-092, as exact actions on `<p>*` and `<acct>` resources. No write action on any non-`<p>` resource. | DN-01 to DN-06, DN-10 to DN-16, DN-19 | RL-10 can create runtime roles only with PB-1 attached (AL-117). A Terraform PR that grants `iam:*` or `s3:*` to a runtime role produces a role that still cannot use it. The effective permission is the intersection [verified: R109]. |
| PB-2 `<p>pb-remediate` | RL-06, Tier 3 only | PB-1's ceiling plus AL-070 to AL-075 | PB-1's denies, with DN-01's `NotAction` widened by the three IAM writes of AL-070 to AL-072, plus DN-20 (DN-19 already leaves `StartLogging` allowed) | The only boundary that admits a write on a monitored resource. RL-10 cannot attach it until AL-117's condition is edited in the bootstrap stack, which is your hand, not CI's. |
| PB-3 `<p>pb-eval` | RL-11, RL-12 | `bedrock:InvokeModel` on the profile and BR3 model ARNs; AL-128 on `<p>eval` | DN-14 (dropped for RL-12 only if Q-E1 holds, AL-129), DN-15 | An eval workflow cannot be turned into an AWS reader even if its role policy is edited. |

Two side effects of boundaries that bite:

- A bucket policy that names a role ARN is limited by that role's boundary [verified: R109]. So RP-02 cannot grant RL-04 anything PB-1 does not already allow. Good; it means the boundary is the true ceiling.
- A `NotPrincipal` deny in a resource policy denies every principal with a boundary [verified: R109]. Every resource policy in section 8 uses `aws:PrincipalArn` conditions instead.

## 8. Resource-based policies

Role policies say what a role may do; these say who may touch a resource. Both are needed for M-16, M-21, M-34, P-03, P-07.

| ID | Resource | Statements | Closes |
|---|---|---|---|
| RP-01 | C03 `<p>trail` bucket | Allow `cloudtrail.amazonaws.com` `PutObject` with `aws:SourceArn` = C02 trail (M-16) and `GetBucketAcl`; Deny `s3:PutObject` and `s3:DeleteObject*` to any principal whose `aws:PrincipalArn` is not the CloudTrail service path; Deny `s3:GetObject` unless `aws:PrincipalArn` in {RL-01, RL-02, RL-08, RL-14}; versioning on | T-13, AI-09 |
| RP-02 | C14 `<p>reports` bucket | Deny `PutObject` on `alerts/*` unless RL-01; on `reports/*`, `traces/*` unless RL-02; on `results/*` unless RL-06; on `decisions/*` unless RL-05 (P-03, M-21). Deny `GetObject` unless RL-04, RL-05, RL-06, RL-14. Deny `DeleteObject*` to all but RL-14. Lifecycle: `traces/` expire at 30 days (M-27). Whether a bucket policy can require conditional writes (`If-None-Match`) is [unverified, 02 V-T7]; DN-11 covers overwrite of versions anyway | P-03, T-18, T-33 |
| RP-03 | C07 `<p>work-queue` | Deny `sqs:SendMessage` unless RL-01; Deny `ReceiveMessage`/`DeleteMessage` unless RL-02 | P-02, T-33 |
| RP-04 | C18 `<p>email-topic` | Allow `sns:Publish` to RL-04, `cloudwatch.amazonaws.com` with `aws:SourceArn` = `<p>*` alarms, `budgets.amazonaws.com`; Deny `sns:Subscribe` unless RL-10 | P-07 |
| RP-05 | C06 table | DynamoDB resource-based policy [unverified support, 02 V-T7]: Deny `dynamodb:*Item` unless `aws:PrincipalArn` in RL-01, RL-02, RL-04, RL-05, RL-06, RL-14 | M-34 |
| RP-06 | C05 function | Allow `lambda:InvokeFunction` to `events.amazonaws.com` with `aws:SourceArn` = C04 rule | H04 |
| RP-07 | C16 function | Allow invoke from C15 rule (H15); the work-dlq mapping uses RL-04 itself | H15, H22 |
| RP-08 | C19 function URL (Tier 2) | Auth type `NONE`; `lambda:InvokeFunctionUrl` for `*` with `lambda:FunctionUrlAuthType = NONE`. Whether new URLs also need `lambda:InvokeFunction` in the policy is [unverified, V-I11] | TB8 by design; F-28 is the authentication |
| RP-09 | C27 `<p>tfstate` bucket | Deny all `s3:*` unless `aws:PrincipalArn` in RL-09, RL-10, RL-14; Deny `PutObject` unless RL-10 or RL-14; Deny `bootstrap/*` unless RL-14 | section 6 |
| RP-10 | C26 ECR repository | Allow `lambda.amazonaws.com` `ecr:BatchGetImage`, `ecr:GetDownloadUrlForLayer` with `aws:SourceArn` = C09 function [unverified pattern, V-I10]; push only by RL-10 | T-30 image swap |
| RP-11 | C21 parameters | SSM standard parameters take no resource policy [unverified, X-60]. Control is DN-06, DN-07 and TG-09 alerting on any `GetParameter` on `<p>slack/*` by a principal other than RL-04, RL-05 (M-34) | T-33 |

Trust policies for RL-01 to RL-07 also carry `aws:SourceAccount` = `<acct>` and `aws:SourceArn` = the function ARN, so only that function's service principal can assume the role. M-34's "any `AssumeRole` into a pipeline role by anything but Lambda" then cannot succeed rather than only alerting.

## 9. TG-09 expected action sets

TG-09 (01 8.1) fires on any event by a pipeline runtime role outside its expected set. Only management events reach C05 (management-only trail, 01 C02). Item, object and message calls are data events and are invisible to TG-09 [unverified for each service, consistent with 02 T-33]. So the expected sets are short.

| Role | Expected management events | Notes |
|---|---|---|
| RL-01 | none beyond `AssumeRole` by `lambda.amazonaws.com` | S3, SQS, DynamoDB item calls are data events |
| RL-02 | `bedrock:InvokeModel` [unverified as management event; TG-08 already assumes it is logged, 01 R16], `sts:GetCallerIdentity` (RUN-01; X-56), Lambda `AssumeRole` | CloudTrail logs a cross-region inference request in the source region, with the processing region in `additionalEventData.inferenceRegion` [verified: R98]. TG-09 must not treat us-east-2 or us-west-2 as foreign. |
| RL-03 (same role as RL-02) | the 36 non-S3 actions of AL-022 to AL-038 | All read-only management events [unverified per action] |
| RL-04 | `ssm:GetParameter` on the bot token; `sns:Publish` if logged [unverified] | |
| RL-05 | `ssm:GetParameter` on the signing secret; `lambda:Invoke` is a data event [unverified] | |
| RL-06 | AL-063 to AL-067 reads | Tier 3 adds AL-070 to AL-075, each of which should alert anyway (TG-02, TG-01 benign class) |
| RL-07 | `cloudtrail:GetTrailStatus` | The heartbeat itself |
| RL-08 | not a pipeline runtime role for TG-09; its events are investigated like anyone's | Your dev runs will trigger TG-07 sometimes. Expected. |

Any denied call by a pipeline role is outside its set by definition. Section 10.4's live negative tests are therefore also TG-09's tests.

## 10. Validation

### 10.1 Checks

| ID | Check | Tool | Input | Pass rule | When | Cost |
|---|---|---|---|---|---|---|
| VC-01 | Grammar, security warnings, suggestions on every policy | Access Analyzer `ValidatePolicy` | each rendered JSON from `terraform show -json` of the plan | no ERROR or SECURITY_WARNING; WARNING needs a comment in the PR | every plan touching `iam/` | free [verified: R106] |
| VC-02 | Boundary policies valid | `ValidatePolicy` type `IDENTITY_POLICY` | PB-1 to PB-3 | as VC-01 | bootstrap change | free |
| VC-03 | Resource policies valid | `ValidatePolicy` type `RESOURCE_POLICY` | RP-01 to RP-10 | as VC-01 | every plan | free |
| VC-04 | P-02 and DN list hold | `CheckAccessNotGranted` | each role's effective identity policy; forbidden action lists from DN-01 to DN-24 for that role | `PASS` | when a policy file changes | USD 0.0020 a call [verified: R106] |
| VC-05 | No silent widening | `CheckNoNewAccess` | each policy against the reviewed baseline JSON in the repo | `PASS`, or the PR updates the baseline and says why (P-14) | when a policy file changes | USD 0.0020 a call |
| VC-06 | No public resource except RP-08 | `CheckNoPublicAccess` | RP-01 to RP-05, RP-09, RP-10 | `PASS` | every plan | USD 0.0020 a call |
| VC-07 | External access as designed | Account external access analyzer, zone of trust = account | live account | findings = exactly: RP-08 URL (Tier 2), and any finding for the OIDC trust on RL-09 to RL-12 [unverified whether federated trust is reported]. All archived by rule; any new finding alerts | continuous from W6 | free [verified: R106] |
| VC-08 | Simulator: allowed matrix | `iam simulate-principal-policy` per role | each AL row: action, an in-scope ARN, required context keys (`dynamodb:LeadingKeys`, `bedrock:InferenceProfileArn`, `aws:RequestedRegion`, `s3:prefix`) | every case `allowed` | W9, then on change | free [unverified price; IAM API] |
| VC-09 | Simulator: denied matrix | same | each DN row; each AL row with an out-of-scope resource: other account in the ARN, `appr#` key for RL-02, `global.` profile, `us-west-1`, `alerts/` for RL-02, `traces/` for RL-01 | every case `explicitDeny` or `implicitDeny` as listed | W9 | free |
| VC-10 | Simulator with resource policies | `simulate-custom-policy` with `--resource-policy` | RP-02 against each role and prefix | prefix matrix of 3.2 | W9 | free. The simulator does not fetch resource policies itself outside the console [verified: R108] |
| VC-11 | Unverified condition keys | VC-08/VC-09 cases for `s3:ResourceAccount` on AL-031 and AL-066 and `aws:ResourceAccount` on EC2 | | condition behaves as intended, then one live call confirms (10.4) | W4 | free |
| VC-12 | Live positive smoke | Run one W9 investigation on Haiku, one Slack post, one DLQ redrive | real roles | no `AccessDenied` in any log | W9 | about USD 0.01 |
| VC-13 | Live negative tests | A test Lambda that assumes nothing; instead a W9 test mode of each function calls one DN action with its own role | real roles | `AccessDenied` for each; TG-09 alerts for each (section 9) | W9 once, then before the frozen run | USD 0 |
| VC-14 | Shrink to used | Access Analyzer policy generation from C02 over up to 90 days [verified: R107] for RL-09, RL-10, RL-03 | trail | every generated action is in the hand-written policy; hand-written actions never seen are reviewed for removal. It does not see S3 data events or `iam:PassRole` [verified: R107], so AL-020, AL-021, AL-119 are checked by hand | W10 | free [verified: R106] |
| VC-15 | Last-accessed | `iam generate-service-last-accessed-details` at action level | each role | no granted service unused for 30 days after W10 | W11 | free [unverified] |
| VC-16 | Done-when | Script: every AL row has a non-empty Use cell referencing a TL-##, H##, DD-#, L-##, M-## or Terraform resource type; every action in rendered JSON appears in some AL row | this file plus rendered JSON | 0 orphans | every plan touching `iam/` | free |

Unused-access analyzer (USD 0.20 per role per month [verified: R106], 14 roles = USD 2.80 a month) is not used; VC-14 and VC-15 give the same signal for free at the cost of being manual.

### 10.2 Policy simulator limits that matter here [verified: R108]

| Limit | Consequence | Covered by |
|---|---|---|
| Does not fetch resource policies (outside the console) | RP-01 to RP-05 must be supplied | VC-10 |
| One permissions boundary at a time | Fine: one per role | |
| No resource control policies | Not used (no Organizations) | |
| Context keys other than principal ones must be supplied | Every conditional AL row needs its key in the test case, or the case is meaningless | VC-08 matrix lists keys per row |
| No real request, no service response | Cannot prove `ExpectedBucketOwner`, field projection, or whether `GetFunctionConfiguration` returns env vars | VC-12, VC-13, 05's MN tests |
| Does not flag a service that ignores a global key | `aws:ResourceAccount` on EC2 could "pass" in the simulator and do nothing live | VC-11 live call |

### 10.3 Matrix size

Allowed cases: about 125 (one per AL action group and resource class). Denied cases: about 110 (24 DN rows across the roles they bind, plus 30 out-of-scope variants). About 235 simulator calls, under 2 minutes. Custom checks: 14 identity policies for VC-05, 10 roles for VC-04, 7 resource policies for VC-06 = 31 calls = USD 0.062 a run. At 10 policy-changing runs a month, USD 0.62 against the USD 20 infra cap. Unfiltered on every push it would be about USD 2.50 a month; use a path filter on `iam/`.

### 10.4 Order of operations

1. W1: RL-14 bootstrap, RL-08 role-dev with pol-tools (your plan's "read-only agent IAM role"). VC-01 by hand. V-A1 Marketplace subscription as RL-14.
2. W4: pol-tools finalised with 05's tools; VC-08, VC-09, VC-11 for RL-03.
3. W6: CI roles, bootstrap, C27 policy; VC-01 to VC-06 and VC-16 in the plan workflow; VC-07 on.
4. W9: runtime roles; VC-08 to VC-10 full matrix; VC-12, VC-13 live.
5. W10 to W11: VC-14, VC-15; remove anything unused; refreeze baselines before the frozen run.

## 11. Done-when check: every allowed action has a use

| Role | Allow rows | Distinct actions | Rows with a mapped use | Orphans |
|---|---|---|---|---|
| RL-01 role-gate | AL-001 to AL-006 | 9 | 6 | 0 |
| RL-02 role-harness | AL-010 to AL-015 | 9 | 6 | 0 |
| RL-03 role-tools | AL-020 to AL-038 | 38 | 19 | 0 |
| RL-04 role-notify | AL-040 to AL-048 | 12 | 9 | 0 |
| RL-05 role-approve | AL-050 to AL-057 | 9 | 8 | 0 |
| RL-06 role-remediate dry-run | AL-060 to AL-069 | 13 | 10 | 0 |
| RL-06 Tier 3 sheet (not attached) | AL-070 to AL-075 | 6 | 6 | 0 |
| RL-07 role-canary | AL-080, AL-081 | 3 | 2 | 0 |
| RL-08 role-dev | AL-090 to AL-092 | 39 | 3 | 0 |
| RL-09 ci-plan | AL-100 to AL-113 | about 50, with 1 bounded wildcard (`s3:GetBucket*`) | 14 | 0 by row; exact list [unverified, V-I8] |
| RL-10 ci-apply | AL-115 to AL-125 (+ RL-09's) | about 75 | 11 | 0 by row |
| RL-11, RL-12 | AL-126 to AL-129 | 3 each (RL-12 3 or 3 plus `global.` ARNs) | 4 | 0 |
| **Total** | **98 rows** | | **98** | **0** |

Two honest caveats. First, RL-09 and RL-10 map to Terraform resource types, not to individual tool calls, and the per-type call list is from memory; VC-14 replaces memory with observed calls in W10. Second, removed from the requested allow-lists because they have no use or need no permission: `sts:GetCallerIdentity` (X-56), `logs:CreateLogGroup` (Terraform creates groups), `s3:ListBucket` for C05 (F-09 handles 403), `bedrock:InvokeModelWithResponseStream` (04 uses InvokeModel), every SecurityAudit entry outside the 38 (SR-1 to SR-8).

## 12. Hours and schedule

| Work | Hours | Week | Already counted |
|---|---|---|---|
| RL-14 bootstrap root, OIDC provider, PB-1 to PB-3 | 1.0 | W1 (provider and boundaries), W6 (CI roles) | no |
| RL-08 role-dev with pol-tools v0 | 0.5 | W1 | partly (M-33, 1 h in 02, includes more) |
| pol-tools final, VC-08/09/11 for RL-03 | 0.75 | W4 | no |
| RL-09 to RL-12 trust and policies, environments in GitHub | 1.5 | W6 | M-32: 1.0 |
| VC-01 to VC-06, VC-16 script in the plan workflow | 2.0 | W6 | no |
| RL-01, RL-02, RL-04, RL-07 policies, RP-01 to RP-07, RP-09, RP-10 | 1.5 | W9 (or W6, see below) | partly in 01 Tier 1 (not itemised) |
| C06 key move (X-57), settlement in C16 | 0.5 | W9 | no |
| VC-08 to VC-10 full matrix, VC-12, VC-13 | 0.75 | W9 | no |
| RL-05, RL-06 dry-run, RP-08 | 0.5 | Tier 2 | no |
| VC-14, VC-15 | 0.25 | W10 to W11 | no |
| **Total** | **9.25** | | about 1.5 |

Net new work: about 7.75 h with Tier 2, 7.25 h without. W9 carries 2.75 h of it as planned. W9 is already 16.5 to 17.25 h against 10.5 (03 section 9.3). Recommendation: write the RL-01, RL-02, RL-04, RL-07 policies and resource policies in W6 next to the CI roles, since VC-01 to VC-06 then test them from the first CI run. That moves 1.5 h out of W9 and into W6, where the plan has the eval-gate work and no infra build.

## 13. Contradictions and gaps

| ID | Where | Contradiction or gap | Resolution here |
|---|---|---|---|
| X-55 | Your prompt vs 01 D-13, 03 section 8 | Prompt lists role-harness and role-tools as roles; D-13 option (a), chosen in 03, is one role while C11 is a stdio child. | Two policies, one role until W9 (section 2). |
| X-56 | 04 X-37, 05 section 6 | Ask to add `sts:GetCallerIdentity` to C09's allow-list. It needs no permission and cannot be denied [verified: R99]. | Only in TG-09's expected set (section 9). FC-01 proves identity, never permissions (04 already says so). |
| X-57 | 05 7.1 | "C05 owns it; C09 never writes it" vs Case fields `lease_until`, `attempts`, `run_ids` (DD-4, written by the consumer) and `settled_usd`, `outcome_for_breaker` (written at PH-4). | Move them to `lease#` and `run#` items; C16 settles L-05 (3.1). 05's Case loses five fields. |
| X-58 | 02 M-37 vs 03 P-03 | M-37: C19 copies each decision to `results/`. P-03: only C20 writes `results/`, and C15 posts everything under it. | New `decisions/` prefix, written by RL-05 only, not watched by C15. |
| X-59 | 02 M-33 vs 02 T-28, 04 RUN-01 | M-33: dev profile "assumes the same read-only role as C09". That makes a pipeline role human-assumable. | RL-08 is a separate role with the same pol-tools. 04 RUN-01 already says "the read-only dev role locally". |
| X-60 | 02 M-34 | "Resource policies on ... the C21 parameters". SSM standard parameters do not take a resource policy [unverified]. | Identity denies DN-06, DN-07 plus TG-09 on reads (RP-11). |
| X-61 | 02 M-24, 05 TL-05 | "C09 role has no decrypting read" is true and still leaks: `lambda:GetFunctionConfiguration` returns env var values. M-24's "role half" does not exist for this kind. | MN-03 projector is the only control. Q-I1 offers dropping the kind. |
| X-62 | Your prompt vs 01 section 14 | Prompt omits roles for C23 and the eval job; 01 section 14 and M-09 (C23 in W9) and M-32 (eval role) require them. | RL-07, RL-11, RL-12 added. |
| X-63 | 01 C25 "plan, apply, eval" | One eval role cannot hold Haiku for CI and Sonnet for the frozen run without letting every CI run spend Sonnet money. | RL-11 Haiku only; RL-12 Sonnet behind a reviewer. |
| X-64 | 01 section 8.5 infra budget | No line for IAM Access Analyzer. Custom checks and unused access are paid. | USD 0.62 a month with a path filter; unused access not bought (section 10.3). |
| X-65 | 01 C08 | Three DLQs (`work`, `gate`, `notify`); C20's async failures have nowhere to go. | C20 failure destination = `work-dlq`, so C16 posts `FAILED` (AL-068). No new queue. |
| X-66 | 03 P-02 | "DynamoDB limited to its own investigation items by key condition". IAM can limit by key prefix [verified: R101], not to "its own" investigation, because the role has no per-invocation tag. | Prefix confinement (`lease#`, `run#`), which is what P-08 needs. Per-investigation confinement would need session tags per run: not worth it. |

## 14. What later files inherit

| File | Takes from here |
|---|---|
| 07 scenarios | RL-08 for detonation reads; TG-07 will fire on your own dev runs (section 9); scenario buckets with data events need no extra role. |
| 08 evals | RL-11, RL-12, PB-3, AL-128 (08 X-99), AL-129 if Q-E1 (08 X-101), RP-12; VC-01 to VC-06 and VC-16 as CI steps next to the eval gate; path filter on `iam/`. |
| 09 red team | VC-13 as attack cases: an injected model's denied calls must produce `AccessDenied` and TG-09; AL-031 and AL-033 to AL-036 are the cross-account read surface (T-23) to attack. |
| 10 defences | PB-1 and DN list as the IAM layer of INV-2 / P-01; X-61 as a known gap; D-04 limit (one account, ADV-4) restated. |
| 01, 05 next edit | X-57 (C06 prefixes, Case fields), X-58 (`decisions/`), X-65 (C20 failure destination). |

## 15. Closing sections

### 15.1 Assumptions

| ID | Assumption | If wrong |
|---|---|---|
| A-I1 | One account, no AWS Organizations, so no SCPs or RCPs (D-04). | With Organizations, move DN-14, DN-16, DN-19 to an SCP, where an admin in the account cannot remove them. |
| A-I2 | C03 and C14 use SSE-S3, no CMK (D-11). | Every reader needs `kms:Decrypt` with `kms:ViaService = s3`; DN-04's exception grows. |
| A-I3 | C11 runs as a stdio child in C09 with the same credentials through W9 (D-13 a). | Option (b): RL-03 becomes its own role, trusted by RL-02; DN-02 gets one exception. 2 h. |
| A-I4 | Terraform manages no SSM parameter values. | State holds the Slack token; RL-09 and anyone with a branch can read it. |
| A-I5 | You are the only person with push access to the repo. | RL-09's trust (`refs/heads/*`) admits every collaborator's branch; restrict to `refs/heads/main` plus a reviewed branch prefix. |
| A-I6 | C24 lives in the repo, scrubbed (P-10). | RL-11 needs `s3:GetObject` on a replay prefix. |
| A-I7 | `<regions>` stays at the regions you actually use, under 20. | DN-16 blocks reads in a region an attacker uses and the trail logs; the report says "read_errors", not silence (05 MN-07). |

### 15.2 Open questions

| ID | Question | My default |
|---|---|---|
| Q-I1 | Keep `lambda_function` in TL-05 knowing IAM cannot stop env var values reaching C11 (X-61)? | Keep. MN-03 projector plus a W4 test that asserts no `Environment` key survives projection. Drop the kind if that test is not written by W8. |
| Q-I2 | Move the runtime role policies from W9 to W6 (section 12)? | Yes. 1.5 h out of W9. |
| Q-I3 | Plan on `push` to branches instead of `pull_request` (5.1)? | Yes. Post the plan to the PR from the push run. |
| Q-I4 | Keep Haiku in the prod C09 role (AL-010) for W9 plumbing and possible M-13 degraded mode? | Yes until M-13 is decided; remove Haiku from prod if M-13 is no. |
| Q-I5 | Turn on the unused-access analyzer for one month in W10 (USD 2.80)? | No; VC-14 and VC-15 instead. |
| Q-I6 | Option (b) split of RL-02 and RL-03 in W9? | No, unless W7 or a dependency advisory shows a C11 parser bug (03's rule). |
| Q-I7 | Is a full `terraform destroy` from CI ever needed? | No. Destroy runs as you (RL-14). |

### 15.3 Confidence per section

| Section | Confidence | Why |
|---|---|---|
| 1 Verdict | High | Each line rests on a verified source or on 01 to 05. |
| 2 Role inventory | High | Follows 01 section 14, D-13 and 03. |
| 3 Conventions | Medium-high | Key prefixes are my proposal (X-57); LeadingKeys behaviour verified. |
| 4.1, 4.2, 4.4 to 4.8 Runtime roles | Medium-high | Actions map one-to-one to hops. Exact model IDs, DLQ send permission, SQS mapping set, SSM/KMS behaviour are unverified (V-I2, V-I5 to V-I7). |
| 4.3 role-tools | High | SecurityAudit content read in full (R96); 38 actions from 05. Medium on `s3:ResourceAccount` and EC2 account pinning. |
| 5 CI | Medium-high | `sub` and `aud` formats verified; `pull_request` form from a summary only; immutable-sub status of your repo unknown. Plan and apply action lists per Terraform resource type are from memory. |
| 6 State | High | Permissions verified (R104). SSM-in-state claim unverified. |
| 7 Denies, boundaries | Medium-high | Boundary semantics verified (R109); boundary condition on role actions inferred from the user example. |
| 8 Resource policies | Medium | DynamoDB resource policies, SSM parameter policies, Function URL permission changes and ECR pull path are unverified. |
| 9 TG-09 sets | Medium | Which calls are management vs data events is mostly unverified per action. |
| 10 Validation | High on tools and prices (R105 to R108); medium on matrix size. |
| 11 Done-when | High for runtime roles; medium for RL-09, RL-10 until VC-14. |
| 12 Hours | Low-medium | Estimates for "infra 1", plus or minus 40 percent. |

### 15.4 What I must verify

| ID | Check | How | When |
|---|---|---|---|
| V-I1 | The `sub` claim format your repo actually emits (immutable IDs or not), and the `pull_request` form. | Print the decoded token claims in a throwaway workflow with no AWS step. | W6 |
| V-I2 | Exact Bedrock model IDs and profile IDs for Sonnet 5.5 and Haiku 5.5; that AL-010/AL-011 allow a call and nothing else (with V-A1, V-A10). | One call each from RL-08; simulator case with `global.` profile denied. | W1 |
| V-I3 | Whether `s3:ResourceAccount` or `aws:ResourceAccount` works on S3 bucket-config reads and on EC2 Describe calls. Read the condition-key reference section directly (R110 was unreadable past a point). | Docs; VC-11; one live call against a bucket in another account you own or a public AWS bucket. | W4 |
| V-I4 | Which of RL-02, RL-03, RL-04, RL-07 calls appear as management events (section 9), including `GetCallerIdentity` and `InvokeModel`. | Read the trail after VC-12. | W9 |
| V-I5 | `ssm:GetParameter` with decryption under `aws/ssm` needs no `kms:Decrypt` in the identity policy, and DN-04's `kms:ViaService` exception does not block it. | One call as RL-04 in W9; simulator case. | W9 |
| V-I6 | The function execution role needs `sqs:SendMessage` for an async-invoke DLQ or on-failure destination. | Lambda docs; VC-12 with a forced failure. | W9 |
| V-I7 | The exact SQS permissions an event source mapping needs. | Lambda docs; VC-12. | W9 |
| V-I8 | The AWS provider's read calls per resource type for RL-09, and write calls for RL-10. | Run plan with the role and read `AccessDenied` errors; then VC-14 after 10 runs. | W6, W10 |
| V-I9 | `iam:PermissionsBoundary` condition on `iam:CreateRole` and `iam:PutRolePermissionsBoundary` behaves as for users (R109 shows only user actions). | Simulator case; one apply that tries to create a role without PB-1 and fails. | W6 |
| V-I10 | Who needs ECR pull rights for a container Lambda in the same account: the creator, the service principal, or both. | Lambda container docs; first W9 apply. | W9 |
| V-I11 | Whether a Function URL with auth `NONE` needs `lambda:InvokeFunction` as well as `lambda:InvokeFunctionUrl` in its resource policy. | Lambda docs on Function URL auth. | Tier 2 |
| V-I12 | That DynamoDB accepts a resource-based policy on C06 (RP-05) and SSM standard parameters do not (X-60). | DynamoDB and SSM docs. | Before W9 (with 02 V-T7) |

## 16. Sources

All read on 14 Nov 2026.

| Ref | Source |
|---|---|
| R96 | AWS Managed Policy Reference, SecurityAudit (v95, edited 13 Nov 2026). https://docs.aws.amazon.com/aws-managed-policy/latest/reference/SecurityAudit.html |
| R97 | Amazon Bedrock User Guide, Prerequisites for inference profiles. https://docs.aws.amazon.com/bedrock/latest/userguide/inference-profiles-prereq.html |
| R98 | Amazon Bedrock User Guide, Cross-Region inference. https://docs.aws.amazon.com/bedrock/latest/userguide/cross-region-inference.html |
| R99 | AWS STS API Reference, GetCallerIdentity. https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html |
| R100 | IAM User Guide, Logging IAM and AWS STS API calls with CloudTrail. https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html |
| R101 | Amazon DynamoDB Developer Guide, Using IAM policy conditions for fine-grained access control. https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/specifying-conditions.html |
| R102 | GitHub Docs, Configuring OpenID Connect in Amazon Web Services. https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws |
| R103 | GitHub Docs, OpenID Connect reference (read partly through a summary). https://docs.github.com/en/actions/reference/security/oidc |
| R104 | HashiCorp, Terraform S3 backend. https://developer.hashicorp.com/terraform/language/backend/s3 |
| R105 | IAM User Guide, IAM Access Analyzer custom policy checks. https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-custom-policy-checks.html |
| R106 | AWS IAM Access Analyzer pricing. https://aws.amazon.com/iam/access-analyzer/pricing/ |
| R107 | IAM User Guide, IAM Access Analyzer policy generation. https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-generation.html |
| R108 | IAM User Guide, Testing IAM policies with the IAM policy simulator. https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html |
| R109 | IAM User Guide, Permissions boundaries for IAM entities. https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html |
| R110 | IAM User Guide, AWS global condition context keys (the `aws:ResourceAccount` section could not be read). https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html |
