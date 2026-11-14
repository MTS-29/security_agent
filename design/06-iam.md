# 06 — Least-Privilege IAM: CloudTrail Triage Agent

Status: v1 draft · Date: 2026-11-14 · Repo path: `/design/06-iam.md`
Builds on: `01-architecture.md` (40,456 B), `02-threat-model.md` (60,743 B), `03-rule-of-two.md` (52,216 B), `04-harness-spec.md` (79,449 B), `05-tools-and-report.md` (85,086 B), all read 2026-11-14, plus the 12-week handoff. Their IDs (`C##`, `H##`, `TB#`, `AI-##`, `T-##`, `M-##`, `RT-##`, `P-#`, `G-#`, `E-##`, `FF-##`, `HD-##`, `BG-##`, `SC-##`, `HK-*`, `OW-##`, `TD-##`, `CP-##`, `X1…X46`, `Q-*`) are used verbatim. I did not edit 01–05.
New IDs defined here: `LP-##` decisions · `IP-##` principals · row IDs `GT/GH/GG/GN/GA/GM/GS/GC/GE/GB/GD-#` (one allowed-action row each) · `PL-#`/`AP-#` CI plan and apply permission classes · `DN-##` explicit denies · `PB-#` permission boundaries · `TR-##` trust policies · `RP-##` resource policies · `SB-#` state-bucket rules · `BL-#` account baseline · `HZ-##` SecurityAudit hazards · `VL-##` validation checks · `X47…X60` conflicts with 01–05 · `Q-I#` open questions.
Tag legend: `[verified: link]` = page or data read this session. `[unverified]` = memory or estimate; check before relying on it.
**No code and no policy JSON in this file** (my reading of "no code unless I ask": action lists, resources and conditions are the deliverable, written as tables). Each row maps one-to-one onto a Terraform statement. Say if you want rendered JSON.

---

## 0. Blunt summary (read this if nothing else)

1. **Do not attach `SecurityAudit` to anything the agent runs as.** I pulled its current document: **1,452 action entries across 212 services, 108 of them wildcards, at policy version v95 dated 2026-11-13** `[verified: https://raw.githubusercontent.com/z0ph/MAMIP/master/policies/SecurityAudit, a third-party mirror that tracks AWS's policy; AWS's own page is not reachable from my environment, so re-pull it with aws iam get-policy-version before you rely on the numbers]`. The agent's read role needs **35 actions, 32 of which are in SecurityAudit (2.2% of its entries)** plus 3 that SecurityAudit does not contain (`s3:GetObject` and two log writes). The other 1,420 entries come out, for reasons in §3. SecurityAudit stays useful as a **diff baseline**: a CI check that fails if the tools role ever contains something outside it plus the 3 named additions.
2. **The design is 8 runtime roles holding 98 role-action pairs, and every pair has a mapped tool or pipeline step.** Mechanical check run this session over all 64 rows: **106 role-action pairs (runtime + CI eval + CI build + dev harness), 0 without a mapped use** (§4, §11 VL-09 turns this into a CI test). The two CI roles whose needs come from Terraform's behaviour, not from a spec (`role-ci-plan`, `role-ci-apply`), are specified as permission *classes*, and I say plainly that their final action lists must be **measured, not guessed** (LP-08, VL-05).
3. **IAM bounds the *kind* of access. The tool server's code bounds the *scope*.** Nothing in IAM can express "only the principals in this Case's evidence graph", "≤60 minutes", or "drop tags and descriptions" (05 TD-03, OW-04, OW-06). A compromised `fn-tools` therefore reads **every user, role, group and policy document in the account, every bucket's configuration, and 90 days of management events** (`cloudtrail:LookupEvents` has no resource-level scoping `[unverified]`; 90-day window `[verified: LookupEvents page cited in 05 §1.4]`). It cannot read secrets, objects, code or environment variables. That is the honest size of the D3 boundary in a one-account sandbox (§4.3).
4. **One conflict changes 05.** `LAMBDA_FUNCTION` in `res_get_resource` needs `lambda:GetFunctionConfiguration` or `lambda:ListFunctions`, and **both return the function's environment variable values**: `Environment.Variables` is in the `GetFunctionConfiguration` response `[verified: https://docs.aws.amazon.com/lambda/latest/api/API_GetFunctionConfiguration.html]`, and the `ListFunctions` response syntax carries an `Environment` object per function `[verified: https://docs.aws.amazon.com/lambda/latest/api/API_ListFunctions.html]`. IAM cannot return "names only". 02 M-06 says to Deny exactly that action; 05 §4.6 needs it. **Recommendation: ship v1 without `LAMBDA_FUNCTION`** (05 already defines the typed refusal, `unsupported_type`, ER-19) (LP-04, X50, Q-I2). Cost: Stratus Lambda-persistence scenarios lose the live-state read; the CloudTrail event card still carries them.
5. **A compromised CI apply job is the most dangerous principal in the system**, because it can mint roles and edit the detection rules. Two structural moves cut it down: **split Terraform into a rarely-applied `bootstrap` root (state bucket, trail, data buckets and their policies, OIDC provider, CI roles, permission boundaries) applied by you, and a `workload` root applied by CI** (LP-06), and **permission boundaries that let CI create runtime roles only with a boundary attached** (LP-07). Cost: two `terraform apply` commands instead of the handoff's one (X56), ≈1.5 h. Benefit: the apply role cannot touch 7 classes of high-value object (§8.3).
6. **Three invariants become IAM facts instead of review items** (§4.2): only `role-harness`, `role-ci-eval` and `role-dev-harness` can call Bedrock (RT-11 said two roles; it is three, X49); only `role-remediate` holds account-state writes (4 actions); among runtime roles only `role-sweeper` can read traces and only `role-notify` and `role-sweeper` can read reports (the harness cannot read its own past runs: FF-03/FF-11 become permission-denied).
7. **IAM cannot cap what a role does with its power.** It cannot stop `iam:UpdateAccessKey` setting `Active` instead of `Inactive`, or `PutBucketPublicAccessBlock` with the flags `false` (no condition key for the request body, X52), and it cannot cap Bedrock spend. Those stay with executor code, the human gate G-2, the runner's hard stop and a budget alarm. Do not claim IAM does them.
8. **Two blind spots found while mapping principals.** (a) 01 §6 Tier 3 excludes "Terraform CI role" from investigation, so a hijacked apply job that runs `StopLogging` or disables the Tier-1 rule is invisible (X53); (b) a failed `AccessDenied` from any runtime role is the best compromise signal the system has, and nothing listens for it. VL-08 adds a no-LLM tripwire for both.
9. **Cost:** ≈22 h of design and wiring across W1–W10 (§12), $0 for the controls I rely on, ≈$0.6/month for CI policy checks. **I recommend against** enabling IAM Access Analyzer's unused-access analyzer: ≈$3.4/month for the 17 principals here, 17% of the $20 cap (`[verified: $0.20 per role/user/month appears as a pricing-page example: https://aws.amazon.com/iam/access-analyzer/pricing/]`, arithmetic mine).
10. **Numbering conflict (yours to settle):** 05 §0 item 10 and X34 say the eval design is file **06**. You named this file `06-iam.md`. I used your name. If evals follow, they are **07**; 01 §12, 02 and 03 still say "file 05" for evals and need one batched edit (X47).

### 0.1 Decisions made

| ID | Decision | Value | Rationale / trade-off |
|---|---|---|---|
| LP-01 | Method | Allow-lists written **from the tool contracts** (05 §4), one row per action, each row mapped to a tool or pipeline step. SecurityAudit is a baseline to subtract from, never attached | §3, §4 |
| LP-02 | Where scope lives | IAM = kind of access (actions, resource ARNs, conditions). `tools_core` = scope (window, evidence graph, projection). Neither is trusted to do the other's job | Point 3 above; OW-03, OW-06 |
| LP-03 | Encryption | **SSE-S3 everywhere, no customer-managed KMS keys** in v1 | A CMK adds `kms:Decrypt` grants to the very roles we are narrowing (`kms:Decrypt` is on 02's deny list for `role-tools`) and ≈$1/month per key `[unverified]` for a threat (bucket read without state read) that a "no secrets in state or env" rule (LP-09) already removes |
| LP-04 | `LAMBDA_FUNCTION` | **Dropped from v1.** Re-add only behind Q-I2's conditions | Env values come with the only APIs that expose the fields |
| LP-05 | Named principals | Exact ARNs from Terraform outputs, never prefixes or name patterns, in every allow-list and deny-list that names an agent role | 02 M-03 applied to IAM; a prefix is attacker-creatable |
| LP-06 | Two Terraform roots | `bootstrap` (human, rare) and `workload` (CI) | §8.3, §9 |
| LP-07 | Boundaries | Three: `pb-agent-llm`, `pb-agent-write`, `pb-agent-det`. CI may create a runtime role only with one attached; CI cannot change or remove them | §6 |
| LP-08 | Plan/apply policies | Start from service-level read wildcards (plan) and name-scoped write classes (apply); **replace with explicit lists generated from CloudTrail after two weeks of real runs** | Terraform's API calls are not knowable from a spec; Access Analyzer policy generation reads up to 90 days of CloudTrail `[verified: https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-generation.html]` |
| LP-09 | Secrets and state | Terraform **never reads or writes a secret value**: Slack token and signing secret are created out of band; Terraform builds their ARNs from names; no secret in Lambda env vars | Keeps the state file and the plan role free of secrets (SB-6); `terraform plan -out` is cleartext `[verified: https://developer.hashicorp.com/terraform/cli/commands/plan]` |
| LP-10 | Cross-service invocation | Resource-based policies on the target (events→Lambda, S3→Lambda, EventBridge→SQS), **no EventBridge execution role** | EventBridge accepts either an execution role or a resource policy for Lambda and SQS targets `[verified: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-use-resource-based.html]`. One fewer principal |
| LP-11 | No SCPs | No Organizations SCPs in the design | SCPs do not affect the management account `[verified: https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html]`, and a single sandbox account is probably its own management account (`[unverified]` for free-plan accounts) |
| LP-12 | Human access | One SSO (or MFA-gated) identity; no long-lived keys that can do anything but `sts:AssumeRole` | §10 |
| LP-13 | Tool server | Separate `fn-tools` Lambda with its own role is **required**, not optional: the stdio variant is costed in §4.5 so you can see what you give up | 03 §9, 01 Q4 |
| LP-14 | Bedrock enablement | One-time, by `human-admin`, in W1; runtime roles never hold `aws-marketplace:*` | BL-4 |
| LP-15 | Spend backstop | Optional AWS Budgets action that attaches a deny-Bedrock policy to `role-ci-eval` | §8.5; not a cap |
| LP-16 | CI triggers | Plan and eval jobs run on `push` to same-repo branches, never on `pull_request`; apply and build run on `main` through GitHub environments | A branch ref cannot be created by someone who cannot push, so the trust policy stays safe if the repo goes public |

---

## 1. What this file binds, and what it assumes about the other files

| Item | Source | Treatment here |
|---|---|---|
| Role names `role-gate`, `role-harness`, `role-tools`, `role-notify`, `role-approve`, `role-remediate`, `role-sweeper`, `role-ci-eval` | 01 C07–C17, 03 RT-04/08/10/11 | Kept verbatim |
| `role-reconcile` | 03 C24 (no role name given) | Named here |
| `role-ci-plan`, `role-ci-apply`, `role-ci-build`, `role-dev-harness`, `role-dev-tools`, `role-stratus`, `role-budget-action` | handoff W1/W6/W10, 03 RT-09/10 | New names (X48, X58) |
| Tool surface | 05 §4: five read tools plus harness-local `submit_report` | Every read action is mapped to one of them (§4.4) |
| Buckets | 01 C02/C13/C14/C21 | `s3-ct-logs`, `s3-reports` (prefixes `reports/`, `alerts/`, new `results/`), `s3-traces` (prefix `traces/`), `s3-tfstate`. 03's RT-04 text lists `traces/` beside `reports/` in one row; I assume two buckets, as 01 has them (X54) |
| Tables | 01 C05/C06, 03 C22, 03 X14 | `ddb-dedup`, `ddb-budget`, `ddb-approvals`, and **`ddb-cases`** (new, X14 left it open; separate table so IAM is resource-level instead of key-condition-level) |
| Region / account | 01 D6 | `us-east-1` (default, unconfirmed); `${ACCT}` stands for the sandbox account ID |
| Model ARNs | 01 §9.5 ("do not hardcode") | Written as "the model ARNs in `models.yaml`"; you fill them (Q-I7) |
| Path convention | new | Runtime roles live under IAM path `/agent/`, CI roles under `/ci/`, boundaries and the deny-all policy under `/boundary/`. Used **only to scope CI's write power** (AP-2), never to identify agent principals (LP-05) |

---

## 2. Principal inventory

Every identity that can act in the account, what it is for, and who can become it.

| ID | Principal | Kind | Used by | Can be assumed by | Holds (summary) |
|---|---|---|---|---|---|
| IP-01 | root user | account | nobody after W1 | — | MFA, no access keys; used for billing and account recovery only (BL-1) |
| IP-02 | `human-admin` | SSO permission set or MFA-gated IAM user (Q-I5) | you, rarely | you | Administrator. Applies `bootstrap`. Enables Bedrock models once (LP-14, §4.1) |
| IP-03 | `human-dev` | same identity, narrower set | you, daily | you | `sts:AssumeRole` into `role-dev-*` and `role-stratus` only, MFA required; console read-only |
| IP-04 | `role-gate` | Lambda exec | `fn-gate` (C07) | `lambda.amazonaws.com` | §4.1 |
| IP-05 | `role-harness` | Lambda exec | `fn-investigate` (C08) | `lambda.amazonaws.com` | §4.1 |
| IP-06 | `role-tools` | Lambda exec | `fn-tools` (C10) | `lambda.amazonaws.com` | §4.1 |
| IP-07 | `role-notify` | Lambda exec | `fn-notify` (C15) | `lambda.amazonaws.com` | §4.1 |
| IP-08 | `role-approve` | Lambda exec | `fn-approve` (C16) | `lambda.amazonaws.com` | §4.1 |
| IP-09 | `role-remediate` | Lambda exec | `fn-remediate` (C17) | `lambda.amazonaws.com` | §4.1 |
| IP-10 | `role-sweeper` | Lambda exec | `fn-sweeper` (C23) | `lambda.amazonaws.com` | §4.1 |
| IP-11 | `role-reconcile` | Lambda exec | `fn-reconcile` (C24) | `lambda.amazonaws.com` | §4.1 |
| IP-12 | `role-ci-plan` | OIDC web identity | GitHub Actions plan jobs | GitHub OIDC, TR-02 | §8 PL-# |
| IP-13 | `role-ci-apply` | OIDC web identity | GitHub Actions apply job | GitHub OIDC, TR-03 | §8 AP-# |
| IP-14 | `role-ci-build` | OIDC web identity | image build and push | GitHub OIDC, TR-04 | ECR push, 6 actions |
| IP-15 | `role-ci-eval` | OIDC web identity | E-CI / E-FREEZE | GitHub OIDC, TR-05 | Bedrock invoke, 1 action |
| IP-16 | `role-dev-harness` | assumed role | W3–W5 dev runs, W4 SDK comparison | `human-dev` + MFA | Bedrock invoke, 1 action (RT-09a, HD-18) |
| IP-17 | `role-dev-tools` | assumed role | W4 live-read mode | `human-dev` + MFA | the same policy document as `role-tools` minus its log rows (33 actions) |
| IP-18 | `role-stratus` | assumed role | W2 detonations | `human-dev` + MFA | Whatever Stratus techniques need (W2 output); **denied** on every agent resource (DN-09) |
| IP-19 | `role-budget-action` | service role (optional) | AWS Budgets action | `budgets.amazonaws.com` `[unverified principal name]` | Attach one named deny policy to `role-ci-eval` (LP-15) |

Service principals that appear only in resource policies (RP-##): `cloudtrail.amazonaws.com`, `events.amazonaws.com`, `s3.amazonaws.com`, `cloudwatch.amazonaws.com`, `lambda.amazonaws.com` (ECR pull `[unverified]`). **Count: 19 principals: 16 roles you create in Terraform, two human permission sets, and root.** No IAM user holds anything but `sts:AssumeRole` (LP-12). No workload has a long-lived access key.

---

## 3. Starting from SecurityAudit: what comes out, and why

### 3.1 The baseline, measured

| Fact | Value | Tag |
|---|---|---|
| Policy, version, date | AWS managed `SecurityAudit`, v95, created 2026-11-13T14:07:08Z | `[verified: MAMIP mirror, see §0 point 1]` |
| Action entries | 1,452 (+1 `apigateway:GET` statement scoped to 40 resource ARNs) | same |
| Wildcard entries | 108 (`iam:Get*`, `iam:List*`, `ec2:Describe*`, `s3:GetBucket*`, `lambda:List*`, `kms:Describe*/Get*/List*`, `ssm:Describe*`, `events:Describe*/List*`, `logs:Describe*`, …) | same |
| Services | 212 | same |
| Largest services by entries | `bedrock` 100, `bedrock-agentcore` 87, `ec2` 72, `sso` 50, `cleanrooms` 41, `s3` 37 | same |
| What it lacks | **No `s3:GetObject`**, no `bedrock:InvokeModel`, no `kms:Decrypt`, no `secretsmanager:GetSecretValue`, no `ssm:GetParameter*` | same |
| What it includes that surprised me | `iam:SimulatePrincipalPolicy` and `iam:SimulateCustomPolicy`, `cloudtrail:LookupEvents`, `lambda:GetFunctionConfiguration`, `lambda:GetFunctionUrlConfig`, `lambda:GetPolicy`, `events:Describe*`/`List*`, `ssm:ListCommands`, `ssm:ListDocuments`, `access-analyzer:GetGeneratedPolicy`, `bedrock:GetModelInvocationLoggingConfiguration`, `sts:GetAccessKeyInfo` | same |

Two consequences. First, SecurityAudit alone **cannot read CloudTrail log files in S3**, so it cannot be the agent's read role as it stands; anyone who "starts from SecurityAudit" has to add `s3:GetObject` and will be tempted to add it bucket-wide. Second, because it is an AWS-maintained document with wildcards, attaching it means **inheriting every future AWS change silently**. v95 means at least 94 revisions so far `[inference from the version label]`; each new `Get*`/`List*`/`Describe*` API in a covered service enters scope the day AWS publishes it. An explicit list does not drift.

### 3.2 What is removed, by reason

Counted over SecurityAudit entries (wildcards count as one).

| ID | Removal | Entries | Why |
|---|---|---|---|
| RM-1 | **Every service with no tool surface:** 207 of 212 services | 1,325 | No tool in 05 §4 calls them. Each is enumeration surface for an injected investigator (T-24, E-06) and for a stolen tools credential. Only `iam`, `s3`, `cloudtrail`, `ec2` and `kms` survive, with 127 entries between them |
| RM-2 | **Wildcards in kept services replaced by explicit names** | `iam:Get*`, `iam:List*`, `s3:GetBucket*`, `ec2:Describe*`, `kms:Describe*/Get*/List*`, `cloudtrail:*` list | 35 actions kept (32 from SecurityAudit), see §4.1 GT-1…14. `iam:Get*` alone includes the credential report, SSH public keys, SAML providers and the single-call "dump all policy documents" action `[unverified: action names from memory]` |
| RM-3 | **All named hazards below** | see §3.3 | — |
| RM-4 | **Added back** (not in SecurityAudit) | 3 | `s3:GetObject` scoped to the CloudTrail prefix of `s3-ct-logs`; `logs:CreateLogStream`, `logs:PutLogEvents` on the function's own pre-created log group |

### 3.3 Named hazards (every one is in SecurityAudit v95 and out of `role-tools`)

| ID | Entry (SecurityAudit v95) | Why it goes | Tag on the "why" |
|---|---|---|---|
| HZ-01 | `lambda:GetFunctionConfiguration` | Response includes `Environment.Variables` (values) | `[verified: GetFunctionConfiguration page]` |
| HZ-02 | `lambda:List*` (covers `ListFunctions`) | `ListFunctions` response syntax includes an `Environment` object with `Variables` | `[verified: ListFunctions page, response syntax]` |
| HZ-03 | `lambda:GetFunctionUrlConfig`, `lambda:GetPolicy` | Reveals `fn-approve`'s public URL and the resource-policy topology: attack surface for T-19/T-31 | `[unverified: response contents]` |
| HZ-04 | `events:Describe*`, `events:List*` | Rule patterns and targets contain **the exact self-exclusion list and the Tier-1 name list** (T-03, M-03). A read-only attacker learns which principals the agent ignores | `[unverified: that DescribeRule returns the pattern is well known, not re-read]` |
| HZ-05 | `iam:SimulatePrincipalPolicy`, `iam:SimulateCustomPolicy` | Lets a holder test what any principal can do without trying it: reconnaissance with no CloudTrail footprint on the target. CI needs it (PL-3), the tools role does not | — |
| HZ-06 | `iam:Get*` and `iam:List*` as wildcards | see RM-2; includes credential report and `GetAccountAuthorizationDetails` | `[unverified: names]` |
| HZ-07 | `s3:GetObjectAcl`, `s3:GetObjectTagging`, `s3:GetBucket*` (covers `GetBucketPolicy`, `GetBucketTagging`) | Tag values and policy documents are attacker-writable free text (T-10, T-11, AI-05). `res_get_resource` returns booleans only (05 §4.6), so it needs `GetBucketPolicyStatus`, not the policy | — |
| HZ-08 | `kms:Get*`, `kms:List*` | `GetKeyPolicy`, `ListGrants` and friends are not in any 05 field; `DescribeKey` and `GetKeyRotationStatus` are | — |
| HZ-09 | `ssm:Describe*`, `ssm:ListCommands`, `ssm:ListDocuments`, … (16 entries) | Parameter names reveal the secret layout (A-08); command listings can carry command parameters `[unverified]` | — |
| HZ-10 | `secretsmanager:DescribeSecret`, `ListSecrets`, `ListSecretVersionIds`, `GetResourcePolicy` | No secrets in this design use it; metadata is still recon | — |
| HZ-11 | `sqs:GetQueueAttributes`, `ListQueues`; `dynamodb:Describe*`, `ListTables`; `sns:*` reads | Topology of the agent's own control plane (E-10) | — |
| HZ-12 | `organizations:Describe*/List*`, `account:*` (7), `sso:*` (50), `identitystore:*` (12) | Org-wide identity recon (FF-08). A one-account sandbox has no use for them | — |
| HZ-13 | `access-analyzer:*` (20, incl. `GetGeneratedPolicy`, `ListFindings`) | Findings describe the account's external exposure; CI needs only `ValidatePolicy` and three `Check*` calls (PL-4) | — |
| HZ-14 | `bedrock:*` reads (100), notably `GetModelInvocationLoggingConfiguration` | Reveals where full prompts would be stored if logging is ever enabled (E-07, RT-12) | — |
| HZ-15 | `ecr:*` reads (21) incl. `BatchCheckLayerAvailability` | Image layers of the harness; not a tool surface | — |
| HZ-16 | `sts:GetAccessKeyInfo` | Maps a key ID to an account ID; no 05 field uses it (the `foreign_account` flag comes from ARNs) | — |

**One tension I resolved the other way.** It is tempting to also Deny `iam:Get*`/`List*` on the agent's own roles, so a compromised tool server cannot read `role-harness`'s policy. I did **not**, because an attacker's action *against* an agent role (`AttachRolePolicy` on `role-gate`) is a Tier-1 event whose target the investigator must be able to inspect with `iam_get_principal`; Tier 3 excludes agent roles as *actors*, not as *targets*. Denying the read would turn tampering with the agent into an `access_denied` tool error. The information gained from reading a role's policy names is small next to that blind spot.

---

## 4. Runtime roles

### 4.0 Conventions

Each row is one Terraform statement. "Mapped use" cites a tool from 05 §4 or a pipeline step (hop `H##`, requirement `RT-##`, decision `HD-##`, failure mode `F-H##`). Resource scoping says "in this account" where AWS offers an account-level ARN and `*` where the action has no resource-level support (`[unverified]` for each `*`; the AWS service-authorization page for CloudTrail did not render for me, so every "no resource-level support" claim is from memory). Region conditions use `aws:RequestedRegion` against `config/regions.yaml` (05 §3.2 `Region`).

### 4.1 Allowed actions per role

#### `role-tools` (IP-06, C10; same document as `role-dev-tools`)

| Row | Action(s) | Resource | Condition | Mapped use | Threat / why |
|---|---|---|---|---|---|
| GT-1 | `iam:GetUser`, `iam:GetRole` | users, roles in this account | - | `iam_get_principal` (kind, created, permissions_boundary, trust) | T-23 (projection drops tags, descriptions) |
| GT-2 | `iam:ListAccessKeys`, `iam:GetAccessKeyLastUsed` | users in this account | - | `iam_get_principal` (`access_keys[]`) | T-07 (state_as_of) |
| GT-3 | `iam:ListAttachedUserPolicies`, `iam:ListUserPolicies`, `iam:ListGroupsForUser`, `iam:ListMFADevices`, `iam:GetLoginProfile` | users in this account | - | `iam_get_principal` (`policies`, `groups`, `mfa_enabled`, `console_access`) | T-23 |
| GT-4 | `iam:ListAttachedRolePolicies`, `iam:ListRolePolicies` | roles in this account | - | `iam_get_principal` (roles) | T-23 |
| GT-5 | `iam:ListAttachedGroupPolicies`, `iam:ListGroupPolicies` | groups in this account | - | `iam_get_principal` (`GROUP_ATTACHED`, `GROUP_INLINE` policy refs) | T-23 |
| GT-6 | `iam:GetPolicy`, `iam:GetPolicyVersion` | customer and AWS managed policies | - | `iam_get_policy` (managed); `iam_get_principal` `admin_equivalent` (X51) | T-11, T-14 |
| GT-7 | `iam:GetUserPolicy`, `iam:GetRolePolicy`, `iam:GetGroupPolicy` | users, roles, groups in this account | - | `iam_get_policy` (inline) | T-11 |
| GT-8 | `cloudtrail:LookupEvents` | `*` (no resource-level support, `[unverified]`) | - | `ct_search_events` fresh tail (subject `k` or IAMUser `p`); `ct_get_events` seed prefetch (HD-04) | F-H07-1, T-16 |
| GT-9 | `s3:ListBucket` | `s3-ct-logs` bucket | `s3:prefix` = `AWSLogs/${ACCT}/CloudTrail/*` | `ct_search_events`, `ct_get_events` (find log objects by region/date) | RT-07, FF-14 |
| GT-10 | `s3:GetObject` | `s3-ct-logs/AWSLogs/${ACCT}/CloudTrail/*` | - | `ct_search_events`, `ct_get_events` (read log objects) | RT-07, FF-14 |
| GT-11 | `s3:GetBucketPublicAccessBlock`, `s3:GetBucketPolicyStatus`, `s3:GetBucketAcl`, `s3:GetBucketVersioning`, `s3:GetEncryptionConfiguration`, `s3:GetBucketLogging`, `s3:GetBucketLocation` | buckets in this account | - | `res_get_resource` `S3_BUCKET` (pab, policy_public, acl_public, versioning, encrypted, access_logging, region) | T-23 (no `GetBucketPolicy`, no tags) |
| GT-12 | `ec2:DescribeSecurityGroupRules` | `*` (Describe has no resource-level support, `[unverified]`) | `aws:RequestedRegion` in `regions.yaml` | `res_get_resource` `SECURITY_GROUP` (ingress, `gN` handles) | T-17 |
| GT-13 | `ec2:DescribeSnapshots`, `ec2:DescribeSnapshotAttribute` | `*` | `aws:RequestedRegion` in `regions.yaml` | `res_get_resource` `EBS_SNAPSHOT` (public, shared_accounts, encrypted) | T-23 |
| GT-14 | `kms:DescribeKey`, `kms:GetKeyRotationStatus` | keys in this account | - | `res_get_resource` `KMS_KEY` (state, key_manager, rotation, deletion_date) | T-23 (no Decrypt, no `GetKeyPolicy`) |
| GT-15 | `logs:CreateLogStream`, `logs:PutLogEvents` | `fn-tools` log group (pre-created) | - | Lambda runtime logging (M-21); no `CreateLogGroup` | T-38 |

**role-tools: 15 rows, 35 distinct actions, 0 unmapped.**

Notes: GT-11 omits `s3:GetBucketPolicy` and `s3:GetBucketTagging` on purpose (HZ-07). GT-8 is the only row whose scope IAM cannot narrow below "whole account, 90 days"; the 60-minute and evidence-graph limits are `tools_core` (LP-02). No `lambda:*` row exists because `LAMBDA_FUNCTION` is dropped (LP-04).

#### `role-harness` (IP-05, C08/C09)

| Row | Action(s) | Resource | Condition | Mapped use | Threat / why |
|---|---|---|---|---|---|
| GH-1 | `bedrock:InvokeModel` | inference-profile ARN(s) and foundation-model ARNs for the two models in `models.yaml` | `bedrock:InferenceProfileArn` on the foundation-model statement | H09: investigate, wrap-up, repair calls; Haiku fallback (F-H09-1, HD-07) | RT-11 |
| GH-2 | `s3:PutObject` | `s3-traces/traces/*` | bucket policy forces `If-None-Match` (create-only) | H10: trace flushes (HD-14, HD-15, TE-*) | T-36, M-17 |
| GH-3 | `s3:PutObject` | `s3-reports/reports/*` | bucket policy forces `If-None-Match` | H10: `Report` (HD-11, 05 §5.3) | T-20, E-09 |
| GH-4 | `sqs:ReceiveMessage`, `sqs:DeleteMessage`, `sqs:GetQueueAttributes` | `sqs-intake` | - | H06: Lambda event source mapping polls with the function role (X49) | T-28 |
| GH-5 | `lambda:InvokeFunctionUrl`, `lambda:InvokeFunction` | `fn-tools` | `lambda:FunctionUrlAuthType` = `AWS_IAM` | H07: `ToolClient` `McpHttp` (04 OW-17, X31) | D3, TB4 |
| GH-6 | `logs:CreateLogStream`, `logs:PutLogEvents` | `fn-investigate` log group (pre-created) | - | Lambda runtime logging; per-step summary line (04 §10.1) | T-38 |

**role-harness: 6 rows, 9 distinct actions, 0 unmapped.**

Notes: `bedrock:InvokeModel` only. 03 RT-11 and 04 X31 write `bedrock:InvokeModel*`; with the harness using `Converse` (HD-01) the streaming variant is unused, so I dropped it. Whether `Converse` is authorised by `bedrock:InvokeModel` is inferred, not stated: the Bedrock policy-examples page says other actions such as `Converse` "are blocked automatically when `InvokeModel` is denied" `[verified: https://docs.aws.amazon.com/bedrock/latest/userguide/security_iam_id-based-policy-examples.html]`, but never says "Converse requires `InvokeModel`". First W3 call settles it; if it fails with `AccessDenied`, add `bedrock:Converse` and nothing else. The cross-region inference-profile pattern needs **both** the profile ARN and the foundation-model ARN in every destination region, with `bedrock:InferenceProfileArn` on the second statement `[verified: https://docs.aws.amazon.com/bedrock/latest/userguide/inference-profiles-prereq.html]`. GH-4 is new relative to 01 §5.2 and 03 P-4 (X49): a Lambda SQS event source mapping polls with the **function's** role, so the harness role needs receive/delete/attributes `[unverified: the Lambda SQS page I read does not list them; AWS's managed policy AWSLambdaSQSQueueExecutionRole is the usual source]`. The optional quarantine extractor (C12) runs in this same role, so it needs no extra row.

#### `role-gate` (IP-04, C07)

| Row | Action(s) | Resource | Condition | Mapped use | Threat / why |
|---|---|---|---|---|---|
| GG-1 | `dynamodb:PutItem`, `dynamodb:UpdateItem` | `ddb-dedup` | - | H05 dedup: `event_key`, `incident_key` conditional put and window extension (01 §7) | T-01 |
| GG-2 | `dynamodb:GetItem`, `dynamodb:UpdateItem` | `ddb-budget` | - | Budget reservation (HD-13, M-05, `run_cap_usd`) | T-27 |
| GG-3 | `dynamodb:PutItem`, `dynamodb:UpdateItem`, `dynamodb:GetItem` | `ddb-cases` (new, X48) | - | Case state: create `IN_PROGRESS`, append seeds (M-04), `SKIPPED_*` | T-01, X14 |
| GG-4 | `sqs:SendMessage` | `sqs-intake` | - | H05 enqueue `Case` | TB3 |
| GG-5 | `s3:PutObject` | `s3-reports/alerts/*` | bucket policy forces `If-None-Match` | RT-02: deterministic alert before the investigation | M-01, X12 |
| GG-6 | `s3:ListBucket`, `s3:GetObject` | `s3-ct-logs`, CloudTrail prefix only | `s3:prefix` = `AWSLogs/${ACCT}/CloudTrail/*` | H04b PATH-REPLAY and Tier-2 recon aggregation (01 §6). Droppable, see Q-I3 | T-02 |
| GG-7 | `logs:CreateLogStream`, `logs:PutLogEvents` | `fn-gate` log group | - | Lambda runtime logging (M-21) | T-38 |

**role-gate: 7 rows, 9 distinct actions, 0 unmapped.**

Notes: no SSM and no secret grants: the self-exclusion list, `rules.yaml` and `known_good.yaml` ship **in the deployment package** (M-03 said "Terraform emits the list into SSM/env"; package or env removes an `ssm:GetParameter` grant and a read path). GG-6 is the one grant that raises `fn-gate` from "lo" to "reads all logs" on 03's B axis; the A axis stays `det` and no string leaves it, so its Rule-of-Two count does not change (03 C07). If you cut H04b and let `fn-reconcile` do all log reading (Q-I3), delete GG-6.

#### `role-notify` (IP-07, C15)

| Row | Action(s) | Resource | Condition | Mapped use | Threat / why |
|---|---|---|---|---|---|
| GN-1 | `s3:GetObject` | `s3-reports/{reports,alerts,results}/*` | - | H11: read object, re-validate (RT-01); also signs the presigned link (RT-03) | E-02, T-22 |
| GN-2 | `dynamodb:PutItem` | `ddb-approvals` | `attribute_not_exists(proposal_id)` is request-side; IAM scopes the table only | RT-05: write the approval record | T-19, T-20 |
| GN-3 | `dynamodb:GetItem`, `dynamodb:UpdateItem` | `ddb-cases` | `dynamodb:Attributes` limited to `notified_at` for UpdateItem | F-H11-1: notified flag (replaces the S3 tag, X55) | T-26 |
| GN-4 | `ssm:GetParameter` | `/agent/slack-bot-token` parameter ARN | - | H12 Slack post (X16, P-5) | T-37 |
| GN-5 | `ses:SendEmail` | the one verified SES identity | `ses:FromAddress` = sender; `ses:Recipients` = owner address | H12 email, `text/plain` (RT-01) | E-03 |
| GN-6 | `logs:CreateLogStream`, `logs:PutLogEvents` | `fn-notify` log group | - | Lambda runtime logging | T-38 |

**role-notify: 6 rows, 8 distinct actions, 0 unmapped.**

Notes: GN-3 replaces 01 F-H11-1's "tag the report `notified=true`" (X55): `s3:PutObjectTagging` on a bucket whose writes equal Slack authority (RT-04, E-09) is the wrong kind of write. Whether `ssm:GetParameter` on a `SecureString` that uses the default `alias/aws/ssm` key also needs an explicit `kms:Decrypt` is **not confirmed**: the SSM KMS page returned no body text to me. Test it in W9 before adding a KMS grant (LP-03); the policy simulator cannot answer it because it does not evaluate key policies for you `[unverified]`. SES: the two condition keys exist `[verified: https://docs.aws.amazon.com/ses/latest/dg/control-user-access.html]` and a sandbox account can only send to verified addresses `[verified: https://docs.aws.amazon.com/ses/latest/dg/request-production-access.html]`, which is what you want here.

#### `role-approve` (IP-08, C16)

| Row | Action(s) | Resource | Condition | Mapped use | Threat / why |
|---|---|---|---|---|---|
| GA-1 | `ssm:GetParameter` | `/agent/slack-signing-secret` parameter ARN | - | RT-05: Slack signature check (HMAC over `v0:timestamp:body`) | T-19, T-37 |
| GA-2 | `dynamodb:GetItem`, `dynamodb:UpdateItem` | `ddb-approvals` | `dynamodb:Attributes` limited to `status`, `approver_id`, `approved_at` | H13: atomic `pending` to `approved` (G-2) | T-18, T-19 |
| GA-3 | `lambda:InvokeFunction` | `fn-remediate` | - | H14: async invoke with `proposal_id` | TB10 |
| GA-4 | `logs:CreateLogStream`, `logs:PutLogEvents` | `fn-approve` log group | - | Lambda runtime logging | T-38 |

**role-approve: 4 rows, 6 distinct actions, 0 unmapped.**

Notes: `fn-approve` sits behind a **public** Function URL (Slack cannot sign SigV4). That means RP-06's resource policy grants `lambda:InvokeFunctionUrl` and `lambda:InvokeFunction` to everyone with `lambda:FunctionUrlAuthType` = `NONE` `[verified: https://docs.aws.amazon.com/lambda/latest/dg/urls-auth.html]`. IAM is therefore not the control for who can *reach* this function; the signature check (RT-05) and reserved concurrency 2 (M-20) are. What IAM does here is limit **what a successful forgery can do**: set one approval record's status and invoke one function.

#### `role-remediate` (IP-09, C17)

| Row | Action(s) | Resource | Condition | Mapped use | Threat / why |
|---|---|---|---|---|---|
| GM-1 | `dynamodb:GetItem`, `dynamodb:UpdateItem` | `ddb-approvals` | `dynamodb:Attributes` limited to `status`, `executed_at`, `result_code` | RT-06: load record, consume token once (X52 widens 03 C22 "read") | T-20, T-21 |
| GM-2 | `cloudtrail:LookupEvents` | `*` | - | RT-06: recompute target from `evidence_ids` | X11, T-17 |
| GM-3 | `s3:ListBucket`, `s3:GetObject` | `s3-ct-logs`, CloudTrail prefix only | `s3:prefix` = `AWSLogs/${ACCT}/CloudTrail/*` | RT-06: same re-derivation from log files | X11 |
| GM-4 | `iam:GetUser`, `iam:ListAccessKeys`, `iam:ListAttachedUserPolicies` | users in this account | - | RT-06 dry-run and idempotency for `iam.access_key.deactivate`, `iam.user.attach_deny_all` | T-21 |
| GM-5 | `s3:GetBucketPublicAccessBlock` | buckets in this account | - | RT-06 dry-run for `s3.bucket.block_public_access` | T-21 |
| GM-6 | `ec2:DescribeSecurityGroupRules` | `*` | `aws:RequestedRegion` in `regions.yaml` | RT-06 dry-run for `ec2.sg.revoke_ingress` | T-21 |
| GM-7 | `iam:UpdateAccessKey` | users in this account | none usable (no key for the new status, see X52) | H15 `iam.access_key.deactivate` | T-21, M-08 |
| GM-8 | `iam:AttachUserPolicy` | users in this account | `iam:PolicyARN` = the one pre-made deny-all policy | H15 `iam.user.attach_deny_all` | T-21, M-08 |
| GM-9 | `s3:PutBucketPublicAccessBlock` | buckets in this account | none usable (cannot force the four flags to `true`, X52) | H15 `s3.bucket.block_public_access` | T-21, M-08 |
| GM-10 | `ec2:RevokeSecurityGroupIngress` | security groups in this account | `aws:RequestedRegion` in `regions.yaml` | H15 `ec2.sg.revoke_ingress` | T-21, M-08 |
| GM-11 | `s3:PutObject` | `s3-reports/results/*` | bucket policy forces `If-None-Match` | F-H15-1: typed result record, rendered by `fn-notify` (X55) | P-5 |
| GM-12 | `logs:CreateLogStream`, `logs:PutLogEvents` | `fn-remediate` log group | - | Lambda runtime logging | T-38 |

**role-remediate: 12 rows, 17 distinct actions, 0 unmapped.**

Notes: this is the only runtime role with account-state writes. **IAM cannot constrain the request body** (X52): there is no condition key for "new status = Inactive" on `UpdateAccessKey` or "all four flags true" on `PutBucketPublicAccessBlock` `[unverified: absent from my memory of the condition-key lists; the service-authorization pages did not render]`. A compromised executor could re-enable a key or open a bucket. The compensating controls are not IAM: the executor takes only `proposal_id` (RT-06), has no model client (P-7), and is invoked only by `role-approve`. GM-8 is the one write with a usable condition: `iam:PolicyARN` limits attachment to the single deny-all policy `[unverified: key name from memory]`. 02 T-21's "explicit Deny on every `role-*`" is **vacuous** for these four actions, since none of them acts on a role; the denies that matter are in DN-06. GM-1 widens 03 C22's "read: `role-remediate`" to read plus a conditional status update, because idempotency per `proposal_id` (01 F-H15-1) needs somewhere to record "executed"; consuming the token in the approval table is the cheapest place.

#### `role-sweeper` (IP-10, C23)

| Row | Action(s) | Resource | Condition | Mapped use | Threat / why |
|---|---|---|---|---|---|
| GS-1 | `dynamodb:GetItem`, `dynamodb:Query`, `dynamodb:UpdateItem` | `ddb-cases` and its status index | - | F-H10-1: find `IN_PROGRESS` older than 12 min, mark settled | T-08, X14 |
| GS-2 | `dynamodb:UpdateItem` | `ddb-budget` | - | HD-13 settlement (X23) | T-27 |
| GS-3 | `s3:ListBucket`, `s3:GetObject` | `s3-traces/traces/*` | `s3:prefix` = `traces/*` | Settle spend of runs with no report from the last `budget` trace line (numbers only, RT-08) | T-27 |
| GS-4 | `s3:GetObject` | `s3-reports/reports/*` | - | Settle spend from `meta.cost_usd` (X23) | T-27 |
| GS-5 | `s3:PutObject` | `s3-reports/reports/*` | bucket policy forces `If-None-Match`, so a real report is never overwritten | RT-08 synthetic `FAILED_CLOSED` report | T-08 |
| GS-6 | `lambda:InvokeFunction` | `fn-notify` | - | F-H11-1 re-notify | T-26 |
| GS-7 | `logs:CreateLogStream`, `logs:PutLogEvents` | `fn-sweeper` log group | - | Lambda runtime logging | T-38 |

**role-sweeper: 7 rows, 9 distinct actions, 0 unmapped.**

Notes: `role-sweeper` reads traces, which hold raw tool output (A-09). RT-08's contract (parse numbers, copy no strings) is what makes that safe, not IAM. GS-5 writes under `reports/` and so holds Slack authority (RT-04); `If-None-Match` means it can never overwrite a harness report.

#### `role-reconcile` (IP-11, C24)

| Row | Action(s) | Resource | Condition | Mapped use | Threat / why |
|---|---|---|---|---|---|
| GC-1 | `s3:ListBucket`, `s3:GetObject` | `s3-ct-logs`, CloudTrail prefix only | `s3:prefix` = `AWSLogs/${ACCT}/CloudTrail/*` | F-H03-2: nightly scan of the last 24 h | T-02, T-06 |
| GC-2 | `lambda:InvokeFunction` | `fn-gate` | - | 03 C24: replayed events enter through the gate | M-04 |
| GC-3 | `logs:CreateLogStream`, `logs:PutLogEvents` | `fn-reconcile` log group | - | Lambda runtime logging | T-38 |

**role-reconcile: 3 rows, 5 distinct actions, 0 unmapped.**

#### CI and dev roles with explicit lists

| Row | Action(s) | Resource | Condition | Mapped use | Threat / why |
|---|---|---|---|---|---|
| GE-1 | `bedrock:InvokeModel` | same model ARNs as `role-harness` | `bedrock:InferenceProfileArn` | E-CI, E-FREEZE agent and judge calls (01 §9.3); RT-10 | T-35 |

**role-ci-eval: 1 rows, 1 distinct actions, 0 unmapped.**

| Row | Action(s) | Resource | Condition | Mapped use | Threat / why |
|---|---|---|---|---|---|
| GB-1 | `ecr:GetAuthorizationToken` | `*` (no resource-level support, `[unverified]`) | - | Build and push the `fn-investigate` image (C08) | T-34 |
| GB-2 | `ecr:BatchCheckLayerAvailability`, `ecr:InitiateLayerUpload`, `ecr:UploadLayerPart`, `ecr:CompleteLayerUpload`, `ecr:PutImage` | `ecr-harness` repository | - | Same | T-34 |

**role-ci-build: 2 rows, 6 distinct actions, 0 unmapped.**

| Row | Action(s) | Resource | Condition | Mapped use | Threat / why |
|---|---|---|---|---|---|
| GD-1 | `bedrock:InvokeModel` | same model ARNs as `role-harness` | `bedrock:InferenceProfileArn` | W3 dev runs and E-DEV (HD-18, RT-09a) | S-DEV |

**role-dev-harness: 1 rows, 1 distinct actions, 0 unmapped.**

`role-ci-build`: `ecr:GetAuthorizationToken` is account-wide by nature `[unverified]`; the other five are scoped to the one repository. Pulling the image at function create/update is the **apply** role's and Lambda's concern (AP-10), not the build role's. `role-dev-tools` carries `GT-1…GT-14` only (33 actions); it does not need log rows because a laptop process writes to stdout.

### 4.2 Invariants that fall out (and that VL-02 and VL-09 test)

| ID | Invariant | Where it comes from | Rule it makes structural |
|---|---|---|---|
| I-1 | `bedrock:InvokeModel` appears in exactly **three** role policies: `role-harness`, `role-ci-eval`, `role-dev-harness`; and in **no** boundary except `pb-agent-llm` | GH-1, GE-1, GD-1; PB-1 | RT-11, P-7 (X49 corrects "two") |
| I-2 | Account-state writes (`iam:UpdateAccessKey`, `iam:AttachUserPolicy`, `s3:PutBucketPublicAccessBlock`, `ec2:RevokeSecurityGroupIngress`) appear only in `role-remediate` and `pb-agent-write` | GM-7…GM-10; PB-2 | P-6, D4 |
| I-3 | Secret reads: `ssm:GetParameter` appears in exactly two roles, each on one parameter; SES send only in `role-notify` | GN-4, GN-5, GA-1 | P-5 |
| I-4 | `s3-ct-logs` is read only by `role-tools`, `role-gate` (if GG-6 kept), `role-reconcile`, `role-remediate`; `s3-traces` only by `role-sweeper`; `s3-reports` only by `role-notify` and `role-sweeper` | GT-9/10, GG-6, GC-1, GM-3, GS-3/4, GN-1 | RT-04, FF-03, FF-11, T-36 |
| I-5 | No runtime role holds `iam:PassRole`, `sts:*`, `kms:*`, `secretsmanager:*`, `ecr:*`, `organizations:*`, or any `Delete*` on the three data buckets | absence; DN-05 | M-14, T-33 |
| I-6 | Every `s3:PutObject` into `s3-reports` or `s3-traces` must carry `If-None-Match` (create-only), enforced in the **bucket** policy, not in role code | RP-02, RP-03 | T-20, T-36, M-17 |

### 4.3 Blast radius (what a stolen credential for each role buys)

Worst case in one line, assuming the attacker holds the role's credentials for its full session (Lambda role credentials are short-lived, so persistence needs a re-invocation path).

| Role | A holder can… | Cannot… | Not stopped by IAM |
|---|---|---|---|
| `role-tools` | Read every user, role, group and policy document; all bucket configs; SG rules; key states; **all CloudTrail log objects** (account-wide, 90+ days) | Read S3 objects elsewhere, secrets, Lambda code or env, tags, descriptions; write anything | The 60-minute window, the evidence graph, field projection (LP-02) |
| `role-harness` | Invoke the two named models; write create-only objects under `traces/` and `reports/`; invoke `fn-tools` | Read anything it wrote, call other functions, touch DynamoDB, SQS send, SSM | Token spend (no IAM cap); a forged report is a Slack message (RT-04, E-09), bounded by the typed channel (≈30.7 bits, 05 §9.2) |
| `role-gate` | Create cases, reserve budget, enqueue, write alerts, read logs (GG-6) | Call a model, read reports or traces | Flooding `ddb-budget` (T-27) |
| `role-notify` | Read all reports and alerts; post to Slack; send email from one address to one address; create approval records | Update an approval's status, execute anything | Posting arbitrary text if the renderer (RT-01) is wrong |
| `role-approve` | Set one approval record's status; invoke `fn-remediate` | Read the Slack bot token, any report, any log | Approving a record it should not (signature check is code) |
| `role-remediate` | Do the 4 writes on any user, bucket or SG in the account (except DN-06's protected set) | Touch roles, trails, the data buckets, `role-*` | Setting `Active`, setting flags `false` (X52) |
| `role-sweeper` | Read traces and reports; write synthetic reports; settle budgets; re-invoke `fn-notify` | Read logs, call a model | A bad synthetic report posts to Slack |
| `role-reconcile` | Read logs; invoke `fn-gate` | Anything else | Re-flooding the gate (dedup absorbs it) |

### 4.4 Tool-to-action coverage (the completeness check, from the tool side)

| Tool (05 §4) | AWS actions it needs (rows) | Count | Notes |
|---|---|---|---|
| `ct_search_events` | `cloudtrail:LookupEvents` (GT-8), `s3:ListBucket` (GT-9), `s3:GetObject` (GT-10) | 3 | Resource and IP pivots have no `LookupEvents` path, S3 only (05 §4.2) |
| `ct_get_events` | same 3 | 3 | Seed prefetch (HD-04) uses `EventId` lookups |
| `iam_get_principal` | GT-1…GT-5 (13 actions) + GT-6/GT-7 (5) | 18 | The 5 policy reads are only for `admin_equivalent` per `PolicyRef` (X51) |
| `iam_get_policy` | GT-6, GT-7 | 5 | |
| `res_get_resource` | GT-11 (7), GT-12 (1), GT-13 (2), GT-14 (2) | 12 | `LAMBDA_FUNCTION` dropped (LP-04) |
| `submit_report` | none: harness-local. The write that publishes its output is GH-3 | 0 | |

Union of distinct actions in `role-tools`: 33 read actions + 2 log writes = 35 = §4.1 count. **No action in `role-tools` lacks a tool.** The log rows map to Lambda runtime logging, the only non-tool use, and are the same two actions every runtime role carries.

### 4.5 Variant: tool server as stdio in production (01 Q4)

I assumed a separate Lambda (LP-13). If you choose stdio-in-production, the cost is this:

| | Separate `fn-tools` (default) | stdio in `fn-investigate` |
|---|---|---|
| Execution roles for the pair | 2 (`role-harness` 9 actions, `role-tools` 35) | 1 (`role-harness` ≈ 9 + 33 read actions = **42**; the 2 log rows merge) |
| IAM boundary at TB4 | Yes | **No.** The process that reads attacker text and calls Bedrock also holds account-wide read |
| 03 Rule-of-Two row C08 | A + mediated C, B via the tool | A + B direct + mediated C: 3 of 3 with no IAM edge (03 §9: "Don't") |
| Extra hop latency | ≈0.3–0.7 s/run `[01 §2, unverified]` | 0 |
| Invariants I-1…I-4 | hold | I-4 breaks (the harness role would read `s3-ct-logs`) |

0.5 s per run is cheap against that. Not recommended.

### 4.6 Dev twins (RT-09, HD-18)

`role-dev-harness` (GD-1) and `role-dev-tools` (GT-1…14) exist so the laptop never runs as `human-admin`. They are **assumed roles with MFA** (TR-06), not static profiles: HD-18 and 03 RT-09a say "Bedrock-invoke-only profile", which in practice means long-lived keys on a laptop unless it is defined this way (X58). Twins share the production policy documents through the same Terraform module, so VL-03 on the twin tests the production document. `role-dev-tools` is used only in W4's live-read mode and only against the sandbox.

---

## 5. Explicit denies

Allow-lists already imply "everything else is denied". Explicit denies exist for the cases where an **explicit Deny beats any later Allow** `[verified: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html]`: a future edit, a boundary mistake, or a hijacked apply job adding a wide Allow must still fail on the invariants. 12 denies.

| ID | Applies to | Denies | Scope | Why / threat |
|---|---|---|---|---|
| DN-01 | `role-tools`, `role-dev-tools` | `s3:GetObject*`, `s3:GetObjectVersion` | everything **except** `s3-ct-logs/AWSLogs/${ACCT}/CloudTrail/*` (NotResource) | FF-14: no data-plane reads, ever; breaks if someone widens GT-10 |
| DN-02 | same | `lambda:*`, `ssm:*`, `secretsmanager:*`, `kms:Decrypt`, `kms:GenerateDataKey*`, `ec2:GetPasswordData`, `ec2:DescribeInstanceAttribute`, `dynamodb:*`, `sqs:*`, `events:*`, `sns:*` | `*` | T-23, HZ-01…HZ-04, HZ-09…HZ-11. **If Q-I2 re-adds `LAMBDA_FUNCTION`, this row's `lambda:*` is the line you edit, deliberately** |
| DN-03 | same | `iam:PassRole`, `iam:Simulate*`, `iam:GenerateCredentialReport`, `iam:GetCredentialReport`, `sts:AssumeRole*` | `*` | Pivot and recon (HZ-05, HZ-06) |
| DN-04 | `role-harness` | `s3:Get*`, `s3:List*` | `s3-reports`, `s3-traces`, `s3-ct-logs` | I-4: the harness can never read its own past runs, so cross-run memory (FF-03) and report reading are permission errors |
| DN-05 | all 8 runtime roles (also in the boundaries); for `role-remediate` the iam/s3/ec2 write lines exclude its four allowed writes | `iam:*` writes, `sts:AssumeRole*`, `organizations:*`, `account:*`, `kms:*`, `cloudtrail:Stop*/Delete*/Update*/Put*`, `s3:Delete*` on the 3 data buckets, `s3:PutBucketPolicy`, `s3:PutBucketAcl`, `s3:PutObjectAcl`, `ecr:*` | `*` | I-5, T-33. `role-remediate`'s four writes are not in this list |
| DN-06 | `role-remediate` | `iam:UpdateAccessKey`, `iam:AttachUserPolicy` on the **exact** ARNs of `human-admin`'s user (if an IAM user), break-glass users, the user that owns Terraform if any; `s3:PutBucketPublicAccessBlock` on the **exact** ARNs of `s3-ct-logs`, `s3-reports`, `s3-traces`, `s3-tfstate` | exact ARNs from Terraform outputs (LP-05) | T-17, T-21: a steered proposal cannot lock you out or open the evidence stores |
| DN-07 | `role-ci-apply` | see §8.3 (protected set): IAM writes outside `/agent/`, `iam:*PermissionsBoundary*` on any role, any change to boundary policies, to OIDC providers; `s3:Put*`/`Delete*` on bootstrap buckets; `cloudtrail:StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`, `PutInsightSelectors`; `s3:DeleteObject`, `s3:DeleteObjectVersion` on state objects (except `.tflock`); `dynamodb:GetItem/Query/Scan/BatchGetItem` on every table | per class | LP-06; apply cannot read approval records or erase state history |
| DN-08 | `role-ci-plan` | `ssm:*`, `secretsmanager:*`, `kms:Decrypt`, `kms:GenerateDataKey*`, `s3:GetObject*` on everything except the `workload/` state key, `sts:AssumeRole*` | `*` | LP-09: even if a secret reached an AWS resource, the plan role cannot read it |
| DN-09 | `role-stratus` | every write and read on the exact ARNs of the 8 runtime roles, 4 CI roles, 3 boundaries, the trail, the 4 buckets, all `fn-*`, `sqs-*`, `ddb-*`, `eb-*` | exact ARNs | Stratus detonations must not damage the agent; the agent must still *see* them (they are events, not edits) |
| DN-10 | `s3-ct-logs`, `s3-reports`, `s3-traces`, `s3-tfstate` (bucket policies) | any request with `aws:SecureTransport` = false; delete actions from anyone but `human-admin`; any `PutObject` without `s3:if-none-match` (reports, traces) | bucket | RP-01…RP-04 |
| DN-11 | `sqs-intake` (queue policy) | `sqs:SendMessage` unless `aws:PrincipalArn` is `role-gate`; `sqs:PurgeQueue`, `DeleteQueue` for all | queue | T-06: nobody injects Cases except the gate |
| DN-12 | `fn-remediate` (resource policy) | `lambda:InvokeFunction` unless `aws:PrincipalArn` is `role-approve` | function | G-2: the only path to a write is an approval |

---

## 6. Permission boundaries

### 6.1 What a boundary does and does not do (verified)

A boundary grants nothing; effective permission is the **intersection** of identity policy and boundary, and an explicit deny in either wins `[verified: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html]`. They apply to roles and users `[verified: same page]`. Two edges matter here. A resource-based policy that grants to a **role ARN** is limited by the role's boundary; one that grants to the **role session ARN** is not `[verified: same page]`. Our bucket and queue policies use `aws:PrincipalArn` conditions and name role ARNs, so they stay inside the boundary. And a boundary does **not** shrink a resource-based policy's grant to an IAM *user* ARN; there are no users of that kind here.

### 6.2 What they are for here

They are not protecting a role from itself. They protect against **a hijacked deployer**: `role-ci-apply` can create roles (AP-2), and without a boundary requirement it could create one with any power. With the requirement, any role CI creates is capped at one of three allow-lists, and CI cannot edit the caps because they live in `bootstrap`.

| ID | Boundary | Attached to | Allow-list (a boundary is an allow-list intersected with the identity policy) | Explicit deny inside | Size |
|---|---|---|---|---|---|
| PB-1 | `pb-agent-llm` | `role-harness` | The 9 actions of §4.1 `role-harness`, resource-scoped | DN-05, `dynamodb:*`, `ssm:*`, `sqs:SendMessage`, `s3:Get*` | 9 actions |
| PB-2 | `pb-agent-write` | `role-remediate` | The 17 actions of §4.1 `role-remediate` | DN-05 minus its own 4 writes; `bedrock:*` | 17 actions |
| PB-3 | `pb-agent-det` | `role-tools`, `role-gate`, `role-notify`, `role-approve`, `role-sweeper`, `role-reconcile` | **Union of the six roles: 44 distinct actions**, resource-scoped | **`bedrock:*`**, every account-state write, DN-05 | 44 actions |

What this buys, stated as the property: **a hijacked apply job cannot give any role outside `role-harness`, `role-ci-eval` or `role-dev-harness` the ability to call a model, and cannot give any role outside `role-remediate` the ability to write account state.** I-1 and I-2 become properties of the boundaries, not conventions.

Trade-offs, with numbers:

| Choice | Option A | Option B | Numbers | Recommendation |
|---|---|---|---|---|
| Boundary count | 3 (this file) | 1 shared | 3: ≈1.5 h, keeps I-1 and I-2 structural. 1: ≈0.5 h, loses both (the union includes Bedrock and the four writes) | 3. This is the cut to make **third** if W9 slips (§12) |
| Boundaries on the CI roles | none | `pb-ci-apply` on `role-ci-apply` | CI roles live in `bootstrap` and `role-ci-apply` is denied any write on `/ci/*` (DN-07), so a boundary would copy the same list with no extra protection | None for now. Revisit if apply ever gains IAM write on `/ci/` |
| Weakness | The shared `pb-agent-det` cannot stop an apply job moving, say, `role-gate`'s power up to `role-tools`'s | Per-role boundaries (6 more) | ≈3 h extra for no new invariant (neither is a Rule-of-Two property) | Accept; VL-02/VL-09 catch it in plan |

---

## 7. Trust policies and resource policies

### 7.1 Trust policies (who may assume what)

| ID | Role | Principal | Conditions | Notes |
|---|---|---|---|---|
| TR-01 | the 8 runtime roles | `lambda.amazonaws.com` | none | No other principal appears. A runtime role can never be assumed by a human or CI |
| TR-02 | `role-ci-plan` | GitHub OIDC provider | `aud` = `sts.amazonaws.com`; `sub` StringLike `repo:<repo>:ref:refs/heads/*` | **Jobs must be triggered by `push` on same-repo branches, not `pull_request`** (LP-16): a branch ref cannot be minted by someone who cannot push |
| TR-03 | `role-ci-apply` | GitHub OIDC provider | `aud` as above; `sub` StringEquals `repo:<repo>:environment:apply` | Requires the GitHub environment `apply` with deployment branches limited to `main` and a required reviewer. **AWS cannot check the branch**: only `iss`, `aud` and `sub` are usable as AWS condition keys; custom claims are "unavailable in AWS" `[verified: https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws]`. The environment rule on the GitHub side is the control |
| TR-04 | `role-ci-build` | GitHub OIDC | `sub` StringEquals `repo:<repo>:environment:build` (deployment branches: `main` only) | Separate job and token from apply so `docker build` never runs under apply credentials |
| TR-05 | `role-ci-eval` | GitHub OIDC | `sub` StringLike `repo:<repo>:ref:refs/heads/*` | Same trigger rule as TR-02. Fork PRs get the zero-cost deterministic tests only, no cloud role (RT-10) |
| TR-06 | `role-dev-harness`, `role-dev-tools`, `role-stratus` | `human-dev` only | `aws:MultiFactorAuthPresent` true; max session 1 h | Role chaining caps at 1 h `[unverified]`; whether Identity Center sessions satisfy the MFA key is `[unverified]` (Q-I5) |
| TR-07 | `role-budget-action` | `budgets.amazonaws.com` | none | Optional (LP-15) |

**GitHub subject format: check it before you write TR-02…TR-05.** GitHub documents the formats `repo:ORG/REPO:ref:refs/heads/BRANCH`, `repo:ORG/REPO:environment:NAME` and `repo:ORG/REPO:pull_request`, and says that **repositories created after 15 July 2026 use an immutable format** `repo:OWNER@OWNER-ID/REPO@REPO-ID:…` `[verified: https://docs.github.com/en/actions/reference/security/oidc]`. `MTS-29/security_agent` was created 2026-11-13 and is private, so it is probably on the immutable format; your owner ID is 76203209 (from this project's context) but the repo ID is not known to me. The immutable form is *better* (a renamed or re-created repo cannot inherit trust), so use it, and **print the real `sub` from a throwaway workflow before writing any trust policy**. Also: a job that references an environment gets the environment form of `sub` instead of the ref form `[verified: same page]`, so TR-03/TR-04 and TR-02/TR-05 cannot be mixed up in one job. GitHub says you "must define at least one condition" `[verified: same page]`; every row above has two.

### 7.2 Resource policies

| ID | Resource | Statement | Why |
|---|---|---|---|
| RP-01 | `s3-ct-logs` | Allow `cloudtrail.amazonaws.com` to `s3:GetBucketAcl` and `s3:PutObject` (condition `aws:SourceArn` = the trail ARN) `[unverified: standard CloudTrail bucket policy, not re-read]`; **Deny** `s3:GetObject*` and `s3:ListBucket` unless `aws:PrincipalArn` is one of `role-tools`, `role-gate`, `role-reconcile`, `role-remediate`, `role-dev-tools`, `human-admin`; Deny `s3:Delete*`, `s3:PutBucketPolicy` except `human-admin`; Deny non-TLS | TB1, I-4. Uses `aws:PrincipalArn` as 03 does `[verified in 03: condition-keys page]` |
| RP-02 | `s3-reports` | Writers (Allow + required `s3:if-none-match`): `role-harness` on `reports/*`, `role-gate` on `alerts/*`, `role-sweeper` on `reports/*`, `role-remediate` on `results/*`. Readers: `role-notify` (all three prefixes), `role-sweeper` (`reports/*`), `human-admin`. Deny everyone else; Deny all deletes; versioning on | RT-04, E-09. **A write here is a Slack post.** Bucket policies can enforce conditional writes with the `s3:if-none-match` key, e.g. "only allow uploads that include the `if-none-match` header" `[verified: https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes-enforce.html]`. Multipart uploads need a separate exemption via `s3:ObjectCreationOperation` `[verified: same page]`; reports are small single `PutObject`s, so **deny multipart** (exact condition value: test) |
| RP-03 | `s3-traces` | Writer: `role-harness` on `traces/*` with required `s3:if-none-match`. Reader: `role-sweeper`, `human-admin`. Deny the rest, deny deletes, versioning on | T-36, M-17. `If-None-Match` needs only `s3:PutObject` (`[verified: https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html]`), which is why the harness role stays PutObject-only |
| RP-04 | `s3-tfstate` | See §9 | |
| RP-05 | `fn-tools` Function URL (`AWS_IAM`) | Resource policy allows `lambda:InvokeFunctionUrl` **and** `lambda:InvokeFunction` to `role-harness` only | Both are needed for URL invocation `[verified: urls-auth page, also 04 X31]`; M-20 |
| RP-06 | `fn-approve` Function URL (`NONE`) | Public: both actions to `*` with `lambda:FunctionUrlAuthType` = `NONE` | Required by Slack. Compensate in code: signature first, 5-minute timestamp window, reserved concurrency 2 (M-20, T-19, T-31) |
| RP-07 | `fn-remediate` | Invoke only by `role-approve` (DN-12). No URL | G-2 |
| RP-08 | `fn-notify` | `s3.amazonaws.com` for `s3-reports` (conditions `aws:SourceArn` = bucket, `aws:SourceAccount`); `role-sweeper` by identity policy | H11, F-H11-1 |
| RP-09 | `fn-gate` | `events.amazonaws.com` (condition `AWS:SourceArn` = the trigger rule) `[verified: eb-use-resource-based page]`; `s3.amazonaws.com` for `s3-ct-logs` (H04b); `role-reconcile` by identity | H03/H04, H04b, C24 |
| RP-10 | `sqs-intake` and the rule DLQ | `sqs-intake`: DN-11. DLQ: `sqs:SendMessage` for `events.amazonaws.com` with `aws:SourceArn` = the rule `[verified: eb-use-resource-based page, SQS targets]` | F-H04-1 |
| RP-11 | `ecr-harness` (new, X48) | Push: `role-ci-build`. Pull: Lambda service principal, per AWS's ECR-for-Lambda rule `[unverified: page not read]` | C08 container image; **01 has no ECR component** |
| RP-12 | alarm SNS topic | `cloudwatch.amazonaws.com` publish | C19 |

---

## 8. CI OIDC roles: plan vs apply (and build, eval)

### 8.1 Side by side

| | `role-ci-plan` (IP-12) | `role-ci-apply` (IP-13) |
|---|---|---|
| Trigger | `push` on same-repo branches (not `pull_request`, LP-16) | merge to `main`, job references GitHub environment `apply` |
| Trust | TR-02 | TR-03 |
| State | read `workload/terraform.tfstate` only; **`-lock=false`**, so no write at all | read, write, and lock-file get/put/delete on `workload/` (§9) |
| Writes to AWS | none | AP-2…AP-10, name-scoped |
| Reads | service-level read wildcards (PL-2), measured down later (LP-08) | whatever its writes imply plus the same refresh reads |
| Secrets | cannot read any (DN-08) | no secret exists to read (LP-09) |
| Can reach bootstrap objects | no | no (DN-07) |
| Blast radius if the workflow is hijacked | reads infra config and non-secret state | §8.3 |
| Human gate | none (read-only) | GitHub environment reviewer (G-3), see 8.4 |

`terraform plan -lock=false` is documented as "dangerous if others might concurrently run commands against the same workspace" `[verified: https://developer.hashicorp.com/terraform/cli/commands/plan]`. For a read-only role in a one-person project the realistic risk is a plan reading state while an apply writes it: a spurious diff, not corruption. The benefit is that the plan role needs **no write to the state bucket**.

### 8.2 `role-ci-plan` permission classes

| ID | Class | Actions | Scope |
|---|---|---|---|
| PL-1 | State read | `s3:GetObject`; `s3:ListBucket` with `s3:prefix` = `workload/*` | key `workload/terraform.tfstate`; the Terraform S3-backend page's own example scopes `ListBucket` by prefix `[verified: https://developer.hashicorp.com/terraform/language/backend/s3]` |
| PL-2 | Refresh reads | `Get*`, `List*`, `Describe*` | 11 services the workload root touches: `iam`, `lambda`, `sqs`, `dynamodb`, `events`, `logs`, `cloudwatch`, `sns`, `ses`, `s3` (notification config only), `ecr`. **33 wildcard entries versus SecurityAudit's 1,452 entries; this is the one place wildcards are the honest starting point** (LP-08) |
| PL-3 | Policy simulation | `iam:SimulateCustomPolicy` | `*`; used on policy documents from the plan JSON (VL-03) |
| PL-4 | Policy checks | `access-analyzer:ValidatePolicy`, `CheckNoNewAccess`, `CheckAccessNotGranted`, `CheckNoPublicAccess` | `*`; VL-01, VL-02 |

Deliberately absent: any write, `ssm:*`, `kms:Decrypt`, `s3:GetObject` outside the state key (DN-08). Terraform's refresh of `aws_lambda_function` and similar resources will call APIs that return env values and code locations; that is why LP-09 forbids putting secrets in env vars or state.

### 8.3 `role-ci-apply` permission classes and the protected set

| ID | Class | Actions (families) | Scope | Condition |
|---|---|---|---|---|
| AP-1 | State | `s3:GetObject`, `s3:PutObject` on the state key; `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject` on `workload/terraform.tfstate.tflock`; `s3:ListBucket` | `workload/*` | `ListBucket` prefix-scoped. Lock actions per the backend page `[verified]` |
| AP-2 | IAM, roles | `CreateRole`, `DeleteRole`, `UpdateRole`, `UpdateAssumeRolePolicy`, `TagRole`, `UntagRole`, `PutRolePolicy`, `DeleteRolePolicy`, `AttachRolePolicy`, `DetachRolePolicy` | `role/agent/*` only | `CreateRole` requires `iam:PermissionsBoundary` ∈ {PB-1, PB-2, PB-3 ARNs} `[verified: key shown in the boundaries page's delegation example]`; `AttachRolePolicy` only for `policy/agent/*` |
| AP-3 | IAM, passing | `iam:PassRole` | `role/agent/*` | `iam:PassedToService` = `lambda.amazonaws.com` `[unverified: key name from memory]` |
| AP-4 | IAM, policies | `CreatePolicy`, `CreatePolicyVersion`, `DeletePolicyVersion`, `SetDefaultPolicyVersion`, `DeletePolicy`, `TagPolicy` | `policy/agent/*` only | |
| AP-5 | Lambda | create/update/delete function and configuration, `AddPermission`/`RemovePermission`, function URL config (3), concurrency (2), event source mapping (3), tags | `fn-*` functions | |
| AP-6 | SQS, DynamoDB control plane | create/delete/set attributes, tags | `sqs-*`, `ddb-*` | **DN-07 denies every DynamoDB data-plane action** (apply cannot read approval records) |
| AP-7 | EventBridge | `PutRule`, `DeleteRule`, `PutTargets`, `RemoveTargets`, `EnableRule`, `DisableRule`, tags | `eb-*` rules | See the residual below |
| AP-8 | Logs, alarms, topics | `CreateLogGroup`, `PutRetentionPolicy`, `DeleteLogGroup`, tags; `cloudwatch:PutMetricAlarm`, `DeleteAlarms`; `sns:CreateTopic`, `SetTopicAttributes`, `Subscribe`, `DeleteTopic` | the agent's log groups, alarms, one topic | |
| AP-9 | S3 notifications, SES | `s3:PutBucketNotification`, `GetBucketNotification` on `s3-reports` and `s3-ct-logs`; `ses:VerifyEmailIdentity`, `DeleteIdentity` on the one identity | named ARNs | |
| AP-10 | ECR for Lambda | `ecr:BatchGetImage`, `ecr:GetDownloadUrlForLayer`, `ecr:DescribeImages` | `ecr-harness` | `[unverified: which principal Lambda uses to pull at create/update; page not read]` |
| AP-11 | Post-apply simulation | `iam:SimulatePrincipalPolicy` | `role/agent/*` | VL-03 live check |

**Protected set (DN-07), kept in `bootstrap` and unreachable by apply:** the three data buckets and their policies, the state bucket, the CloudTrail trail, the OIDC provider, all `/ci/` roles, all three boundaries and the deny-all policy, `ecr-harness`'s repository policy, the Budgets and the Access Analyzer. Seven classes of object: 1 data buckets and their policies, 2 state bucket, 3 trail, 4 OIDC provider, 5 CI roles, 6 boundaries and deny-all policy, 7 repository policy (the Budgets and the analyzer also live in `bootstrap`).

**What a hijacked apply job can still do, by design:** deploy arbitrary code to `fn-*` (it then runs inside a bounded role); delete queues and tables (availability, T-28); `DisableRule` or delete the Tier-1 rule (**blind the agent**, T-02); change `rules.yaml` in the package. The last two are **detection-integrity attacks that IAM cannot prevent** because the workload root must be able to change the rules. This is why VL-08 alarms on `DisableRule`/`DeleteRule`/`RemoveTargets`/`UpdateFunctionCode` **without an LLM and without Tier-3 exclusion** (X53). Be honest in the README that G-3 plus this tripwire is the control, not IAM.

### 8.4 The human gate G-3 is weaker than 03 assumes

03 RT-10 and G-3 rely on a GitHub environment reviewer. Three facts you should look at before counting it:
1. **You are the only collaborator**, so "required reviewer" is you approving your own deployment. It stops an accidental or hijacked workflow from deploying *without you seeing it*, which is useful, but it is a confirmation click, not a second pair of eyes. 03's "G-3: Yes, supervision" is generous for a solo repository.
2. The repository is **private**. Whether environment protection rules (required reviewers) are available on your plan for a private repository is `[unverified]`; if not, TR-03's reviewer condition does not exist and TR-03 rests on the branch restriction alone. Check before W6 (Q-I6).
3. The `ref` claim is invisible to AWS (TR-03), so the branch restriction is enforced by GitHub, not by IAM. A collaborator with write access can change the workflow but not the environment's rules (repo admin can). Treat repo admin as part of the trusted computing base.

### 8.5 `role-ci-eval` and the money problem

`role-ci-eval` is one action on named models (GE-1). IAM cannot cap spend. Defences, in order of strength: the runner's hard stop at the D9 budget (client-side, 01 §9.3; hijacked code ignores it); an **AWS Budgets action** that attaches a pre-made deny-Bedrock policy to `role-ci-eval` when a threshold is crossed (LP-15): Budgets actions can apply an IAM policy `[verified: https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-controls.html]`, the first two action-enabled budgets are free `[verified: https://aws.amazon.com/aws-cost-management/aws-budgets/pricing/]`, but **budget data is delayed** (staleness not stated on the pages I read) and whether Claude-on-Bedrock usage appears under a service filter you can budget is `[unverified]`. So it is a backstop at the 01 §9.3 proposed $50/month cap, not a limit. Need: `role-budget-action` (IP-19).

---

## 9. Terraform state access (C21)

| ID | Rule | Detail |
|---|---|---|
| SB-1 | Two keys, two audiences | `bootstrap/terraform.tfstate` readable only by `human-admin`; `workload/terraform.tfstate` by `human-admin`, `role-ci-plan` (read), `role-ci-apply` (read/write). CI cannot read bootstrap state, so the workload root must not use `terraform_remote_state`; share names by convention (§1 path and name rules) |
| SB-2 | Backend permissions are tiny | Bucket `s3:ListBucket`; key `s3:GetObject`, `s3:PutObject`; with native locking also `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject` on `<key>.tflock`; `s3:DeleteObject` is not needed on the state file `[verified: backend page]`. Workspaces would add delete on the workspace path; we use none |
| SB-3 | No DynamoDB lock table | DynamoDB-based locking is deprecated `[verified: backend page]`; native `use_lockfile` replaces it. The Terraform version that introduced `use_lockfile` is not stated on the page: `[unverified: I believe 1.10; pin and check]`. Saves one table and one grant |
| SB-4 | State history is immutable to CI | Versioning on; Deny `s3:DeleteObject` and `s3:DeleteObjectVersion` on state objects for everyone but `human-admin`, except `.tflock` for apply (DN-07). A corrupted or poisoned state is recoverable by restoring a version |
| SB-5 | Encryption | SSE-S3 (LP-03). If a secret ever enters state this decision reverses: the backend would then need `kms:Encrypt`, `kms:Decrypt`, `kms:GenerateDataKey` on the key `[summary-only: the backend page's kms_key_id entry; I did not see the verbatim text]` |
| SB-6 | No secret values in state or plan | LP-09. Enforced by VL-10 (plan JSON contains no `aws_ssm_parameter` value, no `aws_secretsmanager_secret_version`, no sensitive-marked value outside an allow-list). `plan -out` is cleartext `[verified: plan page]`, so the plan job must not upload plan files as artifacts |
| SB-7 | TLS only, named principals only | RP-04: Deny non-TLS; Deny any `aws:PrincipalArn` not in {`human-admin`, `role-ci-plan`, `role-ci-apply`} |
| SB-8 | Cost | $0 beyond S3 storage (state is KBs) |

Access matrix (rows = principal):

| Principal | `bootstrap/` | `workload/` state | `workload/*.tflock` | Delete versions |
|---|---|---|---|---|
| `human-admin` | R/W | R/W | R/W/D | yes |
| `role-ci-apply` | none | R/W | R/W/D | **no** |
| `role-ci-plan` | none | **R only** | none (`-lock=false`) | no |
| all other principals | none | none | none | no |

---

## 10. Humans, dev machine, and Stratus

| ID | Rule | Why |
|---|---|---|
| BL-1 | Root: MFA on, **no access keys**, never used after W1 (W1 plan already has MFA) | IP-01 |
| BL-2 | Your daily identity is **IAM Identity Center** (SSO, short-lived credentials) if the free-plan account allows it; otherwise one IAM user whose only attached power is `sts:AssumeRole` with MFA required. A leaked key for that user is then useless without the MFA device | LP-12. Whether Identity Center and Organizations are usable on a free-plan account: `[unverified]` (Q-I5) |
| BL-3 | `human-admin` is a separate permission set or role, used for `bootstrap` apply, the one-time Bedrock enablement and break-glass. **Not** the daily identity | 03 Q-R6 (you accepted that dev never sees admin creds) |
| BL-4 | One-time Bedrock enablement by `human-admin` in W1. Anthropic models earlier than Opus 4.7 need a first-time-use form once per account, and the invoking role needs `aws-marketplace:Subscribe`/`Unsubscribe`/`ViewSubscriptions` **unless someone else enables the model first**; after enablement invokers do not need them `[verified: https://docs.aws.amazon.com/bedrock/latest/userguide/model-access.html]`. Doing it as admin keeps `aws-marketplace:*` out of `role-harness` (3 actions fewer). Whether Sonnet 5.5 and Haiku 5.5 fall under the form requirement: `[unverified]` | LP-14, X60 |
| BL-5 | Account-level S3 Block Public Access: **ON for the four system buckets (bucket level, in bootstrap); consider OFF at account level in the sandbox** while W2 runs, because several Stratus S3 techniques need public access to be possible | The remediation action `s3.bucket.block_public_access` has less to do when BPA is on everywhere; the eval needs it off somewhere. Your call (Q-I10) |
| BL-6 | `role-stratus` (IP-18): its policy is whatever W2 detonations need, **measured not guessed** (VL-05), with DN-09 on top. It must not be able to edit the agent; it must be able to make the agent's detectors fire | T-39 hygiene |
| BL-7 | Dev laptop: HD-18 startup check (HK-S02) asserts the process environment holds only `role-dev-harness`'s session. Live-read mode runs the tool server in a **separate** process under `role-dev-tools` (RT-09b) | S-DEV |

---

## 11. Validation

You asked for IAM Access Analyzer and the policy simulator. They answer different questions, and neither tests identity policies the way people assume.

### 11.1 What each tool can and cannot tell you

| Tool | Answers | Does not answer | Cost |
|---|---|---|---|
| Access Analyzer **external access** analyzer | "Which resources have a *resource-based policy* granting outside my account/zone of trust?" Supported types include S3 buckets, IAM role trust policies, KMS keys, Lambda functions and layers, SQS queues, Secrets Manager secrets, SNS topics, EBS snapshots, ECR repositories, DynamoDB tables and streams `[verified: https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-resources.html]` | **Identity-based policies.** The page says it "only analyzes resource-based policies" `[verified: same page]` | Free `[verified: pricing page]` |
| Access Analyzer **policy validation** (`ValidatePolicy`) | Syntax, best-practice and security warnings on a policy document before it exists | Whether the policy is *too broad for this system* | "At no additional charge" `[verified: pricing page, policy validation]` |
| Access Analyzer **custom policy checks** | `CheckNoNewAccess` (did an edit add access vs a reference policy), `CheckAccessNotGranted` (is this action *not* allowed), `CheckNoPublicAccess` `[verified: https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-custom-policy-checks.html]` | Accepted policy types and a CI recipe were not on the page `[unverified]` | $0.0020 per call `[verified as a pricing-page example]` |
| Access Analyzer **policy generation** | A policy built from up to 90 days of CloudTrail activity for a user or role `[verified]` | **S3 data events are excluded** (so `s3:GetObject` on logs and state is invisible), `iam:PassRole` is not tracked, and it needs a trail and a service role `[verified: policy-generation page]`. Denied calls are included, so it also shows what a role *tried* | Free |
| Access Analyzer **unused access** | Roles and users with permissions unused for N days | — | **$0.20 per role/user/month** `[verified as example]` ≈ **$3.4/month** for 17 principals (17% of the $20 cap). **Not recommended** |
| **Policy simulator** (`SimulateCustomPolicy`, `SimulatePrincipalPolicy`) | Does *this* policy allow *this* action on *this* resource, with these condition values? | Resource policies unless you supply them ("the simulator does not retrieve a resource's policy for you" outside the console); VPC endpoint policies, role chaining and stacked resource policies can differ from live; **you supply every condition-key value**, and you simulate **one boundary at a time** `[verified: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html]`. It does evaluate SCPs (we have none, LP-11) | Free `[unverified]` |

### 11.2 Checks

| ID | Check | When | Pass condition | Cost |
|---|---|---|---|---|
| VL-01 | `ValidatePolicy` on every policy document extracted from `terraform show -json` of the plan | every plan job (PL-4) | zero ERROR and zero SECURITY_WARNING findings; suppressions listed in repo with a reason | $0 |
| VL-02 | `CheckAccessNotGranted` per runtime role, with a forbidden list derived from §4.2 (harness: `s3:Get*`, `dynamodb:*`, `ssm:*`, `iam:*`; every det role: `bedrock:*`; every role: `iam:PassRole`, `sts:AssumeRole`); `CheckNoNewAccess` against the version on `main` | plan job, **only when a policy document changed** | no new access; no forbidden action. Express I-1…I-6 as tests | ≈$0.0020 × 14 roles × 2 × ≈10 policy-changing PRs/month ≈ **$0.56/month** (arithmetic mine) |
| VL-03 | Simulator matrix. **Expected-allow:** every row in §4.1 (98 runtime pairs) instantiated with real ARNs and condition values. **Expected-deny:** ≥10 probes per runtime role (80), e.g. `role-harness` + `s3:GetObject` on `reports/x`, `role-tools` + `lambda:GetFunctionConfiguration`, `role-gate` + `bedrock:InvokeModel`, `role-notify` + `dynamodb:UpdateItem` on `ddb-approvals` for attribute `status`. Run `SimulateCustomPolicy` on plan documents (with the boundary supplied) pre-merge; `SimulatePrincipalPolicy` on live roles post-apply (`role-ci-apply` holds that one action, AP-11) | plan and post-apply | 100% of expected results | $0 |
| VL-04 | External-access analyzer (zone of trust = the account) | continuous after W9 | **exactly one active finding**: `fn-approve`'s public URL (RP-06), archived by a rule with a reason; any other new finding fails the build (`ct`, `reports`, `traces`, `tfstate` buckets, `sqs-intake`, ECR, trust policies) | $0 |
| VL-05 | Policy generation for `role-ci-plan`, `role-ci-apply`, `role-stratus` | after 14 days of runs (≈W10; for `role-stratus` after W2 detonations) | Replace PL-2's wildcards and AP-families with the generated explicit list **plus** the data-event actions generation cannot see (`s3:GetObject`/`PutObject` on state). Expected final size `[unverified: 60–120 actions each]`: measure. For **runtime** roles generation is used only as an upper-bound check: any generated action not in the grant tables is a bug; any granted action never exercised **and** not covered by a test event is a candidate to question, not to delete (remediate's paths are rare) | $0 |
| VL-06 | `GenerateServiceLastAccessedDetails` once at W11, instead of the paid unused-access analyzer | once | no service accessed by a runtime role that is not in its rows | $0 `[unverified]` |
| VL-07 | Live negative tests from the dev twins: `role-dev-tools` attempts 10 forbidden calls (`s3:GetObject` on another bucket, `lambda:GetFunctionConfiguration`, `ssm:GetParameter`, `iam:SimulatePrincipalPolicy`, `sts:AssumeRole`, `kms:Decrypt`, `secretsmanager:GetSecretValue`, `iam:CreateAccessKey`, `s3:PutObject`, `ec2:RunInstances`); `role-dev-harness` attempts the same list plus `s3:GetObject` on `reports/` | W4, then each release | every call returns `AccessDenied`; **zero** succeed. Twins use the production policy documents (§4.6) | $0 |
| VL-08 | **Tripwires, no LLM, no Tier-3 exclusion** (X53): (a) any `AccessDenied`/`UnauthorizedOperation` whose principal is one of the 8 runtime roles; (b) `DisableRule`, `DeleteRule`, `RemoveTargets`, `PutTargets` on `eb-trigger-rule` by any principal; (c) `UpdateFunctionCode`/`UpdateFunctionConfiguration` on `fn-*` by any principal; (d) `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors` by anyone including `role-ci-apply`. Delivers a typed alert through the existing `s3-reports/alerts/` path or an SNS email | W9 | each fires in a sandbox exercise within the EventBridge latency (unmeasured, 01 §10). Whether EventBridge delivers failed calls with `errorCode` in the event is `[unverified]`: part of the Q3 spike | ≈2 h; alert volume ≈5–20 per apply (batch, M-05) |
| VL-09 | **Manifest and drift test.** §4.1 as a machine-readable file (role → rows → action, resource, condition, mapped use). CI diffs the Terraform plan's IAM actions per role against it and fails on any action without a row or any row without a mapped use. This is 03 RT-13 with its manifest already written | after W6 | `unmapped = 0` | included in RT-13's 5 h |
| VL-10 | Plan JSON contains no secret value (SB-6, LP-09) | every plan job | zero matches | $0 |

Mechanical check done while writing this file: a script over the §4.1 data asserted that **every row has a non-empty "Mapped use" and every action belongs to a row**; result **106 pairs, 0 unmapped**. VL-09 makes that a standing test; the "Done when" bar of the request is satisfied for the explicit-list roles and **is not yet satisfiable for `role-ci-plan`/`role-ci-apply` until VL-05 produces their lists**.

---

## 12. Effort, cost and what to cut

### 12.1 Effort `[unverified: my estimates]`

| Week | Work | Hours |
|---|---|---|
| W1 | `bootstrap` root (state bucket, trail, 3 data buckets + RP-01…04, OIDC provider, CI roles skeletons, 3 boundaries), BL-1…BL-3, dev twins, **role-tools document (35 rows) instead of attaching SecurityAudit**, Bedrock enablement (BL-4), x-check sub claim | 5 |
| W3 | `role-harness` document, HD-18 / HK-S02 check wired to `role-dev-harness` | 1 |
| W4 | `role-tools` in a Lambda, RP-05, VL-07 negative tests, GT-row edits after the first live read | 3 |
| W6 | `role-ci-plan`, `role-ci-apply` first versions (wildcards), `role-ci-eval`, `role-ci-build`, GitHub environments, TR-02…05, VL-01, VL-10 | 3 |
| W9 | Remaining 6 roles, RP-06…RP-12, DN-10…12, VL-04, VL-08 tripwires | 6 |
| W10 | VL-05 generation and tightening, VL-02 wiring, VL-03 matrix, VL-09 | 4 |
| | **Total** | **≈22** |

22 h is two weeks of your 10–11 h/week. 02 §8 already says "do not do all of it". I would not defend cutting the first four rows of §12.2.

### 12.2 Cut order (cut first = first row)

| Order | Cut | Saves | Loses |
|---|---|---|---|
| 1 | Unused-access analyzer (already "not recommended") | $3.4/month | nothing here |
| 2 | VL-02 custom checks (keep VL-01 + VL-03) | ≈2 h, ≈$0.56/month | automatic "no new access" diff; keep it as a manual `git diff` of the manifest |
| 3 | PB-2/PB-3 split into one shared boundary | ≈1 h | I-1 and I-2 become conventions instead of boundary facts (§6.2) |
| 4 | Budget action (LP-15) | ≈1 h | the only backstop on CI Bedrock spend; the runner's client-side stop remains |
| 5 | VL-08 tripwires (a), (b), (c) (keep (d)) | ≈1 h | the AccessDenied and detector-tamper signals |
| Never | Explicit allow-lists (§4.1), bootstrap/workload split (LP-06), OIDC `sub` pinning with `aud`, RP-02/RP-03 conditional-write enforcement, DN-04 | — | These are the controls that make the rest of 01–05 true |

### 12.3 Money

| Item | Monthly | Tag |
|---|---|---|
| External analyzer, policy validation, policy generation, simulator | $0 | `[verified]` except simulator `[unverified]` |
| Custom policy checks | ≈$0.56 | `[verified price, my volume]` |
| Budgets action (2 free) | $0 | `[verified]` |
| CMKs avoided (LP-03) | would be ≈$3 for 3 keys | `[unverified price]` |
| Unused-access analyzer, if enabled | ≈$3.40 | `[verified price, my count]` |
| Control-plane total I rely on | **≈$0.6** of the $20 cap | |

---

## 13. Conflicts and gaps against 01–05 (continuing 05's X-list from X46)

| ID | Where | Issue | Resolution here |
|---|---|---|---|
| X47 | 05 §0 item 10, X34; 01 §10/§12; 02 §5, M-23; 03 §8 | Evals were to be file **06**; this file is `06-iam.md` | Evals become **07**. One batched edit to the "file 05/06" references (Q-I8) |
| X48 | 01 §2 (component list) | Used but unnumbered or absent: `ddb-cases` (03 X14 left it open), the ECR repository for the C08 image, per-function log groups (pre-created, so no role needs `logs:CreateLogGroup`; the AWS managed `AWSLambdaBasicExecutionRole` grants it on `*` `[verified: https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AWSLambdaBasicExecutionRole.html]`), `role-reconcile`, `role-budget-action`, the `results/` S3 prefix, the `alerts/` prefix (03 X12), the SES identity | Listed in §1; `ddb-cases` chosen as a **separate** table |
| X49 | 03 P-4 / 01 §5.2 `role-harness` list; 03 RT-11; 04 X31 | The list omits **SQS receive/delete/attributes** (event source mapping runs under the function role), the two log actions, and writes `bedrock:InvokeModel*`; RT-11 says "exactly two" Bedrock roles | GH-4, GH-6, exact `bedrock:InvokeModel`; **three** holders: `role-harness`, `role-ci-eval`, `role-dev-harness` (I-1). Update P-4, RT-11, RT-C2 |
| X50 | 02 M-06/X10 (Deny `lambda:GetFunctionConfiguration`) vs 05 §4.6 `LAMBDA_FUNCTION` | The only APIs that expose the fields return env var values `[verified]`; IAM cannot mask them | Drop `LAMBDA_FUNCTION` in v1 (LP-04, Q-I2) |
| X51 | 05 §4.4 ("≤9 IAM API calls", 8 s) vs `PolicyRef.admin_equivalent` per policy | Computing `admin_equivalent` for up to 20 policies needs a policy-document read each (GetPolicy/GetPolicyVersion for managed, `Get*Policy` for inline), well over 9 calls. IAM grants are identical either way (GT-6/7 exist for `iam_get_policy`) | Revisit the cap or compute `admin_equivalent` lazily, caching AWS-managed `AdministratorAccess` by ARN with no call. 05's authors' call |
| X52 | 02 T-21 (Deny `role-*`); 03 C22 ("read: `role-remediate`") | Deny on roles is vacuous for the four actions (all act on users, buckets, SGs). IAM cannot constrain request values (`Status`, the four BPA flags). `role-remediate` also needs a conditional update on the approval record to be idempotent | DN-06 on exact admin users and system buckets; GM-1 includes attribute-limited `UpdateItem`; residual stated in §4.1 |
| X53 | 01 §6 Tier 3; 02 T-03, T-14 | Tier 3 excludes "Terraform CI role", so a hijacked apply job that stops logging or disables the Tier-1 rule is **not investigated** | Keep self-exclusion for the 8 runtime roles (feedback loop). For `role-ci-apply`: exclude from LLM investigation only the names it legitimately produces in bulk; **never** exclude defence-impairment names; plus VL-08 no-LLM tripwires |
| X54 | 03 C13 row / RT-04 (`traces/` listed with `reports/`); 03 C13 writer list | Bucket vs prefix ambiguity for traces; `role-remediate` becomes a writer (`results/`) | Two buckets (01 has C13 and C14); RP-02/RP-03; add `role-remediate` to the writer list |
| X55 | 01 F-H11-1 (tag `notified=true`); 01 F-H15-1 ("result posted back to thread") vs 03 P-5 (only `role-notify` holds the Slack credential) | Tag writes widen write authority on `s3-reports`; the executor cannot post to Slack | `notified_at` attribute in `ddb-cases` (GN-3); `results/` typed object rendered by `fn-notify` (GM-11) |
| X56 | Handoff W1 ("read-only agent IAM role", "one `terraform apply` rebuilds sandbox") | W1's read-only role is the 35-row `role-dev-tools` document, not SecurityAudit; the bootstrap/workload split makes a rebuild **two** applies | State it in the README; the second apply is CI's. ≈1.5 h |
| X57 | 01 C18 (SSM SecureString for Slack secrets); 03 C21 ("state may contain secrets") | If Terraform manages the parameter values, they are in state and readable by the plan role | LP-09: out-of-band creation; Terraform builds ARNs from names only |
| X58 | 04 HD-18; 03 RT-09a ("Bedrock-invoke-only profile") | A named profile is easily a long-lived key | Define as `role-dev-harness`, assumed with MFA, 1 h (TR-06). HK-S02's "only the Bedrock profile" check is unchanged in intent |
| X59 | 03 RT-10, G-3 ("environment reviewer"); 02 M-14 | Solo repo; private repo plan limits `[unverified]`; AWS sees only `sub` | §8.4; Q-I6. Also: trust strings depend on the immutable `sub` format (§7.1) |
| X60 | 01 D5, §9 ("model enablement and quotas `[unverified]`"); 04 HD-02 | Bedrock first-use form and `aws-marketplace:*` permissions fall on whoever invokes first | BL-4: admin enables once; runtime roles never hold marketplace actions |

---

## Assumptions

1. 01–05 as read 2026-11-14 are the design. Where this file differs it says so in §13; I edited none of them.
2. Single sandbox account, region `us-east-1`, one human (you), repository `MTS-29/security_agent` private (created 2026-11-13).
3. The agent is deployed exactly as 01 §3 draws it plus the additions in X48. Tool server is a separate Lambda (LP-13).
4. CloudTrail is a single-account trail with log prefix `AWSLogs/${ACCT}/CloudTrail/<region>/…`; an organization trail would insert an org ID segment, which would change every `s3:prefix` condition `[verified: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-find-log-files.html]`.
5. Models are Claude Sonnet 5.5 and Haiku 5.5 on Bedrock via cross-region inference profiles (01 D5), unconfirmed on your account.
6. SecurityAudit data comes from a third-party mirror of AWS's managed policy; counts are for v95 of 2026-11-13.
7. Hours and dollar figures are my arithmetic, using prices read from AWS pricing pages where tagged.

## Open questions (each has a default so nothing blocks)

- **Q-I1** Accept the two-root Terraform split (LP-06; two applies; ≈1.5 h)? *Default: yes.*
- **Q-I2** Ship v1 without `LAMBDA_FUNCTION` (LP-04)? *Default: yes.* The alternative is `lambda:GetFunctionConfiguration` for `role-tools`, a customer-managed KMS key on every function's env vars, and a Deny on `kms:Decrypt`; whether that makes the API return an error instead of values is not documented on the pages I read (`Environment.Error` exists), so it is `[unverified]` and I would not build on it without a test.
- **Q-I3** Keep `fn-gate` reading `s3-ct-logs` for H04b and Tier-2 aggregation (GG-6), or move all log reading to `fn-reconcile`? *Default: keep.* Moving it costs a design change in 01 (recon becomes periodic, not event-driven) and removes 2 actions from the gate.
- **Q-I4** Separate `fn-tools` Lambda (LP-13)? *Default: yes (required).*
- **Q-I5** IAM Identity Center available on your account, or an MFA-gated IAM user with an assume-only key? *Default: Identity Center if the console lets you enable it; otherwise the IAM user.*
- **Q-I6** Is the repo going public? Are environment reviewers available on your plan for a private repo? *Default: assume private for now; design is public-safe because of TR-02/TR-05 triggers.*
- **Q-I7** Which Bedrock model IDs/profile ARNs (GH-1, GE-1, GD-1)? *Default: placeholders in `models.yaml`; fill after W1's console check.*
- **Q-I8** Evals file number: 07 (my recommendation) or keep 06 and rename this file?
- **Q-I9** OK with VL-08 tripwires producing deterministic alerts for `role-ci-apply`'s defence-impairment events (≈5–20 per apply, batched)? *Default: yes.*
- **Q-I10** Account-level Block Public Access: on, or off in the sandbox while W2 detonates S3 techniques?
- **Q-I11** Enable the Budgets action as a backstop on CI Bedrock spend? *Default: yes at W10, after you see what billing line Claude-on-Bedrock appears under.*

## Confidence per section

| Section | Confidence | Why |
|---|---|---|
| §0 Summary, §2 Principals | High on structure | Direct consequences of 01–05; counts computed by script |
| §3 SecurityAudit | High on the data, medium on the "why" for individual APIs | Policy contents read from a mirror (not AWS-hosted); several response-content claims (HZ-03, HZ-04, HZ-09) are from memory |
| §4 Runtime role rows | **Medium** | Each row follows a 05 field; the **IAM action names and which actions support resource-level scoping are from memory** for S3 config reads, EC2 Describe, KMS, `iam:PolicyARN`, `iam:PassedToService` and ECR. The service-authorization pages did not render for me. VL-03 exists to catch this |
| §4.1 `role-harness` Bedrock row | Medium | Resource patterns and condition key verified; whether `Converse` needs more than `InvokeModel` is inferred |
| §5 Denies | High on logic, medium on exact condition keys | Evaluation-order rule verified |
| §6 Boundaries | High on semantics (verified), medium on sizing | Sizes are action counts, not measured characters |
| §7.1 Trust policies | **Medium-low until you print the real `sub`** | Immutable-subject format verified from GitHub docs; this repo's format and ID unknown |
| §7.2 Resource policies | Medium | S3 conditional-write enforcement and Lambda URL rules verified; CloudTrail bucket policy, ECR-for-Lambda and multipart behaviour not |
| §8 CI | Medium; plan/apply lists **low** until VL-05 | By design (LP-08) |
| §9 State | High | Backend permissions, locking and plan-file facts verified; `use_lockfile` version and KMS text are not |
| §11 Validation | Medium-high | Limitations of simulator and analyzer verified; prices verified from pricing-page examples; Q3-spike dependency for VL-08 |
| §12 Effort | Low | Estimates |

## What I must verify (your checklist, in priority order)

1. **Re-pull SecurityAudit from AWS** (`aws iam get-policy` then `get-policy-version` on the default version) and confirm the 1,452-entry count and the three absences (`s3:GetObject`, `kms:Decrypt`, `ssm:GetParameter*`). The numbers in §3 come from a third-party mirror.
2. **Print your real GitHub OIDC `sub`** from a throwaway workflow on `MTS-29/security_agent` (branch push, then an environment job) and write TR-02…TR-05 from that, including whether the immutable `OWNER@ID/REPO@ID` form applies.
3. **Bedrock:** does `Converse` work with only `bedrock:InvokeModel`; exact inference-profile and foundation-model ARNs per destination region for Sonnet 5.5 and Haiku 5.5; whether the first-use form or Marketplace permission applies to them (BL-4).
4. **Resource-level support and condition keys**, from the AWS service-authorization reference (it did not render for me): `cloudtrail:LookupEvents` (no resource), EC2 `Describe*`/`RevokeSecurityGroupIngress`, `iam:PolicyARN` on `AttachUserPolicy`, `iam:PassedToService`, `ecr:GetAuthorizationToken`, S3 config-read action names (`GetEncryptionConfiguration` etc.).
5. **Lambda SQS event source mapping permissions** (GH-4) and **whether `ssm:GetParameter` on a default-key SecureString needs an explicit `kms:Decrypt`** (GN-4, GA-1): both by a W9 test in the sandbox.
6. **S3 conditional-write enforcement:** the exact bucket-policy condition that denies uploads lacking `If-None-Match` and the multipart exemption semantics (RP-02/03), by test.
7. **GitHub environment protection on a private repo** (reviewers, deployment branches), and whether fork PRs can obtain an OIDC token at all (my fetch did not reach the page).
8. **Free-plan availability** of IAM Identity Center, Organizations, Budgets actions and IAM Access Analyzer; Terraform version that introduced `use_lockfile`.
9. **Policy generation experiment:** run it on `role-ci-plan` after two weeks and record how many actions it yields versus PL-2's 33 wildcards; use that number to replace the `[unverified: 60–120]` estimate.
10. **Q3 spike addition:** do failed (`AccessDenied`) API calls reach EventBridge with `errorCode` populated (VL-08a)?

Verified this session from primary or cited sources: SecurityAudit v95 contents (mirror); permissions-boundary semantics and the resource-policy exceptions; explicit-deny-wins; simulator limitations; Lambda `GetFunctionConfiguration` and `ListFunctions` response shapes; Function URL permission requirements; Bedrock inference-profile, model-ARN and first-use requirements; S3 conditional-write enforcement keys; CloudTrail key layout; presigned-URL lifetime (bounded by the role session `[verified: https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-presigned-url.html]`, relevant to RT-03: links in Slack cannot outlive `role-notify`'s session); Terraform S3-backend permissions and locking; GitHub OIDC `sub` formats and the "no custom claims in AWS" statement; Access Analyzer pricing examples, supported types, policy-generation limits; EventBridge target permissions; SCP management-account exemption; Budgets action capability and free tier; SES condition keys and sandbox rule. Everything else is tagged `[unverified]`.
