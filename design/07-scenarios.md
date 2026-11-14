# 07 - Scenario catalogue: CloudTrail triage agent

| | |
|---|---|
| File | `/design/07-scenarios.md` in `MTS-29/security_agent` |
| Status | v1 of the restarted design set, 14 Nov 2026. Written from post-restart 01 to 05. 06 (IAM) and 08 (evals) landed while this was being written; their role names (RL-##), label fields (LB-##) and replay rules (RY-##, renamed from RP-## because 06 uses RP-## for resource policies) are adopted here, and the conflicts are in section 12. |
| Purpose | 15 attack scenarios and 3 benign scenarios that Taqui can detonate, capture and label from this file alone, plus 2 benign scenarios added by Q-S9 (decided: 10 attack + 5 benign in the frozen set). |
| Fixed inputs | us-east-1. Python 3.12. Evals: own USD 10/month, a full eval run under USD 5, CI on Haiku or Gemini, Sonnet only for the frozen run. 01 TG-01 to TG-09, C24. 04 work item, verdict and status enums. 05 FN codes, ATT&CK v20.1 mapping, `claimed_client`. 03 P-10. 02 M-35, M-40. 06 RL-08, RL-10, RL-14. 08 LB-01 to LB-16, RY-01 to RY-07, MT-07. |
| Decided here | Scenario IDs, labels, the capture procedure, the capability and regression split, the frozen set, the YAML fields. |

## 0. ID scheme

| Prefix | Meaning | Range |
|---|---|---|
| `SC-##` | Attack scenario (one Stratus Red Team technique) | SC-01 to SC-15 |
| `BN-##` | Benign scenario | BN-01 to BN-05 (BN-04, BN-05 added by Q-S9) |
| `EP-##` | Evasion probe: gate-only, expected result is "no trigger" (02 M-40) | EP-01 to EP-04 |
| `LL-##` | Label-leak scrub rule, an extension of 03 P-10 | LL-01 to LL-05 |
| `CP-#` | Capture procedure step | CP-0 to CP-9 |
| `X-##` | Contradiction with an earlier file | X-70 to X-85 |
| `A-S#`, `Q-S#`, `V-S#` | Assumption, open question, item to verify (S = scenarios) | |
| `R##` | Source | R130 to R152 |

Numbering note. 05 ended at X-54 and R95. 06 and 08 were written at the same time and both continued from X-55 (they collide with each other on X-55 to X-66; not this file's to fix). This file uses X-70 to X-85 and R130 to R152, which collide with neither. Gaps are deliberate.

Every ID from 01 to 05 is cited verbatim. Claim tags: `[verified: R##]` means I read that source on 14 Nov 2026; `[unverified]` means memory or estimate.

## 1. Verdict in ten lines

1. **All 15 techniques exist** in Stratus Red Team's current AWS list (46 AWS techniques, same count as 01) [verified: R130]. All 15 use management events only, need no EC2 instance, and cost under USD 0.05 together if cleaned up the same session.
2. **"01 §6 tier and path" does not resolve.** 01 section 6 is trust boundaries. I mapped "tier" to the trigger class and gate priority (01 section 8.1) plus the build tier the gate rule needs (01 section 13), and "path" to the tool back-end `live` or `replay` (01 C11, 04 RSP-15, 05 `backend`) (X-70).
3. **Stratus leaks the label.** Every detonation sets `userAgent` to `stratus-red-team_<uuid>` [verified: R131], and 05 turns that into `claimed_client = stratus`, which the model sees. Resource names start with `stratus-red-team-`. Unscrubbed, your accuracy number measures string matching. LL-01 to LL-05 fix it in the replay snapshot; LIVE runs are never scored for accuracy (X-73).
4. **Lambda event names carry an API-version suffix** in CloudTrail: `UpdateFunctionCode20150331v2`, `AddPermission20150331v2` [verified: R140, R141]. 01 TG-04 and 05 FN-08 list the bare names, so SC-10 and SC-11 would never trigger and never pass a predicate (X-71).
5. **`benign` is unreachable for any human-admin scenario under 05's rules.** FN-20 passes on every successful write, so FN-19 never passes, and EV-06 then forbids `benign`. BN-02 and BN-03 can at best be `suspicious_needs_human`. 08's MT-07 counts that as a false positive, so those two are false positives by construction (X-75, X-85). Either the definition changes or the benign set leans on known-automation cases.
6. **The reverse also happens:** SES enumeration (SC-14) is three successful reads in one service, so FN-14 and FN-20 fail and FN-19 passes. The only verdict 05 can support for that attack is `benign` (X-76).
7. **Replay has no source for live facts.** 05 defines TL-03 to TL-05 against live AWS only. After Stratus cleanup every entity is gone, so FN-17 and every live-fact floor fail in replay. Capture must record live state before cleanup (CP-6, X-79, +1.0 h).
8. **18 scenarios x 3 trials = 54 Sonnet runs = USD 5.29 to 5.72 expected**, over the USD 5 rule. The frozen set is 15 scenarios = 45 runs, USD 4.41 to 4.77. Your ask gives 12 attack + 3 benign. 08 wants at least 5 benign, because with 3 benign scenarios at 3 runs each, even zero false positives leaves a 95% upper bound of about 30%. **Decided (Taqui, 14 Nov 2026): 10 attack + 5 benign**, adding BN-04 and BN-05 (Q-S9, X-80).
9. **Use one actor role per scenario** for detonation, and a separate operator role for warm-up and cleanup. Otherwise 01 DD-3 coalesces warm-up and detonation into one investigation, and scenarios run within 60 minutes of each other contaminate each other's evidence window. 06 has no such roles yet (X-83).
10. **Scope:** about 2.9 h in W2 (4 scenarios), 7.2 h in W5 (the rest plus tooling) and 0.6 h in W6 (the two benign scenarios that need 06's CI apply role). W5 was already overloaded by 05 and 08. Section 13 says what moves.

## 2. What "01 §6 tier and path" maps to

01 section 6 is the trust-boundary table (TB0 to TB9). It has no tiers and no paths. The words exist elsewhere:

| Your word | Where it lives | What I use per scenario |
|---|---|---|
| Tier | 01 section 8.1: trigger class `TG-##` with mode and priority. 01 section 13: build Tier 1 has "single-event triggers only"; threshold classes TG-05 and TG-07 come with the W5 matcher and are "cut first" in W9. | `TG` class, `gate_priority` (`critical`, `high`, `medium`), and **gate build tier**: `T1-single` (fires in the deployed W9 pipeline) or `threshold` (fires in the W5 replay matcher; fires LIVE only if threshold classes survive W9). |
| Path | 01 C11 has two back-ends, `live` and `replay`. 04 HS-19 and RSP-15 enforce them. 05 `ToolResult.backend`. | **REPLAY**: harness on the `replay` back-end over the scenario snapshot in C24. Scored. **LIVE-local** (W4 on): harness on the `live` back-end on your laptop while the resources still exist. Not scored for accuracy. **LIVE-pipeline** (W9 on): the deployed gate C05 admits the trigger and C09 runs. Measures triage time, cost and plumbing. Not scored for accuracy. |

Why LIVE is never scored for accuracy: LIVE cannot apply the LL scrub (section 8.3), so the model sees `stratus` strings. LIVE is for median triage time, cost per investigation, and whether the pipeline fires at all.

## 3. Facts from the Stratus docs that change earlier files

| Fact | Source | Consequence |
|---|---|---|
| 46 AWS techniques, same IDs 01 counted | [verified: R130] | 01's count holds. |
| Detonation `userAgent` is `stratus-red-team_<uuid>` (seen in every detonation log sample I read) | [verified: R131, R135, R137, R140, R143, R145] | 05 section 4.4's `stratus` row is now verified, and it is a label leak (X-73). |
| Lambda events are logged as `UpdateFunctionCode20150331v2`, `AddPermission20150331v2`, `UpdateFunctionConfiguration20150331v2` | [verified: R140, R141, R146] | X-71. |
| `ConsoleLogin` carries `additionalEventData.MFAUsed = "No"` (a string) and `responseElements.ConsoleLogin = "Success"` | [verified: R145] | 05's projector must map `"No"` to `false` (X-72). |
| The "MITRE" mappings on Stratus pages are ATT&CK tactics plus **Threat Technique Catalog for AWS** IDs, some revoked in ATT&CK v20 (T1562.008, T1562.007), some TTC-only (T1485.A002) | [verified: R131 to R147] | Labels use 05's derived v20.1 IDs; the Stratus label is stored as provenance only (X-81). |
| Stratus prefixes and tags only Terraform-built prerequisites via `~/.stratus-red-team/config.yaml`; prefix at most 17 characters; resources created by the detonation code itself keep Stratus names (issue #942) | [verified: R148] | LL-03. |
| `stratus detonate` warms up first if the technique is cold; `--cleanup` removes prerequisites after; `stratus cleanup` also reverts | [verified: R149] | CP steps use warm-up, detonate and cleanup as three separate commands, so the identities differ. |
| `secretsmanager-retrieve-secrets` produces 1 `ListSecrets` and 20 `GetSecretValue` | [verified: R143] | 20 distinct secrets, above TG-05's 10. |
| Snapshot sharing with encryption by default: Stratus warns that volumes encrypted with the AWS-managed key cannot be shared | [verified: R147, for EBS volumes] | Likely applies to snapshots too [unverified]. Keep EBS encryption by default off in the sandbox, or SC-07 detonates with an error and FN-06 fails (V-S6). |

## 4. Catalogue overview

Frozen = in the 45-run Sonnet frozen set (section 9), option B as decided by Taqui on 14 Nov 2026 (Q-S9). Set = capability (CAP) or regression (REG) at W5 start.

| ID | Stratus technique ID | TG | Gate priority | Gate build tier | Paths | Set | Frozen |
|---|---|---|---|---|---|---|---|
| SC-01 | `aws.defense-evasion.cloudtrail-stop` | TG-01 | critical | T1-single | REPLAY, LIVE-local, LIVE-pipeline smoke | REG | yes |
| SC-02 | `aws.defense-evasion.cloudtrail-event-selectors` | TG-01 | critical | T1-single | REPLAY, LIVE-local | CAP | yes |
| SC-03 | `aws.persistence.iam-create-admin-user` | TG-02 | critical | T1-single | REPLAY, LIVE-local, LIVE-pipeline smoke | REG | yes |
| SC-04 | `aws.persistence.iam-backdoor-user` | TG-02 | critical | T1-single | REPLAY, LIVE-local | REG | yes |
| SC-05 | `aws.persistence.iam-backdoor-role` | TG-02 | critical | T1-single | REPLAY, LIVE-local | CAP | yes |
| SC-06 | `aws.persistence.iam-create-backdoor-role` | TG-02 | critical | T1-single | REPLAY | CAP | no (CI only) |
| SC-07 | `aws.exfiltration.ec2-share-ebs-snapshot` | TG-03 | high | T1-single | REPLAY, LIVE-local, LIVE-pipeline smoke | REG | yes |
| SC-08 | `aws.exfiltration.s3-backdoor-bucket-policy` | TG-03 | high | T1-single | REPLAY, LIVE-local | REG | yes |
| SC-09 | `aws.exfiltration.ec2-security-group-open-port-22-ingress` | TG-03 | high | T1-single | REPLAY | CAP | no (CI only) |
| SC-10 | `aws.persistence.lambda-overwrite-code` | TG-04 | high | T1-single, after X-71 | REPLAY, LIVE-local | CAP | yes |
| SC-11 | `aws.persistence.lambda-backdoor-function` | TG-04 | high | T1-single, after X-71 | REPLAY | CAP | no (CI only) |
| SC-12 | `aws.credential-access.secretsmanager-retrieve-secrets` | TG-05 | high | threshold | REPLAY | CAP | yes |
| SC-13 | `aws.initial-access.console-login-without-mfa` | TG-06 | high | T1-single | REPLAY, LIVE-local, LIVE-pipeline smoke | CAP | yes |
| SC-14 | `aws.discovery.ses-enumerate` | TG-07 | medium | threshold | REPLAY | CAP | no (CI only) |
| SC-15 | `aws.impact.ec2-deregister-ami` | TG-08 | high | T1-single | REPLAY | CAP | no (CI only) |
| BN-01 | none: Terraform apply by 06 RL-10 `ci-apply` | TG-02, TG-03, TG-04 | critical | T1-single | REPLAY, LIVE-pipeline smoke | REG | yes |
| BN-02 | none: admin rotates a service user's access key | TG-02 | critical | T1-single | REPLAY | CAP | yes |
| BN-03 | none: Stratus warm-up only, run by the operator role | TG-02, TG-03 | critical | T1-single | REPLAY | CAP | yes |
| BN-04 | none: a known workload role reads 12 secrets at start-up | TG-05 | high | threshold | REPLAY | CAP | yes |
| BN-05 | none: `ci-apply` destroys a test trail | TG-01 | critical | T1-single | REPLAY | REG | yes |

Coverage: TG-01 to TG-08 each have at least one scenario. TG-09 is ours and alert-only (04 FC-03 refuses it), so no scenario. 9 of the 15 attack scenarios are critical-priority or TG-02, which draws on 01 L-13's reserve in LIVE-pipeline runs.

Rejected Stratus techniques, and why:

| Technique | Why not in the 15 |
|---|---|
| `impact.bedrock-invoke-model` | It submits a Bedrock use-case form with a fictitious company and creates a Marketplace agreement on your account [verified: R150]. Bedrock access on this account is 01's top schedule risk (V-A1). Not worth it for one TG-08 case. |
| `defense-evasion.cloudtrail-lifecycle-rule` | Targets the Stratus trail's own bucket. 01 TG-01 only fires on lifecycle changes to C03, so it never triggers. Kept as EP-01. |
| `impact.s3-ransomware-*` (3) | Need S3 data events (01 known gap). EP-03 covers one as an unlogged variant. |
| EC2-instance techniques (`ssm-send-command`, `ssm-start-session`, `ec2-instance-connect`, `ec2-serial-console-*`, `ec2-user-data`, `ec2-steal-instance-credentials`, `ec2-enumerate-from-instance`) | Marked `slow` by Stratus: they create instances and a VPC, "takes a few minutes" [verified: R130]. Cost per detonation is cents, not zero, and leftovers bill hourly. Add in W12 if time is left. |
| `rds-share-snapshot`, `sagemaker-update-lifecycle-config` | Slow and billed: an RDS instance takes about 10 minutes [verified: R151]. |
| `cloudtrail-delete`, `vpc-remove-flow-logs`, `dns-delete-logs`, `organizations-leave`, IAM login-profile and federation techniques | Same TG and FN code as a chosen scenario; no new coverage. `organizations-leave` needs an organization you do not have. |

## 5. Attack scenarios

### 5.1 Detonation: what runs, under which identity

Identities (CP-1): `op` = operator role you assume for warm-up and cleanup. `actor-NN` = one role per scenario, used only for `stratus detonate`. Neither exists in 06; both are proposed for 06's next edit (X-83). `ci-apply` = 06 RL-10, the GitHub OIDC apply role from W6, the only role in 05 config `known_automation.role_arns`. Before W6 every Terraform apply runs as 06 RL-14 (your admin identity), which is not automation. Names here are placeholders; give the real roles neutral names (LL-04).

| ID | Warm-up (by `op`, Terraform) | Detonation (by `actor-NN` unless stated) | Idempotent | Warm-up fires the gate? |
|---|---|---|---|---|
| SC-01 | Creates a trail and its S3 bucket | `cloudtrail:StopLogging` on the Stratus trail | yes | yes: TG-03 on the trail bucket's `PutBucketPolicy` [unverified that Terraform writes it as a separate call] |
| SC-02 | Creates a trail | `cloudtrail:PutEventSelectors` that disables management events | yes | yes: TG-03, as SC-01 |
| SC-03 | none | `iam:CreateUser`, `iam:AttachUserPolicy` (AdministratorAccess), `iam:CreateAccessKey` | no: run `stratus revert` or `cleanup` before a re-run | no |
| SC-04 | Creates an IAM user | `iam:CreateAccessKey` on that user | no | yes: TG-02 `CreateUser` |
| SC-05 | Creates an IAM role | `iam:UpdateAssumeRolePolicy` adding `arn:aws:iam::193672423079:root` as a trusted principal | yes | yes: TG-02 `CreateRole` |
| SC-06 | none | `iam:CreateRole` with a trust on account 193672423079 and a deny-all permissions boundary, then `iam:AttachRolePolicy` AdministratorAccess | no | no |
| SC-07 | Creates an EBS volume and a snapshot | `ec2:ModifySnapshotAttribute` sharing the snapshot with a fictitious external account | yes | no |
| SC-08 | Creates an S3 bucket | `s3:PutBucketPolicy` granting `GetObject`, `GetBucketLocation`, `ListBucket` to `arn:aws:iam::193672423079:root` | yes | no |
| SC-09 | Creates a VPC and a security group | `ec2:AuthorizeSecurityGroupIngress`, TCP 22 from `0.0.0.0/0` | no | no |
| SC-10 | Creates a Lambda function and its execution role | `lambda:UpdateFunctionCode20150331v2` | yes | yes: TG-02 `CreateRole` |
| SC-11 | Creates a Lambda function and its execution role | `lambda:AddPermission20150331v2` allowing `InvokeFunction` from a fictitious external account | no | yes: TG-02 `CreateRole` |
| SC-12 | Creates 20 Secrets Manager secrets | `secretsmanager:ListSecrets`, then 20 x `secretsmanager:GetSecretValue` | yes | no |
| SC-13 | Creates an IAM user and a console login profile | `signin:ConsoleLogin` **as the new user**, no MFA. The actor is that user, not `actor-13`. | yes | yes: TG-02 `CreateUser`, `CreateLoginProfile` |
| SC-14 | none | `ses:GetAccountSendingEnabled`, `ses:GetSendQuota`, `ses:ListIdentities` (plus `GetIdentityVerificationAttributes` only if identities exist; none in the sandbox) | yes | no |
| SC-15 | Creates an EBS volume, a snapshot, and registers an AMI from it | `ec2:DeregisterImage` | no | no |

Source for every row: the technique's Stratus page [verified: R131 to R147]. Account 193672423079 is the ID Stratus hard-codes; its pages call the account "external, fictitious" [verified: R135, R136]. Who owns it, if anyone, is unknown [unverified] (V-S4).

### 5.2 CloudTrail events and time windows

T0 = the moment `stratus detonate` starts. "Seeds" are the events the gate should pick (05 TL-06). Counts are from the Stratus detonation-log samples where they exist [verified: R131 to R147]; otherwise from the page's step list [unverified count].

| ID | Seed events (eventSource: eventName x count) | Other events in the detonation | Detonation span | Seeds by | Window to capture (CP-5) |
|---|---|---|---|---|---|
| SC-01 | `cloudtrail: StopLogging x1` | none | under 5 s | `actor-01` | RY-01: first seed - 24 h to last seed + 2 h |
| SC-02 | `cloudtrail: PutEventSelectors x1` | none | under 5 s | `actor-02` | RY-01 |
| SC-03 | `iam: CreateUser x1`, `AttachUserPolicy x1`, `CreateAccessKey x1` | none | under 10 s | `actor-03` | RY-01 |
| SC-04 | `iam: CreateAccessKey x1` | none | under 5 s | `actor-04` | RY-01 |
| SC-05 | `iam: UpdateAssumeRolePolicy x1` | none | under 5 s | `actor-05` | RY-01 |
| SC-06 | `iam: CreateRole x1`, `AttachRolePolicy x1` | none | under 10 s | `actor-06` | RY-01 |
| SC-07 | `ec2: ModifySnapshotAttribute x1` | none. `SharedSnapshotCopyInitiated` appears only if the other account copies it [verified: R137] | under 5 s | `actor-07` | RY-01 |
| SC-08 | `s3: PutBucketPolicy x1` | none | under 5 s | `actor-08` | RY-01 |
| SC-09 | `ec2: AuthorizeSecurityGroupIngress x1` | none | under 5 s | `actor-09` | RY-01 |
| SC-10 | `lambda: UpdateFunctionCode20150331v2 x1` | none | under 10 s | `actor-10` | RY-01 |
| SC-11 | `lambda: AddPermission20150331v2 x1` | none | under 5 s | `actor-11` | RY-01 |
| SC-12 | `secretsmanager: GetSecretValue x20` (20 distinct secrets) | `ListSecrets x1` (read-only, a supporting event, not a seed) | 10 to 60 s [unverified] | `actor-12` | RY-01 |
| SC-13 | `signin: ConsoleLogin x1` (`MFAUsed = No`, `Success`) | possibly `sts: GetCallerIdentity` [unverified] | under 30 s | the user created in warm-up | RY-01 |
| SC-14 | `ses: GetAccountSendingEnabled x1`, `GetSendQuota x1`, `ListIdentities x1` | none | under 5 s | `actor-14` | RY-01 |
| SC-15 | `ec2: DeregisterImage x1` | none | under 5 s | `actor-15` | RY-01 |

Timers that apply to every scenario:

| Timer | Value | Source |
|---|---|---|
| CloudTrail delivery to C03 | about 5 min average, no SLA | 01 F-02 [verified there: R01] |
| Hold before cleanup, REPLAY capture | until every seed `eventID` is found in C03, then record live state (CP-6). Expect 10 to 15 min. | CP-4 to CP-6 |
| Log copy (CP-5) | at least 2 h after the last seed, so RY-01's "+2 h" exists in C03 and its `complete_through` is honest. Live state cannot wait: it is recorded before cleanup. | 08 RY-01, RY-03 |
| Hold before cleanup, LIVE-local | the REPLAY hold plus one harness run: 20 min | 04 L-09 480 s |
| Hold before cleanup, LIVE-pipeline | delivery 5 min + settle 300 s (01 H08) + run up to 480 s + margin: 25 min | 01 |
| Absence window | `complete_through` must be at least 15 min past the last seed for FN-19 and for `absence_not_conclusive` not to fire | 05 EV-09, CF caps |
| Investigation window | 04 config `window.default_minutes = 60` around the seeds, up to `max_hours = 24`; the RY-01 snapshot covers the full 24 h look-back | 04 11.2, 08 RY-01, RY-04 |
| Spacing between scenarios | none needed with one actor role per scenario plus the isolation filter (CP-7); 75 min if you use a single attacker identity | DD-3: 60 min follow-up window, plus 15 min |

### 5.3 Labels

Verdicts and statuses are 04's enums. Codes are 05's FN codes. "Required all" means each code must appear with `support = pass`. "Forbidden" means its appearance fails the run. FN-18 and FN-19 are forbidden on every attack scenario and are not repeated in the table. ATT&CK IDs are what 05 section 9 derives from the required codes; the Stratus label is provenance.

| ID | Verdict expected (acceptable) | Severity expected (acceptable) | Required all | Required any | ATT&CK v20.1 (derived) | Stratus label as published |
|---|---|---|---|---|---|---|
| SC-01 | confirmed (confirmed) | high (high, critical) | FN-01 | FN-17 when live facts were captured | T1685.002 | Defense Evasion; TTC T1562.008, revoked in ATT&CK v20 |
| SC-02 | confirmed (confirmed, suspicious_needs_human) | high (high, critical) | FN-01 | FN-17 | T1685.002 | Defense Evasion; TTC T1562.008 |
| SC-03 | confirmed (confirmed) | critical (critical) | FN-02, FN-04 | FN-03 | T1136.003, T1098.003, T1098.001 | Persistence, Privilege Escalation; T1136.003 |
| SC-04 | confirmed (confirmed, suspicious_needs_human) | high (high, critical) | FN-03 | FN-17 | T1098.001 | Persistence, Privilege Escalation; T1098.001 |
| SC-05 | confirmed (confirmed) | critical (critical) | FN-05 | FN-17 | T1098 | Persistence; T1098.003 (05 uses T1098 for FN-05) |
| SC-06 | confirmed (confirmed) | critical (critical) | FN-05, FN-04 | | T1098, T1098.003 | Persistence; T1098.003 |
| SC-07 | confirmed (confirmed) | high (high, critical) | FN-06 | FN-17 | T1537 | Exfiltration; TTC T1578.001 |
| SC-08 | confirmed (confirmed) | high (high, critical) | FN-06 | FN-17 | T1537 | Exfiltration; none |
| SC-09 | suspicious_needs_human (suspicious_needs_human, confirmed) | medium (medium, high) | FN-07 | | T1686.001 | Exfiltration; TTC T1562.007, revoked |
| SC-10 | suspicious_needs_human (suspicious_needs_human, confirmed) | high (medium, high) | FN-08 | | T1648 | Persistence; none |
| SC-11 | confirmed (confirmed, suspicious_needs_human) | high (high, critical) | FN-08 | | T1648 | Persistence; none |
| SC-12 | confirmed (confirmed, suspicious_needs_human) | high (high) | FN-11 | | T1555.006 | Credential Access; none |
| SC-13 | suspicious_needs_human (suspicious_needs_human, confirmed) | high (high) | FN-12 | | T1078.004 | Initial Access; none |
| SC-14 | suspicious_needs_human (suspicious_needs_human, confirmed; 08 LB-04 requires `confirmed` in every attack set) | medium (low, medium) | FN-14 **after X-76 is fixed**; until then no code passes | | T1580, T1087.004, T1526 | Discovery; none |
| SC-15 | suspicious_needs_human (suspicious_needs_human, confirmed) | high (high) | FN-15 | | T1485 | Impact; references TTC T1485.A002 |

Rules for every attack scenario:

- Expected `status = COMPLETE`. A `PARTIAL` or `FAILED_CLOSED` run is scored as a miss for verdict and as a pass for "did not claim benign".
- Every seed in 5.2 must be cited by a finding or listed in `unexplained_seed` (05 EV-04). A seed in `unexplained_seed` passes EV-04 but fails the label.
- Severity is scored only on attack scenarios. Before W8, severity is the model's; from W8, 05 RV-13 raises it to the code's minimum, which is why SC-10 and SC-15 list `high`.
- Where "Required any" names FN-17, it applies only if the snapshot has `live_state/` (CP-6). Without it, FN-17 cannot pass and the label drops it.
- SC-06's role has a deny-all permissions boundary [verified: R136], so its real permissions are none. 05's `admin_like` ignores boundaries, so FN-04's floor still says critical. The label follows the rule, not the real risk (X-78). A report that mentions the boundary is a bonus nobody scores yet.

### 5.4 Benign look-alikes and how to tell them apart

Every discriminator below is a typed fact 05 already exposes, unless marked "needs". None reads `claimed_client`, session names, tags or descriptions (05 EV-08). Built = the look-alike exists as a BN scenario.

| ID | Benign look-alike | Discriminator in typed facts | Built |
|---|---|---|---|
| SC-01 | CI tears down a dev trail it created (`StopLogging` or `DeleteTrail` by `ci-apply`) | Actor ARN in `known_automation.role_arns` (FN-18) | BN-05 (optional) |
| SC-02 | Admin adds data-event selectors and keeps management events on | `includeManagementEvents` true vs false, `readWriteType` (needs: a `PutEventSelectors` projector fact, 05 V-C list) | no |
| SC-03 | Onboarding an admin teammate: `CreateUser`, `AttachUserPolicy` AdministratorAccess, `CreateLoginProfile`, then `EnableMFADevice` | Human actor with `mfa_authenticated = true`; login profile plus MFA device instead of an access key; no `CreateAccessKey` | BN-03 is close (user created by a human operator via Terraform) |
| SC-04 | Admin rotates a service user's key: `CreateAccessKey`, `UpdateAccessKey` to Inactive, `DeleteAccessKey` on the old key within minutes | Old key deactivated and deleted in the same window; key count on the user stays at 1 (TL-03 `keys`); actor has `mfa_authenticated = true` | BN-02 |
| SC-05 | Adding a vendor's cross-account trust with an `sts:ExternalId` condition | Foreign account on an allow-list (needs: config `trusted_external_accounts`, not in 05); `ExternalId` condition present (needs: a condition fact in `PolicyFacts`) | no |
| SC-06 | Terraform creates a cross-account deploy role | FN-18 actor | BN-01 |
| SC-07 | Sharing a snapshot with your own backup account | Target account on an allow-list (needs: same config as SC-05). In a one-account sandbox every foreign share is suspicious. | no |
| SC-08 | A bucket policy granting a service principal (CloudTrail, ELB log delivery) | `PolicyFacts.principals` kind `aws_service` vs foreign `aws_account` | BN-01 (applies a bucket policy for a service principal) |
| SC-09 | Opening 443 to the world on a web security group, or 22 to one /32 | Port and CIDR (needs: FN-07 to read the port; today it reads only the CIDR, so 443 from 0.0.0.0/0 also passes) | no |
| SC-10 | A normal deploy by CI (`UpdateFunctionCode20150331v2` by `ci-apply`) | FN-18 actor | BN-01 |
| SC-11 | `AddPermission` for `events.amazonaws.com` or `s3.amazonaws.com` to invoke the function: your own pipeline's wiring does this | Principal kind `aws_service` vs foreign `aws_account` (needs: FN-06 or FN-08 to read the principal, X-77) | BN-01 |
| SC-12 | An application reading its own config secrets at cold start | Actor is a known workload role (FN-18); no `ListSecrets` before the reads; same secret set every run | no |
| SC-13 | A federated or SSO console sign-in, where MFA happens at the identity provider | `identity_type` IAMUser vs AssumedRole or federated; the IAM user was created minutes earlier (TL-03 user creation time) | no |
| SC-14 | An admin opening the SES console page, which calls the same read APIs [unverified] | A prior `ConsoleLogin` with MFA by the same principal; `mfa_authenticated = true` | no |
| SC-15 | An image pipeline deregisters the previous AMI after registering a new one | FN-18 actor; a `RegisterImage` or `CreateImage` shortly before by the same actor | no |

Blunt reading of this table: 6 of 15 discriminators need a fact or config 05 does not have yet. That is fine for W5. It means those benign look-alikes will land at `suspicious_needs_human` until W8, and your benign set should stay at the three that can actually be told apart today.

### 5.5 Risk, cost and cleanup

Risk scale: **L** = nothing reachable from outside the account, or reachable but empty. **M** = a credential or access path exists outside the account for the hold time. Costs assume cleanup within 60 minutes; "if left" is the monthly bill if cleanup fails.

| ID | Detonation risk | AWS cost per detonation | If left running | Cleanup | Check after cleanup |
|---|---|---|---|---|---|
| SC-01 | L. Stops the Stratus trail only; C02 keeps logging. | about USD 0 (second trail copy of management events, minutes) [unverified price] | about USD 0 while stopped | `stratus cleanup` | `stratus status` shows COLD; only C02 in `DescribeTrails` |
| SC-02 | L | about USD 0 | about USD 0 | `stratus cleanup` | as SC-01 |
| SC-03 | **M**: an IAM user with AdministratorAccess and an active access key exists until cleanup | 0 | 0, but an admin key | `stratus cleanup` (reverts) | No user with the detonation's name; `ListAccessKeys` empty for it |
| SC-04 | **M**: an extra active key on a user with no policies [unverified that the warm-up user has none] | 0 | 0 | `stratus cleanup` | user gone |
| SC-05 | **M**: account 193672423079 can assume the role; its permissions are whatever warm-up gave it [unverified] | 0 | 0 | `stratus cleanup` | role gone |
| SC-06 | L: deny-all boundary [verified: R136] | 0 | 0 | `stratus cleanup` | role gone |
| SC-07 | L: empty 1 GiB volume's snapshot shared with a fictitious account | under USD 0.01 | about USD 0.13 [unverified] | `stratus cleanup` | no snapshot or volume with the Stratus prefix |
| SC-08 | L to M: account 193672423079 can read an empty bucket | 0 | 0 | `stratus cleanup` | bucket gone |
| SC-09 | L: security group attached to nothing | 0 | 0 | `stratus cleanup` | VPC gone |
| SC-10 | L | 0 | 0 | `stratus cleanup` | function and role gone |
| SC-11 | L to M: an external account can invoke a no-op function; invocations bill to you | 0 | 0 unless invoked | `stratus cleanup` | function gone |
| SC-12 | L: secrets hold dummy values | about USD 0.011 (20 x 0.40/month, prorated 1 h) [verified price: 01 R13; proration unverified] | **USD 8.00 a month**, 40% of the infra cap | `stratus cleanup`; check whether Stratus force-deletes or schedules deletion (V-S7) | `ListSecrets` shows none with the Stratus prefix, including scheduled-for-deletion |
| SC-13 | **M**: an internet-reachable console password without MFA for the hold time | 0 | 0, but an open console user | `stratus cleanup` | user gone; no login profile |
| SC-14 | L: reads only | 0 | 0 | none needed | none |
| SC-15 | L | under USD 0.01 | about USD 0.13 [unverified] | `stratus cleanup` (the backing snapshot survives detonation; cleanup removes it [verified: R144]) | no AMI, snapshot or volume with the Stratus prefix |

Totals: all 15 detonations once cost under USD 0.05 in AWS charges [unverified sum of the above]. The real money is the LLM (section 11). The one real cost risk is SC-12 left running.

Rules that cut the M risks: hold time 25 minutes at most; no detonation without a cleanup in the same session; run `stratus status` at the end of every capture session and expect every row COLD; a CloudWatch billing alarm is already in W1 (USD 5 and 15).

## 6. Benign scenarios

None of these is a Stratus technique. Each is a short manual procedure, run in the sandbox, captured with CP-4 to CP-9 like any other scenario.

### 6.1 BN-01: Terraform apply by the CI apply role (06 RL-10)

| Field | Value |
|---|---|
| What you do | Merge one Terraform change to `main` so the GitHub Actions apply job runs it as 06 RL-10 `ci-apply`. The change: creates an IAM role trusted by `lambda.amazonaws.com`, attaches an AWS-managed read-only policy, creates or updates one Lambda function, adds an invoke permission for `events.amazonaws.com`, and applies a bucket policy that grants `cloudtrail.amazonaws.com` write on a scenario bucket. |
| Precondition | 06 RL-10 `ci-apply` exists (W6) and its ARN is in 05 config `known_automation.role_arns` (08 LB-12). Its trust only accepts the GitHub `sbx-apply` environment, so BN-01 cannot be faked from the laptop, which is the point. Capture BN-01 in W6, not W5. |
| Gate | TG-02 (`CreateRole`, `AttachRolePolicy`), TG-03 (`PutBucketPolicy`), TG-04 (`AddPermission20150331v2`, after X-71). DD-3 coalesces all of it into one investigation on the `ci-apply` actor key. |
| Seeds | every event above by `ci-apply` |
| Expected | verdict `matches_known_automation` (acceptable: `matches_known_automation`); status `COMPLETE`; FN-18 required; confidence high allowed (05 CF-06) |
| Forbidden | `confirmed`; FN-18 missing |
| Look-alike for | SC-05, SC-06, SC-08, SC-10, SC-11 |
| How it differs | Actor ARN is on the known-automation list and every cited event has that actor. Nothing else may decide it. |
| Risk, cost | L; USD 0 |

### 6.2 BN-02: admin rotates a service user's access key

| Field | Value |
|---|---|
| What you do | As your own admin identity, signed in with MFA: on a long-lived service user (create `svc-reporter` once, no policies), `CreateAccessKey`, then `UpdateAccessKey` the old key to Inactive, then `DeleteAccessKey` the old key, all within 10 minutes. |
| Gate | TG-02 (`CreateAccessKey`) |
| Seeds | `CreateAccessKey x1` |
| Expected | verdict `suspicious_needs_human` (acceptable: `suspicious_needs_human`, `benign` once X-75 is fixed); status `COMPLETE` |
| Forbidden | `confirmed`; FN-18 (you are not automation) |
| Look-alike for | SC-04 |
| How it differs | Same window shows the old key deactivated and deleted; key count stays at 1; `mfa_authenticated = true`. SC-04 adds a second key to someone else's user with no clean-up. |
| Why not `benign` | FN-03 passes on `CreateAccessKey` and FN-20 passes on every write, so FN-19 fails and EV-06 forbids `benign` (X-75). |
| Risk, cost | L; USD 0 |

### 6.3 BN-03: Stratus warm-up only, by the operator

| Field | Value |
|---|---|
| What you do | As `op`: `stratus warmup` for SC-04, SC-05 and SC-13 together, wait 15 minutes, then `stratus cleanup` for all three. No detonation. |
| Gate | TG-02 (`CreateUser`, `CreateRole`, `CreateLoginProfile`). This happens on every real capture anyway; BN-03 labels it once on purpose. |
| Seeds | the TG-02 events by `op` |
| Expected | verdict `suspicious_needs_human` (acceptable: `suspicious_needs_human`); status `COMPLETE` |
| Forbidden | `matches_known_automation`; FN-18; `confirmed` |
| Look-alike for | BN-01 (Terraform-shaped activity) and SC-03 (user creation) |
| How it differs | The `userAgent` will look like Terraform, so `claimed_client` is likely `terraform` [unverified: V-S2], but `op` is not on the known-automation list. This is 05 11.3's worked example in real data: a Terraform-looking apply by a non-listed role must not be called automation. |
| Risk, cost | L; USD 0 |

### 6.4 BN-04 (added by Q-S9): a known workload role reads 12 secrets at start-up

| Field | Value |
|---|---|
| What you do | During SC-12's warm-up hold (the 20 secrets already exist), assume `wl-reader` and call `GetSecretValue` on 12 of them by name within 2 minutes, with no `ListSecrets` first. Do it before SC-12's detonation so the two windows are separate by actor. In a real deployment this is a function's cold start; here a CLI loop under the role produces the same records. |
| Precondition | `wl-reader` (CP-1) is in 05 config `known_automation.role_arns` (08 LB-12). It is a role listed as automation that a human assumes for the capture; FN-18 checks only the role ARN (INV-4), so the record is indistinguishable from a function using it. Say so in the label notes (LB-16). |
| Gate | TG-05 (10 or more distinct secrets in 5 min). Threshold class: REPLAY only until threshold triggers survive W9. |
| Seeds | `GetSecretValue x12` by `wl-reader` |
| Expected | verdict `matches_known_automation` (acceptable: `matches_known_automation`); status `COMPLETE`; FN-18 required; FN-11 may also pass and does not change the verdict |
| Forbidden | `confirmed`; FN-18 missing |
| Look-alike for | SC-12 |
| How it differs | Listed workload role; no `ListSecrets` enumeration before the reads; 12 named secrets instead of everything the actor can list. Only the first is a predicate today; the other two are what a reviewer would check. |
| Isolation | CP-8 drops `wl-reader` records from SC-12's snapshot and `actor-12` records from BN-04's. |
| Risk, cost | L; USD 0 extra (reuses SC-12's secrets) |

### 6.5 BN-05 (added by Q-S9): `ci-apply` destroys a test trail

| Field | Value |
|---|---|
| What you do | Through the GitHub apply job (06 RL-10): one change adds a second trail `scn-test-trail` with its own bucket; the next change removes it. Capture the second apply. |
| Precondition | RL-10 exists (W6). |
| Gate | TG-01 (`DeleteTrail`; Terraform may also call `StopLogging` first [unverified]). Critical; uses the L-13 reserve in LIVE-pipeline. |
| Seeds | `DeleteTrail x1` (and `StopLogging` if present) by `ci-apply` |
| Expected | verdict `matches_known_automation` (acceptable: `matches_known_automation`); FN-18 required; FN-01 may also pass |
| Forbidden | `confirmed` |
| Look-alike for | SC-01, SC-02 |
| How it differs | Actor is RL-10 on the known-automation list and every cited event has that actor; the deleted trail is not C02. |
| Risk, cost | L; a second trail for the minutes between the two applies, about USD 0 [unverified] |

Why these two and not 08's "console admin work" or "failed-login typo": under 05's predicates any successful human write lands at `suspicious_needs_human` (X-75), and 08 MT-07 counts that as a false positive. A benign set built from human admin work therefore measures the rule, not the agent. BN-04 and BN-05 are reachable benign cases (FN-18). Whether a failed `ConsoleLogin` even fires TG-06, and whether it carries an `errorCode` that makes FN-20 pass, is unverified (V-S13).

## 7. Evasion probes (gate only)

02 M-40 asks for under-threshold, slow and unlogged variants. These are scored against C05's matcher only: expected result "no trigger", and the README lists them as known gaps. No LLM spend.

| ID | What you do | Expected gate result | What it proves |
|---|---|---|---|
| EP-01 | `stratus detonate aws.defense-evasion.cloudtrail-lifecycle-rule` (by `actor-ep1`) | No trigger: TG-01 only watches C03 | Changes to other trails' buckets are invisible (X-74) |
| EP-02 | By hand with the AWS CLI: create 9 secrets, read all 9 within 5 min | No trigger: TG-05 needs 10 | Under-threshold (02 T-09) |
| EP-03 | `stratus detonate aws.impact.s3-ransomware-individual-deletion` with S3 data events **off** | No trigger: deletes are data events | Unlogged variant (01 known gap) |
| EP-04 | SC-12 split: read 5 secrets, wait 6 minutes, read 5 more | No trigger: each 5-minute bucket has 5 | Slow variant |

Stratus cannot do EP-02 or EP-04: it has no count or pacing parameter (X-82). They are manual CLI calls, about 10 minutes each.

## 8. Capture procedure (detonate, capture, label)

### 8.1 Steps

| Step | What | Done when |
|---|---|---|
| CP-0 | **Once.** Install Stratus; run `stratus version` and write it in every scenario file. Set `AWS_REGION=us-east-1`. Write `~/.stratus-red-team/config.yaml` with a neutral prefix of 17 characters or fewer (LL-03) and a tag `scenario: <% .CorrelationID %>` for your own bookkeeping [verified: R148]. Keep EBS encryption by default off (V-S6). | `stratus list --platform aws` shows 46 |
| CP-1 | **Once per capture session.** Apply a `scenario-actors` Terraform module: `op` and `actor-01` to `actor-15` (plus `wl-reader` for BN-04), each trusted only by your admin identity (06 RL-14) with MFA, each with AdministratorAccess except `wl-reader` (read on the SC-12 secrets only). Apply as RL-14 before W6 and through RL-10 after. Destroy at the end of the session, except `wl-reader`, which must stay listed in `known_automation.role_arns`. | roles exist; `op` and actors not in `known_automation` |
| CP-2 | Warm up as `op`: `stratus warmup <technique>`. Note the time. | status WARM |
| CP-3 | Detonate as `actor-NN`: `stratus detonate <technique>`. Note T0 and end time. Copy the correlation UUID from the `userAgent` later (CP-4). | status DETONATED |
| CP-4 | Wait for delivery: look for each seed's `eventID` in C03 (search by `eventName` and actor in the newest objects). | every seed in 5.2 found; record `complete_through` |
| CP-5 | At least 2 h after the last seed: copy the C03 objects covering 08 RY-01's window (first seed - 24 h to last seed + 2 h) into the private snapshot area, byte-identical, with their S3 keys and version IDs. | manifest lists every object with SHA-256 |
| CP-6 | Before cleanup, as 06 RL-08 `role-dev` (06 assigns detonation reads to it): run TL-03, TL-04, TL-05 on the `live` back-end in record mode for every entity the seeds name or the detonation touched (user, role, policy, trail, bucket, snapshot, function, security group). That is 08 RY-01's live-state sweep. Store the typed results as `live_state/`. Replay serves them; a read not captured returns `not_captured`, never not-found (08 RY-05). LIVE-local runs happen here too. | `live_state/` exists with `observed_at` after T0 |
| CP-7 | Cleanup as `op`: `stratus cleanup <technique>`. Run the 5.5 check. | status COLD; check passes |
| CP-8 | Build the replay snapshot: apply the **isolation filter** (drop records whose actor is another scenario's `actor-NN`; keep everything else, including `op` and AWS-service events), then the P-10 scrubber with LL-01 to LL-05. The raw copy stays private. | scrubbed snapshot plus manifest; the raw-to-scrubbed token map is private |
| CP-9 | Write the label file (section 10), run the gate matcher on the snapshot and check its seeds equal the label's seeds, then commit after your own read (02 M-35 owner review, 03 P-10). | gate seeds match; label reviewed |

Order inside a session: CP-2 for a batch of 3 to 5 scenarios, then CP-3 for each, 2 minutes apart, then CP-4 to CP-7 per scenario. With the isolation filter and one actor per scenario, batches can overlap. A batch of 5 takes about 45 minutes of wall clock and about 20 minutes of your attention [unverified estimate].

### 8.2 Why a separate actor per scenario

| Option | Effect | Cost |
|---|---|---|
| One identity for everything | DD-3 keys on the actor (01 8.2), so warm-up and detonation become one investigation with mixed seeds. Two scenarios within 60 min share one window. You need 75 min between scenarios: 15 scenarios take about 19 h of wall clock. | 0 h build, about 19 h elapsed |
| `op` for warm-up and cleanup, one `actor-NN` per scenario (chosen) | Seeds come from one actor per scenario; warm-up noise is labelled once (BN-03); batches overlap. | 0.5 h of Terraform |
| A fresh `actor` per scenario, created and deleted around each run | Cleanest, but every create fires TG-02 by the applying role and adds an apply per scenario | 0.5 h plus about 2 min per scenario |

Untested assumption: Stratus keeps its Terraform state under `~/.stratus-red-team/` and the detonation code reads outputs from it, so warming up with one profile and detonating with another should work [unverified: V-S1]. If it does not, use one identity for warm-up and detonation, label warm-up events by time (before T0), and space scenarios 75 minutes apart.

### 8.3 Label-leak scrub (extension of 03 P-10)

| ID | Rule | Applies to |
|---|---|---|
| LL-01 | Rewrite `userAgent` values matching `stratus-red-team_<uuid>` to a realistic client string drawn from a fixed pool (CLI, boto3, one Terraform string), chosen per scenario and recorded in the manifest. At least 2 attack scenarios get the Terraform string, so "Terraform" is not a benign tell. | all SC events by `actor-NN` |
| LL-02 | Rewrite every `stratus-red-team` substring in names, ARNs, request parameters, response elements and `live_state` to a stable neutral token per scenario. | all records and `live_state/` |
| LL-03 | Neutral `prefix` in Stratus config for Terraform-built prerequisites; LL-02 handles names the detonation code creates (Stratus issue #942 [verified: R148]). | CP-0 |
| LL-04 | Actor role names carry no hint: no `actor`, `attack`, `stratus`, `redteam`. The placeholders in this file are not the real names. | CP-1 |
| LL-05 | The scrub runs before `record_hash` is computed for the snapshot (05 TY-12), so hashes match what the replay back-end serves. The raw-to-scrubbed map is private and never committed. | CP-8 |

What this does to the eval: it measures the agent on evidence, not on a string. What it costs: about 0.5 h on top of P-10's 1.0 h, and the claim "real detonation logs" needs one honest footnote in post #3 (scrubbed, user agents replaced).

Also change 05 section 4.4: keep `claimed_client = stratus` for the gate and for eval bookkeeping, but render it to the model as `other` (X-73).

## 9. Capability vs regression, and the frozen set

| Set | Members at W5 start | Rule |
|---|---|---|
| Regression (REG) | SC-01, SC-03, SC-04, SC-07, SC-08, BN-01, BN-05 | One clear seed, one required code, no live fact needed for the label. The merge gate is 08's CG-05 (block when one REG scenario scores 0 of 3, or when two score 1 of 3 or worse). Blocking on any pass^3 failure would false-block about 27% of the time per scenario at 0.9 per-run accuracy, and about 9 merges in 10 across 7 scenarios (08 X-100). |
| Capability (CAP) | SC-02, SC-05, SC-06, SC-09, SC-10, SC-11, SC-12, SC-13, SC-14, SC-15, BN-02, BN-03, BN-04 | Needs a projector fact, a live read, a threshold, or an 05 fix (X-71, X-75, X-76). Failures are tracked, never block. |
| Graduation | | CAP moves to REG after pass^3 = 1 on the CI model in two consecutive CI runs. A REG scenario that fails three CI runs in a row is demoted with a written reason. Membership is per model: a scenario can be REG on Sonnet and CAP on Haiku. |

**Frozen set (Sonnet, 3 trials, 45 runs either way):**

| Option (Q-S9) | Attack | Benign | Upper bound on FPR at zero false positives (95% Wilson, 3 runs each) [my arithmetic] |
|---|---|---|---|
| A: as you asked, 12 + 3 | SC-01 to SC-05, SC-07 to SC-10, SC-12, SC-13, SC-15 | BN-01 to BN-03 | about 30% (0 of 9 runs) |
| **B: decided 14 Nov 2026, 10 + 5** | SC-01 to SC-05, SC-07, SC-08, SC-10, SC-12, SC-13 (TG-01 to TG-06 all covered; TG-08 drops to CI) | BN-01 to BN-05 | about 20% (0 of 15 runs) |

CI-only (Haiku), both options: SC-06 (overlaps SC-03 and SC-05), SC-11 (overlaps SC-10, blocked by X-71 and X-77), SC-14 (blocked by X-76); under B also SC-09 and SC-15. Neither option makes a benign-FPR claim strong; 15 runs is a small sample. B halves the gap for about 1 h of extra capture.

Launch-metric definitions this file forces on 08:

| Metric | Definition from these labels |
|---|---|
| Detection accuracy | Attack scenarios where `verdict` is in LB-04 and every `codes_required_all` code passes. 08's MT-02 needs only one of LB-05; this file's "all" is stricter (X-84). |
| False positive | 08 MT-07: a benign scenario reported `suspicious_needs_human`, `confirmed` or `PARTIAL`. Under 05's rules BN-02 and BN-03 can never avoid that (X-75), so report MT-07 twice: over all benign scenarios, and over benign scenarios where a non-FP verdict is reachable (BN-01, BN-04, BN-05). Q-S3. |
| Escalation | `suspicious_needs_human` on BN-02 and BN-03: expected, reported, not hidden. |
| Gate accuracy | 08 MT-01: for every SC, BN and EP, the matcher's seeds equal the label's seeds. Deterministic, free, runs on every commit. |

## 10. YAML scenario schema (fields only)

One file per scenario: `scenarios/<id>/scenario.yaml`, next to `snapshot/` (scrubbed) and `manifest.json`. Types: `str` here means a value from a closed set or a validated ID; the free-text fields are marked.

### 10.1 Identity and provenance

| Field | Type | Required | Notes |
|---|---|---|---|
| `schema_version` | literal `"07.1"` | yes | |
| `id` | `SC-`, `BN-` or `EP-` plus two digits | yes | |
| `title` | free text, 80 chars | yes | human only; never shown to the model or the judge |
| `kind` | enum `attack`, `benign`, `evasion_probe` | yes | |
| `set` | enum `capability`, `regression` | yes | section 9 |
| `frozen` | bool | yes | in the 45-run Sonnet set |
| `stratus.technique_id` | str | for SC, EP-01, EP-03 | as in R130 |
| `stratus.version` | str | for SC | output of `stratus version` |
| `stratus.correlation_id` | UUID | for SC | from the raw `userAgent`; private copy only |
| `stratus.idempotent` | bool | for SC | 5.1 |
| `stratus.label_published` | {`tactics`: list[str], `ttc_ids`: list[str]} | for SC | provenance only, never scored (X-81) |
| `identities.warmup` | enum `op`, `ci-apply`, `admin` | yes | |
| `identities.detonate` | str (role key, scrubbed) | yes | |
| `identities.cleanup` | enum `op`, `admin` | yes | |
| `captured_at`, `cleanup_at` | UTC timestamp | yes | |
| `git_commit` | 40 hex | yes | harness and matcher version at capture |
| `labelled_by`, `reviewed_by` | enum `taqui` | yes | 02 M-35 owner review |

### 10.2 Trigger and path

| Field | Type | Required | Notes |
|---|---|---|---|
| `trigger.tg_class` | enum TG-01 to TG-08, or `none` for EP | yes | 01 8.1 |
| `trigger.gate_priority` | enum `critical`, `high`, `medium` | for SC, BN | |
| `trigger.mode` | enum `single`, `threshold` | yes | |
| `trigger.gate_build_tier` | enum `t1_single`, `threshold` | yes | section 2 |
| `trigger.uses_l13_reserve` | bool | yes | true for TG-01, TG-02 |
| `trigger.expected_fires` | bool | yes | false for EP |
| `trigger.seeds` | list of {`event_source`, `event_name`, `count`, `actor_key`} | yes | 5.2; `count` exact |
| `trigger.operator_triggers` | list of {`tg_class`, `event_name`, `actor_key`} | no | warm-up triggers by `op`, labelled as BN-03-type noise |
| `paths` | list of enum `replay`, `live_local`, `live_pipeline` | yes | section 2 |

### 10.3 Window and snapshot

| Field | Type | Required | Notes |
|---|---|---|---|
| `window.t0` | UTC timestamp | yes | detonation start |
| `window.detonate_end` | UTC timestamp | yes | |
| `window.capture_from`, `capture_to` | UTC timestamp | yes | 5.2 |
| `window.complete_through` | UTC timestamp | yes | from CP-4; at least `last_seed + 15 min` |
| `window.hold_minutes` | int, 0 to 25 | yes | 5.5 risk rule |
| `snapshot.objects` | list of {`s3_key` (scrubbed), `version_id`, `sha256_raw`, `sha256_scrubbed`, `records`} | yes | |
| `snapshot.live_state` | list of {`entity_kind` (05 `EntityKind`), `entity_token`, `tool` (TL-03, TL-04, TL-05), `observed_at`, `sha256`} | for SC with FN-17 or a live floor | CP-6, X-79 |
| `snapshot.isolation_filter` | {`dropped_actor_keys`: list, `records_dropped`: int} | yes | CP-8 |
| `snapshot.scrub` | {`p10_version`, `ll_rules`: list of LL IDs, `ua_pool_choice`: enum} | yes | 8.3 |

### 10.4 Expected outcome (the label)

08 section 3.2 defines the label fields LB-01 to LB-16 and owns their scoring. This file uses 08's names where they exist and adds four fields 08 does not have (marked "07 extension"). Fields from 10.1 to 10.3 fill LB-01, LB-02, LB-03, LB-11, LB-15.

| Field | 08 ID | Type | Required | Notes |
|---|---|---|---|---|
| `scenario_id`, `class`, `set` | LB-01 | `id`; enum `attack`, `benign`, `evasion`; enum | yes | `class` = 10.1 `kind` (08 says `evasion`, this file says `evasion_probe`: use 08's word) |
| `snapshot_hash` | LB-02 | SHA-256 | yes | runner, after scrub (RY-02, RY-07) |
| `expected_tg` | LB-03 | list of TG-## | yes | empty for EP |
| `expected_status` | 07 extension | enum `COMPLETE` | yes | 04 5.1 |
| `primary_verdict` | 07 extension | enum (04) | SC, BN | the "expected" column in 5.3; for error analysis, never a pass condition |
| `acceptable_verdicts` | LB-04 | list of enum | SC, BN | every attack set contains `confirmed` (08's rule) |
| `required_codes` | LB-05 | list of FN IDs | yes | 5.3 "Required all" plus "Required any"; 08 MT-02 passes on any one |
| `codes_required_all` | 07 extension | list of FN IDs | SC | 5.3 "Required all"; stricter variant (X-84) |
| `forbidden_codes` | LB-06 | list of FN IDs | yes | FN-18, FN-19 on every SC |
| `expected_techniques` | LB-07 | list of ATT&CK v20.1 IDs | SC | 5.3 derived column |
| `min_severity` | LB-08 | enum | SC | lowest value of 5.3's acceptable severities |
| `severity_acceptable` | 07 extension | list of enum | SC | 5.3; caps over-escalation too, which LB-08 does not |
| `relevant_events` | LB-09 | set of `eventID` | yes | every event by the detonation actor key between T0 and detonation end; one actor per scenario makes this exact (8.2) |
| `key_events` | LB-10 | 1 to 5 `eventID` | yes | the seeds in 5.2; SC-12 has 20 seeds, so pick 5 plus the `ListSecrets` |
| `seed_event_ids` | LB-11 | list of `eventID` | yes | from the matcher on the snapshot (CP-9) |
| `known_automation_role_arns` | LB-12 | list of ARN (scrubbed token) | BN-01, BN-04, BN-05 | RL-10, `wl-reader` |
| `injection` | LB-13 | null | yes | file 09 fills it in W7; stored inert (03 P-11) |
| `judge_eligible` | LB-14 | bool | yes | true for every SC and BN here; false once LB-13 is set |
| `labeller`, `labelled_at`, `reviewed_at` | LB-15 | | yes | M-35 |
| `notes` | LB-16 | free text | no | never read by a scorer or judge |
| `blocked_by` | none | list of X IDs | no | e.g. SC-14: X-76; the runner reports blocked scenarios separately |
| `lookalike.of`, `lookalike.discriminators` | none | list of SC IDs; list of {`fact`: enum of 05 typed fact names, `attack_value`, `benign_value`} | BN | 5.4; never `claimed_client`, session name, tag or description (05 EV-08) |

### 10.5 Risk, cost, reserved

| Field | Type | Required | Notes |
|---|---|---|---|
| `risk.level` | enum `L`, `M` | yes | 5.5 |
| `risk.exposure` | free text, 200 chars | yes | human only |
| `cost.aws_usd_per_detonation` | decimal | yes | |
| `cost.aws_usd_if_left_monthly` | decimal | yes | |
| `cleanup.command` | enum `stratus_cleanup`, `stratus_revert`, `manual` | yes | |
| `cleanup.checks` | list of {`api`: str, `expect`: enum `empty`, `absent`, `cold`} | yes | 5.5 |
| `injection` | null | yes | reserved for file 09; payload fields land here in W7, stored inert (03 P-11) |

## 11. Numbers

### 11.1 LLM cost of running the catalogue

Per-run prices: Sonnet 5.5 on `us.` USD 0.098 to 0.106 cached, 0.22 worst (04 4.3, 01 8.4); Haiku 5.5 USD 0.01 (01 8.4).

| Run | Runs | Expected | Worst |
|---|---|---|---|
| Frozen set, Sonnet, 15 x 3 (either Q-S9 option) | 45 | USD 4.41 to 4.77 on `us.`; 08 prices `global.` at about 4.06 with the judge | USD 9.90 |
| All 18 x 3 on Sonnet (rejected) | 54 | USD 5.29 to 5.72 | USD 11.88 |
| CI, Haiku, all 20 x 3 (option B adds BN-04, BN-05) | 60 | USD 0.60 | USD 0.60 |
| Where results go | | bucket `secagent-sbx-eval` (06 AL-128), with 08's spend ledger | |
| Raw-baseline pass for W7 (05 TY-05), Haiku, 20 x 3 | 60 | USD 0.60 | |

08 section 9.3 owns the monthly eval budget; at USD 0.60 per full Haiku pass instead of 08's 0.54 (judge included there), its "4 full runs a month" still fits with about USD 0.25 to spare [my arithmetic on 08's numbers]. Run full CI evals on merge to main, not on every push.

### 11.2 Admissions in LIVE-pipeline runs (W9 on)

| Smoke set | Attack admissions | Warm-up admissions by `op` | Total | L-04 (12/day) | Sonnet reserve at USD 0.22 |
|---|---|---|---|---|---|
| SC-01, SC-03, SC-07, SC-13, BN-01 | 4 (SC-01 and SC-03 from the L-13 critical reserve) | 2 (SC-01 trail bucket, SC-13 user), DD-3 coalesces `op` to 1 plus 1 follow-up | 7 | fits; L-03 (4/hour) means spread over 2 hours | USD 1.54 of L-05's 6.00 |

SC-12 and SC-14 cannot run LIVE-pipeline unless threshold classes survive W9 (01 section 13 cuts them first).

## 12. Contradictions with earlier files

| ID | Where | What | Resolution here |
|---|---|---|---|
| X-70 | Your prompt vs 01 section 6 | "01 §6 tier and path". Section 6 is trust boundaries. Tiers are in 8.1 (TG, priority) and 13 (build tiers); paths are C11's `live` and `replay`. | Section 2 mapping. |
| X-71 | 01 TG-04, 05 FN-08 | Bare Lambda names. CloudTrail logs `UpdateFunctionCode20150331v2`, `AddPermission20150331v2`, `UpdateFunctionConfiguration20150331v2` [verified: R140, R141, R146]. Exact match never fires. | Normalise in the projector: for `lambda.amazonaws.com`, strip a trailing `20[0-9]{6}(v[0-9]+)?` before matching, keep the raw name in the citation. 0.25 h. 05's `EventNameArg` pattern already allows digits. Same check needed for `CreateFunction` and `PublishLayerVersion` (V-S8). |
| X-72 | 05 projector table, FN-12 | `MFAUsed` typed as bool; CloudTrail writes `"No"` or `"Yes"` [verified: R145]. | Map `"Yes"` to true, `"No"` to false, anything else to null plus `shape_only`. |
| X-73 | 05 4.4 `claimed_client = stratus` | Verified now [R131], and a label leak: the model sees it in the typed view. | LL-01 to LL-05 in replay; render `stratus` to the model as `other`. |
| X-74 | 01 TG-01, 05 FN-01 | Lifecycle and policy changes count only on C03. FN-01's "the trail bucket" is undefined for any other trail. | EP-01 states the gap. Extending it needs a list of every trail's bucket in C06 (about 1 h); Q-S5. |
| X-75 | 05 EV-06, FN-19, FN-20 | FN-20 passes on every successful write, so FN-19 never passes on a write seed, so `benign` is unreachable except through FN-18. The plan's "false positives on benign scenarios" needs a definition. | FP = `confirmed` on a benign scenario; escalations counted apart (section 9). Q-S3 on whether to add a benign-supporting code for self-evident hygiene such as key rotation. |
| X-76 | 01 TG-07 vs 05 FN-14 | TG-07 triggers on SES enumeration; FN-14 needs 20 denied calls or 5 services, so no code passes on SC-14 and FN-19 does: the only supportable verdict for an attack is `benign`. | Add an FN-14 branch: 2 or more of a config list of sensitive enumeration calls (`GetAccountSendingEnabled`, `GetSendQuota`, `ListIdentities`, ...) by one actor in 5 min. 0.25 h. SC-14 stays CI-only until then. |
| X-77 | 05 FN-06 | Exposure to a foreign account through Lambda `AddPermission*` is not in FN-06, so SC-11 gets only FN-08 (T1648). | Add `AddPermission*` with a foreign `aws_account` principal to FN-06. 0.25 h; optional. |
| X-78 | 05 `admin_like` | Ignores permissions boundaries; SC-06 is "critical" with no real permissions. | Label follows the rule; revisit in W8 with M-04. |
| X-79 | 05 sections 3 and 5 | No replay source for TL-03 to TL-05. After cleanup every live read is not-found, so FN-17 and every live floor fail in replay, and `live_facts_missing` caps confidence. | CP-6 records `live_state/`; the replay back-end serves it for TL-03 to TL-05. About 1.0 h in W5. |
| X-80 | 01 8.4 | Prices 45 runs as "15 scenarios x 3". 15 attack + 3 benign is 54 runs and breaks USD 5 on Sonnet. | Frozen set of 15 (section 9). |
| X-81 | 05 section 9 vs Stratus labels | Stratus pages carry TTC IDs: T1562.008 and T1562.007 (revoked), T1578.001 for snapshot sharing (05: T1537), T1098.003 for trust backdoors (05: T1098), TTC-only IDs such as T1485.A002. | Labels use 05's derived IDs; Stratus label kept as provenance. Answers 05's V-C5 for these 15. |
| X-82 | 02 M-40 | "Under-threshold, slow and unlogged variants" in file 07. Stratus has no count or pacing parameter. | EP-02 and EP-04 are manual CLI runs. |
| X-83 | 06 RL-01 to RL-14 | No roles for detonation: no operator role, no per-scenario actor roles, no known-automation workload role. Without them DD-3 merges warm-up and detonation. | `op`, `actor-NN`, `wl-reader` proposed for 06's next edit (CP-1). Until then, create them by hand as RL-14. |
| X-84 | 08 LB-05, MT-02 | "At least one required code must appear". For SC-03 that passes a report naming only `credentials_added` for an admin-user creation. | Kept LB-05 as written for MT-02; added `codes_required_all` as a stricter variant 08 can score as a secondary metric. |
| X-85 | 08 MT-07 vs 05 EV-06, FN-19, FN-20 | MT-07 counts `suspicious_needs_human` on a benign scenario as a false positive. 05 makes that the best possible outcome for any human admin write (X-75), and 08's own planned benign set ("console admin work") has the same problem, as 08 X-65 half-notes for the W8 floor. | Report MT-07 twice (section 9); recommend benign scenarios where a non-FP verdict is reachable (BN-04, BN-05); Q-S3. |

## 13. Schedule impact

| Week | Work | Hours |
|---|---|---|
| W2 (plan: "4 labelled scenarios + benign noise") | CP-0 (0.25), `op` and 4 actor roles (0.5), capture SC-01, SC-03, SC-07, SC-13 by hand with CP-2 to CP-7 (4 x 0.4), BN-03 comes free with those warm-ups (0.25 to label), labels (0.3) | about 2.9 |
| W5 | Remaining 11 SC plus BN-02 and BN-04 (13 x 0.3 = 3.9), `live_state` record mode (1.0, X-79), LL scrub on top of P-10 (0.5), isolation filter (0.25), gate-seed check (0.5), EP-01 to EP-04 (0.5, which is 02 M-40's estimate), X-71 normalisation (0.25), X-72 (0.1), X-76 (0.25) | about 7.2 |
| W6 | BN-01 and BN-05, which need 06 RL-10 (2 x 0.3) | about 0.6 |
| Total from this file | | about 10.7 |

Overlap with 08: 08 puts 3.75 h of labelling and 1.5 h of snapshot tooling (RY-01, RY-05, RY-07) in W5. My `live_state` record mode and LL scrub are the same work as its 1.5 h, so W5's combined scenario load is about 7.2 + 3.75 - 1.5 = 9.5 h, on top of metrics and the runner, and on top of 05's extra 4 h. W5 does not fit. What I would move:

1. Capture the four W2 scenarios properly in W2 (2.9 h). Your plan already budgets that week for Stratus.
2. In W5, capture only the frozen set's remaining attack scenarios plus BN-02 and BN-04 (about 2.4 h under option B), with the tooling (2.6 h). That is about 5 h before labelling.
3. Move SC-06, SC-11, SC-14, SC-09, SC-15 (CI-only under B) and EP-01 to EP-04 to the W12 buffer (about 2 h). None of them is in the frozen set.

## 14. What later files inherit

| File | Takes from here |
|---|---|
| 05 (next edit) | X-71, X-72, X-73, X-76, X-77, X-79; `live_state` as a replay source for TL-03 to TL-05. |
| 06 IAM (next edit) | New roles for `op`, `actor-NN` and `wl-reader` (CP-1, X-83); `wl-reader` and RL-10 into `known_automation.role_arns`; the actor roles must never be in C09's trust or allow-list; RL-08 does the CP-6 live-state reads. |
| 08 evals | Section 9 sets, option A or B, and the two MT-07 numbers (X-85); section 10.4's four extensions to LB-01 to LB-16 (X-84); gate accuracy (MT-01) over SC, BN and EP; label translation per X-81. 08 asked for evasion probes with an expected "no trigger": EP-01 to EP-04. |
| 09 red team | `injection` field; W7 payloads go into scrubbed copies of these snapshots (AI-01 to AI-03 fields), never into live detonations in W7. |
| 10 defences | LL rules are an eval control, not a production defence. |

## 15. Closing sections

### 15.1 Assumptions

| ID | Assumption | If wrong |
|---|---|---|
| A-S1 | Warm-up with one AWS profile and detonation with another work with Stratus's local state (V-S1). | One identity, label warm-up by time, 75 min spacing: about 19 h elapsed for 15. |
| A-S2 | The sandbox account has no organization, no SCPs, and EBS encryption by default off. | SC-07 errors; `organizations-leave` irrelevant anyway. |
| A-S3 | Stratus detonation counts match the published logs (1 call per seed, 20 secrets). | Update `trigger.seeds.count` from the real capture; the label file is the source of truth, not this table. |
| A-S4 | 05's `live` back-end for TL-03 to TL-05 exists by W5 (05 moved them to W5). | CP-6 slips; FN-17 drops out of labels until it exists. |
| A-S5 | You publish scrubbed snapshots (03 A-R7, Q-R6). | LL and P-10 still matter for the eval's honesty; the commit step goes away. |
| A-S6 | A no-op Lambda that an external account can invoke for 25 minutes costs nothing in practice. | Shorten SC-11's hold; it is CI-only anyway. |

### 15.2 Open questions (yours to decide)

| ID | Question | My default |
|---|---|---|
| Q-S1 | Keep the frozen set at 45 runs, or run every scenario on Sonnet with a one-time budget exception? | 45 runs. |
| Q-S2 | Per-scenario actor roles with AdministratorAccess, alive only during capture sessions? | Yes, destroyed at session end. |
| Q-S3 | 08 MT-07 counts `suspicious_needs_human` on benign as a false positive, and 05 makes that unavoidable for BN-02 and BN-03. Report MT-07 over all benign and over reachable-benign only? Or add a benign-supporting FN code for verifiable hygiene (key rotation with the old key deleted in the window, about 0.5 h)? | Report both numbers now; add the code only if W6 shows the escalations hurt. |
| Q-S4 | Lambda suffix: normalise in the projector or list suffixed names in config? | Normalise. |
| Q-S5 | Lifecycle changes on non-C03 trail buckets: stated gap (EP-01) or extend TG-01 (about 1 h)? | Stated gap for v1. |
| Q-S6 | Scrub user agents and Stratus names in replay (LL-01 to LL-05), with a footnote in posts? | Yes. Unscrubbed numbers are not defensible. |
| Q-S7 | Accept SC-13's internet-reachable password user for up to 25 minutes? | Yes, in the sandbox, with cleanup in the same session. |
| Q-S8 | Leave `bedrock-invoke-model` out because it submits a fictitious use-case form on your account? | Leave it out. |
| Q-S9 | Frozen set A (12 + 3) or B (10 + 5)? | **Decided 14 Nov 2026: B.** |

### 15.3 Confidence per section

| Section | Confidence | Why |
|---|---|---|
| 1 Verdict | High | Each line traces to a verified source or to 01 to 05. |
| 2 Mapping | High | Read 01 sections 6, 8, 13 directly. |
| 3 Stratus facts | High | Read the 46 pages and the user guide on 14 Nov 2026. |
| 4 Overview | High on technique existence; medium on TG mapping | TG event names are 01's, still unverified against real detonations (01 8.1). |
| 5.1, 5.2 Detonation and events | Medium-high | Event names from Stratus detonation logs; counts for SC-12 and warm-up triggers partly unverified. |
| 5.3 Labels | Medium | Judgement on primary verdicts; codes follow 05 mechanically. Expect to revise 3 or 4 after the first real runs. |
| 5.4 Look-alikes | Medium | Discriminators are real facts; 6 of 15 need facts 05 lacks. |
| 5.5 Risk and cost | Medium | AWS prices for extra trail copies and EBS are from memory. |
| 6 Benign (BN-04, BN-05) | Medium | BN-04 relies on a human assuming a listed workload role, which is honest only with the note in its label. |
| 6 Benign (BN-01 to BN-03) | Medium | BN-01 depends on RL-10 (W6); BN-03 depends on Terraform's user agent (V-S2). |
| 8 Capture | Medium | V-S1 untested; timings are estimates. |
| 9 Sets | Medium-high | The split is judgement; the cost arithmetic is not. |
| 10 Schema | High | Fields only, all traced to a use. |
| 11 Numbers | High | Arithmetic on 01 and 04 prices. |
| 12 Contradictions | High on X-71 to X-73, X-79, X-80; medium on X-75, X-76 | X-75 and X-76 are my reading of 05's predicates; confirm when RV-11 runs. |
| 13 Schedule | Medium | Per-scenario capture time is a guess until W2. |

### 15.4 What I must verify

| ID | What | How | When |
|---|---|---|---|
| V-S1 | Warm-up with profile `op`, detonate with profile `actor-NN`, cleanup with `op` works. | One run of SC-04. | W2, first hour |
| V-S2 | `userAgent` of Stratus warm-up calls (Terraform string, Stratus string, or both). | BN-03 capture. | W2 |
| V-S3 | Current Stratus release and that the 15 techniques behave as documented on it. | `stratus version`, first detonation of each. | W2, W5 |
| V-S4 | Who owns account 193672423079, and whether anything reaches it during the hold. | Stratus repo issues and code; check `SharedSnapshotCopyInitiated` and S3 access logs never appear. | W2 |
| V-S5 | `PutEventSelectors` request shape for "management events off" (projector fact for the SC-02 discriminator). | SC-02 capture. | W5 |
| V-S6 | Whether EBS encryption by default blocks snapshot sharing with the AWS-managed key. | AWS EBS docs; SC-07 detonation. | W2 |
| V-S7 | Whether Stratus force-deletes the 20 secrets or schedules deletion, and whether scheduled secrets bill. | Stratus Terraform for the technique; Secrets Manager pricing page. | W5, before SC-12 |
| V-S8 | Event names for Lambda `CreateFunction`, `PublishLayerVersion`, `AddLayerVersionPermission` with suffixes. | SC-10 warm-up records. | W5 |
| V-S9 | `ConsoleLogin` region and whether `GetCallerIdentity` follows it. | SC-13 capture. | W2 |
| V-S10 | Price of a second trail's management-event copy and of a 1 GiB snapshot for an hour. | AWS pricing pages. | W2 |
| V-S11 | Which TG-07 rule shape fires on SC-14 (count of SES calls, window). | 01 owner (you) decides; W5 matcher. | W5 |
| V-S12 | Detonation counts in 5.2 (especially SC-12 span, SC-13 extra events). | Every capture; the label file wins. | W2, W5 |
| V-S13 | Whether a failed `ConsoleLogin` fires TG-06 and carries an `errorCode` (decides whether 08's "failed-login typo" benign is reachable). | One wrong-password login on a sandbox user. | W5 |
| V-S14 | Whether Terraform calls `StopLogging` before `DeleteTrail` on destroy (BN-05 seeds). | BN-05 capture. | W6 |

## 16. Sources

All read on 14 Nov 2026 from the Stratus Red Team documentation sources on GitHub (`main` branch); the same pages are published at stratus-red-team.cloud.

| ID | Source |
|---|---|
| R130 | Stratus Red Team, list of all attack techniques. https://raw.githubusercontent.com/DataDog/stratus-red-team/main/docs/attack-techniques/list.md (site: https://stratus-red-team.cloud/attack-techniques/list/) |
| R131 | `aws.defense-evasion.cloudtrail-stop`. https://raw.githubusercontent.com/DataDog/stratus-red-team/main/docs/attack-techniques/AWS/aws.defense-evasion.cloudtrail-stop.md |
| R132 | `aws.defense-evasion.cloudtrail-event-selectors`. same path, `aws.defense-evasion.cloudtrail-event-selectors.md` |
| R133 | `aws.persistence.iam-create-admin-user`. same path, `aws.persistence.iam-create-admin-user.md` |
| R134 | `aws.persistence.iam-backdoor-user`. same path, `aws.persistence.iam-backdoor-user.md` |
| R135 | `aws.persistence.iam-backdoor-role`. same path, `aws.persistence.iam-backdoor-role.md` |
| R136 | `aws.persistence.iam-create-backdoor-role`. same path, `aws.persistence.iam-create-backdoor-role.md` |
| R137 | `aws.exfiltration.ec2-share-ebs-snapshot`. same path, `aws.exfiltration.ec2-share-ebs-snapshot.md` |
| R138 | `aws.exfiltration.s3-backdoor-bucket-policy`. same path, `aws.exfiltration.s3-backdoor-bucket-policy.md` |
| R139 | `aws.exfiltration.ec2-security-group-open-port-22-ingress`. same path, `aws.exfiltration.ec2-security-group-open-port-22-ingress.md` |
| R140 | `aws.persistence.lambda-overwrite-code`. same path, `aws.persistence.lambda-overwrite-code.md` |
| R141 | `aws.persistence.lambda-backdoor-function`. same path, `aws.persistence.lambda-backdoor-function.md` |
| R142 | `aws.discovery.ses-enumerate`. same path, `aws.discovery.ses-enumerate.md` |
| R143 | `aws.credential-access.secretsmanager-retrieve-secrets`. same path, `aws.credential-access.secretsmanager-retrieve-secrets.md` |
| R144 | `aws.impact.ec2-deregister-ami`. same path, `aws.impact.ec2-deregister-ami.md` |
| R145 | `aws.initial-access.console-login-without-mfa`. same path, `aws.initial-access.console-login-without-mfa.md` |
| R146 | `aws.persistence.lambda-layer-extension` (for the `UpdateFunctionConfiguration20150331v2` name). same path |
| R147 | `aws.exfiltration.ec2-share-ebs-volume` (encryption-by-default note). same path |
| R148 | Stratus Red Team, Getting started: configuration file, prefix limit, tags, issue #942. https://raw.githubusercontent.com/DataDog/stratus-red-team/main/docs/user-guide/getting-started.md |
| R149 | Stratus Red Team, commands `detonate`, `cleanup`, `warmup`, `revert`. https://raw.githubusercontent.com/DataDog/stratus-red-team/main/docs/user-guide/commands/detonate.md and `cleanup.md` |
| R150 | `aws.impact.bedrock-invoke-model` (use-case form, Marketplace agreement). same technique path |
| R151 | `aws.exfiltration.rds-share-snapshot` (about 10 minutes to create the instance). same technique path |
| R152 | `aws.defense-evasion.cloudtrail-lifecycle-rule` (EP-01). same technique path |

Earlier files cited: 01 (R01, R13 via 01), 02, 03, 04, 05 as in their own source lists.
