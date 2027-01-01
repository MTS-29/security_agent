Gemini baseline, 30 Dec 2026 (gemini-3.1-flash-lite, lab writes removed, 3 runs)
Passed: 1/4, 1/4, 1/4
SC-01 passes 3/3
SC-03 confirmed 3/3, never reports cloud_account_created
SC-07 suspicious_needs_human 3/3, correct code
SC-08 0/3: once called known automation, twice invalid output
Limit: attack scenarios only, no harmless cases yet

With known-automation check and iam_get_principal (30 Dec, 3 runs): 1/4, 2/4, 1/4
SC-08: suspicious_needs_human with FN-06 3/3, no false all-clear, no invalid output
SC-03: all three codes 3/3, verdict suspicious_needs_human 3/3
SC-07: confirmed 1/3, otherwise suspicious_needs_human

First harmless cases (30 Dec, 3 runs, before fixes)
BN-02 key rotation: passed 2/3, wrongly confirmed 1/3
BN-05 CI role stops test trail: 0/3 (needs human 2, confirmed 1)
BN-05 run 2: right verdict rejected by validator, model then said confirmed

Verdict rules added to the system prompt (30 Dec, 3 runs, 6 cases): 3/6, 3/6, 3/6
BN-02 3/3, BN-05 3/3, SC-01 3/3, no benign case called confirmed
SC-03 confirmed 3/3 but cloud_account_created now missing
SC-07 0/3, SC-08 0/3: still suspicious_needs_human
Rules were written knowing these cases

Cost per alert (estimate from 18 Gemini runs: 9,097 input, 209 output tokens)
At list price: Haiku 5.5 about USD 0.001, Haiku 4.5 about USD 0.010 per alert
