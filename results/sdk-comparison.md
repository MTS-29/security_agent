# SDK comparison (1 Jan 2027, gemini-3.1-flash-lite, 6 cases, 3 runs)

Own loop: 11/18 runs, 2/6 cases pass all 3, mean 8081 input tokens
OpenAI Agents SDK 0.30.0: 11/18 runs, 3/6 cases pass all 3, mean 9098 input tokens
No measurable quality difference. Decision: keep the own loop for its token and time budgets and forced wrap-up.
Claude Agent SDK not run: no Claude access (Bedrock daily token quota is zero).
