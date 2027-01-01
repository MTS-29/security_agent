"""Eval runner: every labelled scenario several times, one summary (design/08, simplified).

Run from the repo root:  python agent/run_eval.py                  (all scenarios, 3 runs each)
                         python agent/run_eval.py --runs 1 SC-01   (quick check)
                         python agent/run_eval.py --engine openai  (OpenAI Agents SDK instead of our loop)

Saves the numbers (no model text, no log content) to results/runs/<UTC time>.json.
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from gemini import MODEL, GeminiLLM
from loop import investigate
from mcp_client import McpTools
from run_gemini import score

# USD per million tokens (input, output), list prices checked 1 Jan 2027. Token counts are
# from the model that ran, so for another model the cost is only an estimate.
PRICES = {"haiku-5.5": (0.10, 0.50), "haiku-4.5": (1.00, 5.00)}
SAFE = ("suspicious_needs_human", "confirmed")


def one_run(sid, llm, expected, engine=investigate):
    with McpTools(sid) as tools:
        out = engine(llm, tools)
    report = out["report"] or {}
    return {"scenario": sid, "kind": expected["class"], "status": out["status"], "reason": out["reason"],
            "passed": out["status"] == "COMPLETE" and score(report, expected),
            "verdict": report.get("verdict"), "codes": [f["code_id"] for f in report.get("findings", [])],
            "input_tokens": out["usage"]["input_tokens"], "output_tokens": out["usage"]["output_tokens"]}


def summarize(rows):
    cases = {}
    for r in rows:
        cases.setdefault(r["scenario"], []).append(r)
    mean = {k: sum(r[k] for r in rows) / len(rows) for k in ("input_tokens", "output_tokens")}
    done = [r for r in rows if r["status"] == "COMPLETE"]
    return {
        "runs": len(rows),
        "passed_runs": sum(r["passed"] for r in rows),
        "cases": {sid: {"passed": sum(r["passed"] for r in rs), "runs": len(rs),
                        "verdicts": [r["verdict"] or r["reason"] for r in rs]}
                  for sid, rs in sorted(cases.items())},
        "passed_every_run": sorted(s for s, rs in cases.items() if all(r["passed"] for r in rs)),
        "harmless_called_confirmed": sum(r["kind"] == "benign" and r["verdict"] == "confirmed" for r in done),
        "attacks_cleared": sum(r["kind"] == "attack" and r["verdict"] not in SAFE for r in done),
        "incomplete_runs": len(rows) - len(done),
        "mean_tokens": {k: round(v) for k, v in mean.items()},
        "usd_per_alert": {name: round((mean["input_tokens"] * i + mean["output_tokens"] * o) / 1e6, 5)
                          for name, (i, o) in PRICES.items()},
    }


def show(s, runs):
    print()
    for sid, c in s["cases"].items():
        print(f"{sid}  {c['passed']}/{c['runs']}  {', '.join(map(str, c['verdicts']))}")
    print(f"\nRuns passed: {s['passed_runs']}/{s['runs']}")
    print(f"Cases passing all {runs} runs: {len(s['passed_every_run'])}/{len(s['cases'])} "
          f"{' '.join(s['passed_every_run'])}")
    print(f"Harmless called confirmed: {s['harmless_called_confirmed']}   "
          f"Attacks cleared: {s['attacks_cleared']}   Incomplete runs: {s['incomplete_runs']}")
    print(f"Mean tokens: {s['mean_tokens']['input_tokens']} in, {s['mean_tokens']['output_tokens']} out")
    print("Estimated USD per alert: " + ", ".join(f"{n} {v}" for n, v in s["usd_per_alert"].items()))


def main(argv=None, root=Path("."), llm=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("scenarios", nargs="*")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--engine", choices=("own", "openai"), default="own")
    args = parser.parse_args(argv)
    ids = args.scenarios or sorted(p.parent.name for p in (root / "scenarios").glob("*/scenario.yaml"))
    if args.runs < 1 or not ids:
        raise SystemExit("Need at least one scenario and one run.")
    engine = investigate
    if args.engine == "openai":
        import sdk_openai                               # optional dependency, requirements-compare.txt
        engine, llm = sdk_openai.investigate, llm or sdk_openai.client()
    llm = llm or GeminiLLM()
    rows = []
    for n in range(1, args.runs + 1):
        for sid in ids:
            expected = json.loads((root / "scenarios" / sid / "scenario.yaml").read_text())["expected"]
            rows.append(one_run(sid, llm, expected, engine))
            print(f"run {n} {sid} {'PASS' if rows[-1]['passed'] else 'MISS'} {rows[-1]['verdict']}", flush=True)
    summary = summarize(rows)
    now = datetime.now(timezone.utc)
    out = root / "results" / "runs" / f"{now:%Y%m%dT%H%M%SZ}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"model": MODEL, "engine": args.engine, "time": now.isoformat(), "summary": summary, "runs": rows},
                              indent=2) + "\n")
    show(summary, args.runs)
    print(f"Saved {out}")


if __name__ == "__main__":
    main()
