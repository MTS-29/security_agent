"""Run the harness on the labelled scenarios with a real model (Gemini) and compare with the labels.

Run from the repo root:  python agent/run_gemini.py            (all of them)
                         python agent/run_gemini.py SC-01      (one)
"""
import json
import sys
from pathlib import Path

from gemini import MODEL, GeminiLLM
from loop import investigate
from mcp_client import McpTools


def score(report, expected):
    """Verdict and finding codes only; severity and techniques are printed, not scored."""
    if not report or "verdict" not in report:
        return False
    codes = {f["code_id"] for f in report["findings"]}
    need_all = set(expected["codes_required_all"])
    need_any = set(expected["required_codes"]) - need_all
    return (report["verdict"] in expected["acceptable_verdicts"] and need_all <= codes
            and (not need_any or bool(codes & need_any)) and not codes & set(expected["forbidden_codes"]))


def trace(messages):
    """Print what the model asked for and what came back (refs only, safe to share)."""
    calls = {}
    for m in messages:
        for b in m.blocks:
            if b["kind"] == "tool_call":
                calls[b["call_id"]] = f"{b['name']} {json.dumps(b['arguments'])}"
            elif b["kind"] == "tool_result":
                note = b["text"]
                if b["status"] == "ok":
                    data = json.loads(note)
                    note = f"{len(data['events'])} events {[e['ref'] for e in data['events']][:8]}"
                print(f"      {calls.get(b['call_id'], b['name'])} -> {b['status']}: {note[:80]}")


class Recorder:
    def __init__(self, llm):
        self.llm, self.messages = llm, []

    def complete(self, request):
        self.messages = request.messages
        response = self.llm.complete(request)
        self.messages = request.messages + [response.message]
        return response


def run(sid, llm):
    expected = json.loads((Path("scenarios") / sid / "scenario.yaml").read_text())["expected"]
    llm.error = None
    recorder = Recorder(llm)
    with McpTools(sid) as tools:
        out = investigate(recorder, tools)
    report = out["report"] or {}
    passed = out["status"] == "COMPLETE" and score(report, expected)
    codes = [f["code_id"] for f in report.get("findings", [])]
    print(f"{sid} {'PASS' if passed else 'MISS'} status={out['status']} reason={out['reason']} "
          f"verdict={report.get('verdict')} severity={report.get('severity')} codes={codes} "
          f"techniques={report.get('technique_ids')} calls={out['usage']['llm_calls']} "
          f"in={out['usage']['input_tokens']} out={out['usage']['output_tokens']}")
    if report.get("summary"):
        print(f"      {report['summary']}")
    if not passed:
        trace(recorder.messages)
        last = [b for b in recorder.messages[-1].blocks if b["kind"] in ("tool_call", "text")]
        print(f"      last reply: {json.dumps(last)[:400]}")
    if llm.error:
        print(f"      last API error: {llm.error}")
    return passed


if __name__ == "__main__":
    client = GeminiLLM()
    print(f"model: {MODEL}")
    results = [run(sid, client) for sid in (sys.argv[1:] or sorted(p.parent.name for p in Path("scenarios").glob("*/scenario.yaml")))]
    print(f"{sum(results)}/{len(results)} passed")
