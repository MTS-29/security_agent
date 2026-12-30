"""Run the whole harness (replay tools, ledger, loop) on the scenario snapshots with a scripted model.

This checks the wiring on real data. It does NOT test detection: the answer is scripted.
Run from the repo root:  python agent/run_fake.py
"""
import re
import sys

from llm import FakeLLM, reply
from loop import investigate
from mcp_client import McpTools

CODES = {"SC-01": ["logging_tampered"],
         "SC-03": ["cloud_account_created", "privilege_escalated", "credentials_added"],
         "SC-07": ["resource_shared_or_exposed"], "SC-08": ["resource_shared_or_exposed"]}
LEAK = re.compile(r"arn:aws|(AKIA|ASIA)[A-Z0-9]{12}|(?<![0-9a-f])\d{12}(?![0-9a-f])")


def run(sid):
    tools = McpTools(sid)
    seeds = [f"E{i + 1}" for i in range(len(tools.seed_events()))]
    answer = {"verdict": "confirmed", "severity": "high", "confidence": "high",
              "summary": "Scripted wiring check.",
              "findings": [{"code": code, "events": seeds} for code in CODES[sid]]}
    llm = FakeLLM([reply(("ct_search_events", {})),
                   reply(*[("ct_get_event", {"event_id": ref}) for ref in seeds]),
                   reply(("submit_report", answer))])
    out = investigate(llm, tools)
    tools.close()
    seen = " ".join(block.get("text", "") for m in llm.requests[-1][0].messages for block in m.blocks)
    leak = LEAK.search(seen)
    cited = len({e for f in out["report"]["findings"] for e in f["events"]}) if out["report"] else 0
    ok = out["status"] == "COMPLETE" and cited == len(seeds) and not leak
    print(f"{sid} {'OK  ' if ok else 'FAIL'} status={out['status']} reason={out['reason']} "
          f"seeds={len(seeds)} cited={cited} events_shown={out['usage'] and out['events_seen']} "
          f"leak={leak.group() if leak else 'none'}")
    return ok


if __name__ == "__main__":
    results = [run(sid) for sid in (sys.argv[1:] or CODES)]
    sys.exit(0 if all(results) else 1)
