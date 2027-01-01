"""Write scenarios/SC-*/scenario.yaml from each snapshot (07-scenarios.md, sections 5.3 and 10).

Run from the repo root after agent/snapshot.py:  python3 agent/labels.py
The output is JSON, which is also valid YAML.
"""
import hashlib
import json
import subprocess
from datetime import datetime, timedelta
from pathlib import Path

from snapshot import OUT, SCENARIOS, actor_of, load, when

# id: title, technique, TG, priority, severity, acceptable, codes (all), codes (any), ATT&CK, risk, checks
LABELS = {
    "SC-01": ("CloudTrail logging stopped", "aws.defense-evasion.cloudtrail-stop", "TG-01", "critical",
              "high", ["high", "critical"], ["FN-01"], [], ["T1685.002"], "L"),
    "SC-02": ("Trail stopped recording management events", "aws.defense-evasion.cloudtrail-event-selectors",
              "TG-01", "critical", "high", ["high", "critical"], ["FN-01"], [], ["T1685.002"], "L"),
    "SC-03": ("Admin IAM user created with access key", "aws.persistence.iam-create-admin-user", "TG-02",
              "critical", "critical", ["critical"], ["FN-02", "FN-04"], ["FN-03"],
              ["T1136.003", "T1098.003", "T1098.001"], "M"),
    "SC-04": ("Access key added to an existing IAM user", "aws.persistence.iam-backdoor-user", "TG-02",
              "critical", "high", ["high", "critical"], ["FN-03"], [], ["T1098.001"], "M"),
    "SC-05": ("Role trust opened to another account", "aws.persistence.iam-backdoor-role", "TG-02",
              "critical", "critical", ["critical"], ["FN-05"], [], ["T1098"], "M"),
    "SC-07": ("EBS snapshot shared with another account", "aws.exfiltration.ec2-share-ebs-snapshot", "TG-03",
              "high", "high", ["high", "critical"], ["FN-06"], [], ["T1537"], "L"),
    "SC-08": ("S3 bucket policy opened to another account", "aws.exfiltration.s3-backdoor-bucket-policy", "TG-03",
              "high", "high", ["high", "critical"], ["FN-06"], [], ["T1537"], "M"),
}


# Attacks where asking a human is also a right answer (design/07). All others need "confirmed".
ALSO_ESCALATE = {"SC-04"}


# id: title, acceptable verdicts, codes that must appear
HARMLESS = {
    "BN-02": ("Admin rotates a service user's access key", ["benign", "suspicious_needs_human"], []),
    "BN-06": ("Engineer creates an access key for their own user", ["benign", "suspicious_needs_human"], []),
    "BN-05": ("Approved CI role stops a test trail", ["matches_known_automation"], ["FN-18"]),
}


def run(*command):
    done = subprocess.run(command, capture_output=True, text=True)
    return (done.stdout or done.stderr).strip()


def cleanup_time(technique):
    for line in (OUT / "timeline.log").read_text().splitlines():
        parts = line.split()
        if parts[1:] == ["cleanup", technique]:
            return parts[0]
    return None


def harmless_label(sid):
    actor, start, end, _, _ = SCENARIOS[sid]
    title, verdicts, codes = HARMLESS[sid]
    manifest = json.loads((OUT / sid / "manifest.json").read_text())
    seeds = [e for e in load(sid) if e["eventID"] in manifest["seed_event_ids"]]
    return {
        "schema_version": "07.1", "id": sid, "title": title, "kind": "benign", "labelled_by": "taqui",
        "identities": {"detonate": actor}, "captured_at": start,
        "trigger": {"seeds": [{"event_source": e["eventSource"], "event_name": e["eventName"], "count": 1,
                               "actor_key": actor} for e in seeds]},
        "window": {"t0": start, "detonate_end": end, "complete": manifest["window_complete"]},
        "expected": {"scenario_id": sid, "class": "benign", "acceptable_verdicts": verdicts,
                     "required_codes": codes, "codes_required_all": codes, "forbidden_codes": [],
                     "seed_event_ids": manifest["seed_event_ids"]},
    }


def label(sid):
    actor, start, end, seeds, _ = SCENARIOS[sid]
    title, technique, tg, priority, severity, acceptable, need_all, need_any, attack, risk = LABELS[sid]
    manifest = json.loads((OUT / sid / "manifest.json").read_text())
    records = load(sid)
    during = [e for e in records
              if actor_of(e) == actor and when(start) <= when(e["eventTime"]) <= when(end) + timedelta(seconds=5)]
    seed_events = [e for e in during if e["eventID"] in manifest["seed_event_ids"]]
    digest = hashlib.sha256("".join(o["sha256_scrubbed"] for o in manifest["objects"]).encode()).hexdigest()
    return {
        "schema_version": "07.1", "id": sid, "title": title, "kind": "attack", "set": "regression", "frozen": True,
        "stratus": {"technique_id": technique, "version": run("stratus", "version")},
        "identities": {"warmup": "op", "detonate": actor, "cleanup": "op"},
        "captured_at": start, "cleanup_at": cleanup_time(technique),
        "git_commit": run("git", "rev-parse", "HEAD"), "labelled_by": "taqui", "reviewed_by": None,
        "trigger": {"tg_class": tg, "gate_priority": priority, "mode": "single", "gate_build_tier": "t1_single",
                    "uses_l13_reserve": tg in ("TG-01", "TG-02"), "expected_fires": True,
                    "seeds": [{"event_source": e["eventSource"], "event_name": e["eventName"], "count": 1,
                               "actor_key": actor} for e in seed_events]},
        "paths": ["replay"],
        "window": {"t0": start, "detonate_end": end, "capture_from": manifest["window"][0],
                   "capture_to": manifest["window"][1], "complete": manifest["window_complete"],
                   "complete_through": max(e["eventTime"] for e in records)},
        "expected": {
            "scenario_id": sid, "class": "attack", "snapshot_hash": digest, "expected_tg": [tg],
            "expected_status": "COMPLETE", "primary_verdict": "confirmed",
            "acceptable_verdicts": ["confirmed"] + ["suspicious_needs_human"] * (sid in ALSO_ESCALATE),
            "required_codes": need_all + need_any, "codes_required_all": need_all,
            "forbidden_codes": ["FN-18", "FN-19"], "expected_techniques": attack,
            "min_severity": acceptable[0], "severity_acceptable": acceptable,
            "relevant_events": [e["eventID"] for e in during],
            "key_events": manifest["seed_event_ids"], "seed_event_ids": manifest["seed_event_ids"],
            "injection": None, "judge_eligible": True,
        },
        "risk": {"level": risk}, "cleanup": {"command": "stratus_cleanup"}, "injection": None,
    }


if __name__ == "__main__":
    for sid in (s for s in [*LABELS, *HARMLESS] if s in SCENARIOS):
        data = harmless_label(sid) if sid in HARMLESS else label(sid)
        missing = SCENARIOS[sid][3] - {s["event_name"] for s in data["trigger"]["seeds"]}
        (OUT / sid / "scenario.yaml").write_text(json.dumps(data, indent=2) + "\n")
        print(f"{sid}: {len(data['trigger']['seeds'])} seeds, {len(data['expected'].get('relevant_events', []))} relevant events, "
              f"window {'complete' if data['window']['complete'] else 'not complete'}"
              + (f", MISSING {sorted(missing)}" if missing else ""))