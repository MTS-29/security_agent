"""Build scrubbed replay snapshots from raw CloudTrail logs, and load them back.

Usage:  python3 agent/snapshot.py          build scenarios/SC-*/snapshot/
        load("SC-01") returns that scenario's records, oldest first.
"""
import gzip
import hashlib
import json
import re
from datetime import datetime, timedelta
from pathlib import Path

CAPTURES = Path.home() / "secagent-captures"
OUT = Path("scenarios")
ACTORS = {"eng-01", "eng-02", "eng-03", "eng-04", "eng-05", "eng-06", "eng-07", "eng-08", "eng-09", "ci-apply"}
# id: (actor, detonation start, detonation end, seed event names, live_state prefix)
SCENARIOS = {
    "SC-01": ("eng-01", "2026-12-28T07:30:30Z", "2026-12-28T07:30:31Z", {"StopLogging"}, "sc01"),
    "SC-03": ("eng-03", "2026-12-28T07:32:31Z", "2026-12-28T07:32:33Z",
              {"CreateUser", "AttachUserPolicy", "CreateAccessKey"}, "sc03"),
    "SC-07": ("eng-07", "2026-12-28T07:34:33Z", "2026-12-28T07:34:34Z", {"ModifySnapshotAttribute"}, "sc07"),
    "SC-08": ("eng-08", "2026-12-28T07:36:34Z", "2026-12-28T07:36:36Z", {"PutBucketPolicy"}, "sc08"),
}
# Scenarios whose times come from scenarios/timeline.log, written by scenarios/benign.sh, attacks.sh, own-key.sh and selectors.sh.
TIMED = {"BN-02": ("eng-02", {"CreateAccessKey", "UpdateAccessKey", "DeleteAccessKey"}),
         "BN-05": ("ci-apply", {"StopLogging"}),
         "BN-06": ("eng-09", {"CreateAccessKey"}),
         "SC-02": ("eng-06", {"PutEventSelectors"}),
         "SC-04": ("eng-04", {"CreateAccessKey"}),
         "SC-05": ("eng-05", {"UpdateAssumeRolePolicy"})}


def timed_scenarios(timeline):
    marks = {}
    if timeline.exists():
        for line in timeline.read_text().splitlines():
            parts = line.split()
            if len(parts) == 3 and parts[1] in ("bn-start", "bn-end", "sc-start", "sc-end"):
                marks[parts[2], parts[1][3:]] = parts[0]      # the latest run wins
    return {sid: (actor, marks[sid, "start"], marks[sid, "end"], seeds, sid.lower().replace("-", ""))
            for sid, (actor, seeds) in TIMED.items() if (sid, "start") in marks and (sid, "end") in marks}


SCENARIOS.update(timed_scenarios(OUT / "timeline.log"))
USER_AGENTS = {
    "SC-01": "aws-cli/2.22.0 md/awscrt#0.23.4 os/linux#6.8 lang/python#3.12.6",
    "SC-02": "aws-cli/2.22.0 md/awscrt#0.23.4 os/linux#6.8 lang/python#3.12.6",
    "SC-04": "aws-cli/2.22.0 md/awscrt#0.23.4 os/linux#6.8 lang/python#3.12.6",
    "SC-05": "aws-cli/2.22.0 md/awscrt#0.23.4 os/linux#6.8 lang/python#3.12.6",
    "SC-03": "APN/1.0 HashiCorp/1.0 Terraform/1.10.3 terraform-provider-aws/6.0.0",
    "SC-07": "Boto3/1.35.0 md/Botocore#1.35.0 os/linux#6.8 lang/python#3.12.6",
    "SC-08": "APN/1.0 HashiCorp/1.0 Terraform/1.10.3 terraform-provider-aws/6.0.0",
}
# Names that give the attack away.
WORDS = [("stratus-red-team", "core"), ("stratusredteam", "ManagedBy"), ("stratus", "core"),
         ("malicious-iam-user", "deploy-user"), ("ct-stop", "audit"), ("bdbp", "data"),
         ("malicious", "new"), ("backdoor", "access")]
ID_PATTERNS = [
    (re.compile(r"\b(AKIA|ASIA|AIDA|AROA)[A-Z0-9]{12,}"), lambda m, n: f"{m.group(1)}EXAMPLE{n:09d}"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b(?!/)"), lambda m, n: f"203.0.113.{n % 254 + 1}"),
    (re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){4,7}[0-9a-fA-F]{1,4}\b"), lambda m, n: f"2001:db8::{n:x}"),
    (re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"), lambda m, n: f"user{n}@example.com"),
]
# Identities used to set up and clean up the lab. Their changes are not part of any scenario.
LAB_OPERATORS = {"AccountFullAccessRole", "eng-ops"}
KEEP = {"0.0.0.0"}
SECRET_KEYS = {"sessionToken", "secretAccessKey"}


def when(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def actor_of(event):
    who = event.get("userIdentity", {})
    issuer = who.get("sessionContext", {}).get("sessionIssuer", {})
    # A role is named by its session issuer, an IAM user by its own name.
    name = who.get("userName", "") if who.get("type") == "IAMUser" else issuer.get("userName", "")
    if name in ACTORS:
        return name
    arn = str((event.get("requestParameters") or {}).get("roleArn", ""))
    tail = arn.rsplit("/", 1)[-1]
    return tail if tail in ACTORS else ""


def is_lab_change(event):
    """A write made by the lab operator (Stratus warmup/cleanup, Terraform). Reads stay as background."""
    issuer = event.get("userIdentity", {}).get("sessionContext", {}).get("sessionIssuer", {})
    return not actor_of(event) and issuer.get("userName") in LAB_OPERATORS and event.get("readOnly") is False


class Scrubber:
    def __init__(self, account):
        self.account = account
        self.tokens = {}

    def text(self, value):
        value = value.replace(self.account, "111122223333")
        for pattern, make in ID_PATTERNS:
            def swap(match, make=make):
                raw = match.group(0)
                if raw in KEEP:
                    return raw
                if raw not in self.tokens:
                    self.tokens[raw] = make(match, len(self.tokens) + 1)
                return self.tokens[raw]
            value = pattern.sub(swap, value)
        for old, new in WORDS:
            value = re.sub(re.escape(old), new, value, flags=re.IGNORECASE)
        return value

    def walk(self, node, agent):
        if isinstance(node, dict):
            out = {}
            for key, value in node.items():
                if key in SECRET_KEYS:
                    out[key] = "REMOVED"
                elif key == "userAgent" and "stratus" in str(value).lower():
                    out[key] = agent
                else:
                    out[self.text(key)] = self.walk(value, agent)
            return out
        if isinstance(node, list):
            return [self.walk(item, agent) for item in node]
        return self.text(node) if isinstance(node, str) else node


def read_raw():
    for path in sorted((CAPTURES / "raw").rglob("*.json.gz")):
        with gzip.open(path, "rt") as handle:
            yield path, json.load(handle)["Records"]


def build(account="292383759497"):
    raw = list(read_raw())
    if not raw:
        raise SystemExit(f"No logs under {CAPTURES / 'raw'}")
    newest = max(when(e["eventTime"]) for _, records in raw for e in records)
    for sid, (actor, start, end, seeds, prefix) in SCENARIOS.items():
        first, last = when(start) - timedelta(hours=24), when(end) + timedelta(hours=2)
        scrub = Scrubber(account)
        folder = OUT / sid / "snapshot"
        folder.mkdir(parents=True, exist_ok=True)
        for old in folder.glob("*.json.gz"):
            old.unlink()
        objects, seed_ids, dropped, lab = [], [], 0, 0
        for path, records in raw:
            kept = []
            for event in records:
                if not first <= when(event["eventTime"]) <= last:
                    continue
                if is_lab_change(event):
                    lab += 1
                    continue
                who = actor_of(event)
                if who and who != actor:
                    dropped += 1
                    continue
                if who == actor and event["eventName"] in seeds and \
                        when(start) <= when(event["eventTime"]) <= when(end) + timedelta(seconds=5):
                    seed_ids.append((event["eventName"], event["eventID"]))
                kept.append(scrub.walk(event, USER_AGENTS.get(sid, "")))
            if not kept:
                continue
            name = f"{len(objects) + 1:04d}.json.gz"
            data = gzip.compress(json.dumps({"Records": kept}, sort_keys=True).encode(), mtime=0)
            (folder / name).write_bytes(data)
            objects.append({"file": name, "records": len(kept),
                            "sha256_raw": hashlib.sha256(path.read_bytes()).hexdigest(),
                            "sha256_scrubbed": hashlib.sha256(data).hexdigest()})
        state = OUT / sid / "live_state"
        state.mkdir(exist_ok=True)
        for source in sorted((CAPTURES / "live_state").glob(f"{prefix}-*.json")):
            (state / source.name).write_text(scrub.text(source.read_text()))
        complete = newest >= last
        manifest = {"scenario": sid, "window": [first.isoformat(), last.isoformat()],
                    "window_complete": complete, "records_dropped": dropped,
                    "lab_changes_removed": lab,
                    "seed_event_ids": [i for _, i in seed_ids], "objects": objects}
        (OUT / sid / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        total = sum(o["records"] for o in objects)
        missing = seeds - {name for name, _ in seed_ids}
        print(f"{sid}: {total} records, {len(seed_ids)} seeds, {dropped} dropped, {lab} lab changes removed, "
              f"window {'complete' if complete else 'NOT complete yet'}"
              + (f", MISSING {sorted(missing)}" if missing else ""))


def load(sid, root=OUT):
    """Replay a snapshot: every record, oldest first."""
    records = []
    for path in sorted((Path(root) / sid / "snapshot").glob("*.json.gz")):
        with gzip.open(path, "rt") as handle:
            records += json.load(handle)["Records"]
    return sorted(records, key=lambda e: (e["eventTime"], e["eventID"]))


if __name__ == "__main__":
    build()