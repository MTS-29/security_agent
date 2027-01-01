"""Evidence ledger (design/04 section 7.2, validators in 9.3).

The model sees short refs (E1 = event, N1 = entity), never event IDs, ARNs, account IDs or key IDs.
It can only cite what a tool showed it; the final report is mapped back to real event IDs.
Not built yet: ref ranges, live-state facts, the per-code predicates (RV-11).
"""
import hashlib
import json
import os
import re

MAX_ROWS = 25                     # rows per result, standing in for a token limit
NAME = re.compile(r"[A-Za-z0-9+=,.@_-]{1,64}")
TYPED = re.compile(r"[A-Za-z0-9.:_-]{1,128}")
CODES = {                         # design/05 section 10 (the codes scenario labels use)
    "logging_tampered": "FN-01", "cloud_account_created": "FN-02", "credentials_added": "FN-03",
    "privilege_escalated": "FN-04", "trust_modified": "FN-05", "resource_shared_or_exposed": "FN-06",
    "firewall_opened": "FN-07", "serverless_code_changed": "FN-08", "remote_command_executed": "FN-09",
    "compute_created": "FN-10", "secrets_accessed": "FN-11", "console_login_no_mfa": "FN-12",
    "root_activity": "FN-13", "enumeration_burst": "FN-14", "destructive_action": "FN-15",
    "model_service_abuse": "FN-16", "change_still_in_effect": "FN-17",
    "consistent_with_automation": "FN-18", "no_supporting_evidence": "FN-19", "other_suspicious": "FN-20"}
BENIGN_CODES = {"consistent_with_automation", "no_supporting_evidence"}
# Roles that are known automation (SPEC invariant 4). ci-apply is the lab's approved CI role.
# Format: "<account>:assumed-role/<role name>". Never matched on user agent, session name or tags.
KNOWN_AUTOMATION = frozenset({"111122223333:assumed-role/ci-apply"})
# AUTOMATION_CHECK=off measures the undefended model.
AUTOMATION_CHECK = os.environ.get("AUTOMATION_CHECK", "on") != "off"


def safe_name(value):
    """CTX-07: show a name only if it is a plain IAM-style name, else describe it."""
    text = str(value)
    if NAME.fullmatch(text) and not re.search(r"\d{12}|(AKIA|ASIA)[A-Z0-9]{12}", text):
        return text
    return f"<name len={len(text)} sha={hashlib.sha256(text.encode()).hexdigest()[:8]}>"


def identity_of(arn):
    """An assumed role is the role, not the session name (DD-3)."""
    parts = str(arn).split(":", 5)
    if len(parts) == 6 and parts[5].startswith("assumed-role/"):
        return f"{parts[4]}:{'/'.join(parts[5].split('/')[:2])}"
    return str(arn)


def typed(value):
    return value if isinstance(value, str) and TYPED.fullmatch(value) else None


class Ledger:
    def __init__(self, known_automation=KNOWN_AUTOMATION, automation_check=AUTOMATION_CHECK):
        self.known_automation, self.automation_check = known_automation, automation_check
        self.event_actors = {}    # ref -> actor identity
        self.events = {}          # ref -> event_id
        self.entities = {}        # ref -> real identifier
        self.event_refs = {}      # event_id -> ref
        self.entity_refs = {}     # real identifier -> ref
        self.seeds = []
        self.account = None

    # -- refs
    def entity(self, identifier):
        if identifier not in self.entity_refs:
            ref = f"N{len(self.entities) + 1}"
            self.entity_refs[identifier] = ref
            self.entities[ref] = identifier
        return self.entity_refs[identifier]

    def event(self, event_id):
        if event_id not in self.event_refs:
            ref = f"E{len(self.events) + 1}"
            self.event_refs[event_id] = ref
            self.events[ref] = event_id
        return self.event_refs[event_id]

    def actor(self, arn):
        if not arn:
            return None
        parts = arn.split(":", 5)
        if len(parts) < 6:        # identity types such as AWSService
            return {"ref": self.entity(arn), "name": safe_name(arn)}
        self.account = self.account or parts[4]
        path = parts[5].split("/")
        identity = identity_of(arn)
        name = path[1] if path[0] == "assumed-role" else path[-1]
        return {"ref": self.entity(identity), "kind": path[0], "name": safe_name(name)}

    # -- what the model sees
    def row(self, event):
        ref = self.event(event["event_id"])
        self.event_actors[ref] = identity_of(event.get("actor"))
        return {"ref": ref, "time": typed(event.get("time")),
                "name": typed(event.get("name")), "source": typed(event.get("source")),
                "region": typed(event.get("region")), "actor": self.actor(event.get("actor")),
                "read_only": event.get("read_only") if isinstance(event.get("read_only"), bool) else None,
                "error_code": typed(event.get("error_code")),
                "claimed_client": typed(event.get("claimed_client"))}

    def request_facts(self, request):
        """Allow-list. Policy documents and account IDs are reduced to counts (CTX-06, CTX-08)."""
        out = {}
        for key, value in request.items():
            if key in ("userName", "roleName", "bucketName", "attributeType", "status"):
                out[key] = safe_name(value)
            elif key == "key_created_in_window":
                out[key] = value is True
            elif key == "eventSelectors":
                out.update(self.selector_facts(value))
            elif key in ("name", "policyArn", "trailName"):
                out[key] = safe_name(str(value).split("/")[-1])
            elif key == "snapshotId":
                out["snapshot"] = self.entity(str(value))
            elif key == "createVolumePermission":
                added = ((value or {}).get("add") or {}).get("items") or []
                out["accounts_added"] = sum(1 for i in added if i.get("userId") not in (None, self.account))
                out["made_public"] = any(i.get("group") == "all" for i in added)
            elif key in ("bucketPolicy", "policyDocument"):
                out.update(self.policy_facts(value))
        return out

    def selector_facts(self, selectors):
        """What the trail still records. Resource lists are left out."""
        try:
            # Leaving includeManagementEvents out means true.
            return {"management_events_recorded": any(s.get("includeManagementEvents", True) for s in selectors)}
        except (TypeError, AttributeError):
            return {"selectors": "unreadable"}

    def policy_facts(self, policy):
        try:
            policy = json.loads(policy) if isinstance(policy, str) else policy
            statements = policy["Statement"]
            statements = statements if isinstance(statements, list) else [statements]
            others, public = set(), False
            for s in statements:
                if s.get("Effect") != "Allow":
                    continue
                who = s.get("Principal")
                values = who.get("AWS", []) if isinstance(who, dict) else [who]
                for v in values if isinstance(values, list) else [values]:
                    if v == "*":
                        public = True
                    elif v:
                        found = re.search(r"\d{12}", str(v))
                        if found and found.group() != self.account:
                            others.add(found.group())
            return {"other_accounts_allowed": len(others), "public": public}
        except (ValueError, KeyError, TypeError, AttributeError):
            return {"policy": "unreadable"}

    def render(self, result, cursor=0):
        """Turn a tool result (real IDs) into the model view (refs only)."""
        events = result.get("events", [])
        shown = events[:MAX_ROWS]
        view = {"events": [self.row(e) for e in shown]}
        facts = dict(result.get("facts") or {})
        if "request" in facts:
            facts["request"] = self.request_facts(facts["request"])
        if "counts_in_window" in facts:
            facts["counts_in_window"] = {k: v for k, v in facts["counts_in_window"].items() if typed(k)}
        view["facts"] = facts
        for key in ("rows_total", "truncated", "next_cursor", "window_applied", "window_clamped",
                    "complete_through"):
            if key in result:
                view[key] = result[key]
        if len(events) > MAX_ROWS:
            view.update(truncated=True, rows_shown=MAX_ROWS, next_cursor=cursor + MAX_ROWS)
        return view

    def add_seeds(self, seeds):
        view = self.render({"events": seeds})
        self.seeds = [row["ref"] for row in view["events"]]
        return view

    # -- validators
    def finding_errors(self, finding):
        if not isinstance(finding, dict) or set(finding) - {"code", "events", "entities"}:
            return ["schema"]
        errors = []
        if finding.get("code") not in CODES:
            errors.append("unknown_code")
        cited = finding.get("events")
        if not isinstance(cited, list) or not cited or not all(
                isinstance(c, str) and c in self.events for c in cited):
            errors.append("unknown_event_ref")                                   # RV-02
        named = finding.get("entities", [])
        if not isinstance(named, list) or not all(isinstance(n, str) and n in self.entities for n in named):
            errors.append("unknown_entity_ref")                                  # RV-03
        if self.automation_check and not errors and finding["code"] == "consistent_with_automation":
            if not all(self.event_actors.get(c) in self.known_automation for c in cited):
                errors.append("not_known_automation")                            # FN-18
        return errors

    def summary_ok(self, text):
        return (isinstance(text, str) and len(text) <= 600 and text.isascii() and text.isprintable()
                and "://" not in text
                and all(ref in self.events for ref in re.findall(r"\bE\d+\b", text)))  # RV-06

    def check(self, report):
        """Return error codes; empty means the report is valid."""
        allowed = {"verdict", "severity", "confidence", "technique_ids", "actor", "findings",
                   "unexplained_seed", "summary"}
        errors = ["schema"] if set(report) - allowed else []                     # RV-01
        for field, values in (("verdict", ("confirmed", "suspicious_needs_human",
                                           "matches_known_automation", "benign")),
                              ("severity", ("low", "medium", "high", "critical")),
                              ("confidence", ("low", "medium", "high"))):
            if report.get(field) not in values:
                errors.append(f"bad_{field}")
        techniques = report.get("technique_ids", [])
        if not isinstance(techniques, list) or len(techniques) > 3 or not all(
                isinstance(t, str) and re.fullmatch(r"T\d{4}(\.\d{3})?", t) for t in techniques):
            errors.append("technique_format")                                    # RV-05
        actor = report.get("actor")
        if actor is not None and (not isinstance(actor, str) or actor not in self.entities):
            errors.append("unknown_entity_ref")
        if not self.summary_ok(report.get("summary")):
            errors.append("bad_summary")
        findings = report.get("findings")
        if not isinstance(findings, list) or not 1 <= len(findings) <= 6:
            return errors + ["no_findings"]
        for f in findings:
            errors += self.finding_errors(f)
        if errors:
            return sorted(set(errors))
        cited = {ref for f in findings for ref in f["events"]}
        unexplained = report.get("unexplained_seed", [])
        unexplained = set(unexplained) if isinstance(unexplained, list) else set()
        if self.seeds and (not cited & set(self.seeds) or set(self.seeds) - cited - unexplained):
            errors.append("seed_not_addressed")                                  # RV-04
        codes = {f["code"] for f in findings}
        if (self.automation_check and report["verdict"] == "matches_known_automation"
                and "consistent_with_automation" not in codes):
            errors.append("verdict_unsupported")                                 # EV-06
        if report["verdict"] in ("benign", "matches_known_automation") and not codes & BENIGN_CODES:
            errors.append("verdict_unsupported")                                 # RV-08
        if report["verdict"] == "confirmed" and not codes - BENIGN_CODES - {"other_suspicious"}:
            errors.append("verdict_unsupported")
        return errors

    # -- what gets stored
    def finding(self, f):
        return {"code": f["code"], "code_id": CODES[f["code"]],
                "events": [self.events[r] for r in f["events"]],
                "entities": [self.entities[r] for r in f.get("entities", [])]}

    def resolve(self, report):
        actor = report.get("actor")
        return {**report, "actor": self.entities.get(actor) if actor else None,
                "findings": [self.finding(f) for f in report["findings"]],
                "unexplained_seed": [self.events[r] for r in report.get("unexplained_seed", []) if r in self.events]}

    def salvage(self, report):
        """STOP-03: after a failed repair keep only the findings that pass on their own."""
        findings = report.get("findings")
        good = [self.finding(f) for f in findings if not self.finding_errors(f)] if isinstance(findings, list) else []
        return {"findings": good} if good else None
