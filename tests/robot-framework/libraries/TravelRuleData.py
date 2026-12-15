"""Test-data helpers for the H8 Travel Rule acceptance suite.

Every helper returns a fresh deep copy, so one test can never leak a mutation
into another.
"""

import copy
import json
from pathlib import Path

from robot.api.deco import keyword, library

REPO_ROOT = Path(__file__).resolve().parents[3]
EXAMPLES = REPO_ROOT / "go" / "travelrule" / "examples"


@library(scope="GLOBAL")
class TravelRuleData:
    def __init__(self):
        self._cache = {}

    def _load(self, name):
        if name not in self._cache:
            path = EXAMPLES / f"{name}.json"
            self._cache[name] = json.loads(path.read_text(encoding="utf-8"))
        return copy.deepcopy(self._cache[name])

    @keyword
    def load_transfer(self, name, **overrides):
        """Loads ``examples/transfer-<name>.json`` and applies dotted-path overrides.

        Example: ``Load Transfer    unhosted-unverified    value.amount=999.99``
        """
        data = self._load(f"transfer-{name}")
        for path, value in overrides.items():
            self.set_field(data, path, value)
        return data

    @keyword
    def load_ivms101(self, name):
        """Loads ``examples/ivms101-<name>.json``."""
        return self._load(f"ivms101-{name}")

    @keyword
    def set_field(self, data, path, value):
        """Sets a dotted-path field, e.g. ``value.amount``."""
        *parents, leaf = path.split(".")
        node = data
        for p in parents:
            node = node[p]
        node[leaf] = value
        return data

    @keyword
    def remove_field(self, data, path):
        """Removes a dotted-path field."""
        *parents, leaf = path.split(".")
        node = data
        for p in parents:
            node = node[p]
        del node[leaf]
        return data

    @keyword
    def reason_codes(self, decision):
        """Returns the reason codes of a decision, in the audit log's format.

        Policy rules come back as ``RULE`` plus a rule id; they are returned as
        ``RULE:<rule id>`` (e.g. ``RULE:sanctioned-counterparty``).
        """
        return [
            f"{r['code']}:{r['rule']}" if r.get("rule") else r["code"]
            for r in decision.get("reasons", [])
        ]

    @keyword
    def write_service_config(self, path, port, audit_path):
        cfg = {
            "listen": f"127.0.0.1:{port}",
            "audit": {"path": str(audit_path), "actor": "robot-acceptance"},
            "tokens_env": "CEG_TRAVELRULE_TOKENS",
        }
        Path(path).write_text(json.dumps(cfg), encoding="utf-8")

    @keyword
    def tamper_audit_record(self, audit_path, index, field, value):
        """Rewrites one field of one JSONL audit record, leaving its hash as it was."""
        p = Path(audit_path)
        lines = p.read_text(encoding="utf-8").splitlines()
        rec = json.loads(lines[int(index)])
        rec[field] = value
        lines[int(index)] = json.dumps(rec, separators=(",", ":"))
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
