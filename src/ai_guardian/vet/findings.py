"""What the safety check found, and the verdict it adds up to.

Every finding is written for a person deciding whether to install something:
what was seen, why it matters, and where. Severities:

  danger  - don't install: evidence of malicious behaviour (secrets sent out,
            known-malicious package, hidden instructions to the agent)
  warning - read before installing: risky but sometimes legitimate
  info    - worth knowing, not a problem by itself
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITIES = ("danger", "warning", "info")
RANK = {"danger": 2, "warning": 1, "info": 0}

VERDICTS = {
    "danger": ("dont-install", "Don't install"),
    "warning": ("review", "Review before installing"),
    "info": ("looks-ok", "No problems found"),
}
PARTLY = ("partly-checked", "Only partly checked")
VERDICT_ORDER = ["looks-ok", "partly-checked", "review", "dont-install"]
EXIT_CODES = {"looks-ok": 0, "partly-checked": 1, "review": 1, "dont-install": 3}


@dataclass(frozen=True)
class Finding:
    rule: str  # short stable id, e.g. "sandbox.secret-sent"
    severity: str  # danger | warning | info
    title: str  # one line, plain words
    detail: str = ""  # why it matters / what exactly was seen
    where: str = ""  # file:line, tool name, host...
    source: str = "static"  # static | sandbox | registry

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Report:
    subject: str
    kind: str  # npm | pypi | docker | remote | local | skill | plugin | config
    findings: list[Finding] = field(default_factory=list)
    tools: list[dict] = field(default_factory=list)  # name, description, group, risk
    checked: list[str] = field(default_factory=list)  # what was actually checked
    not_checked: list[str] = field(default_factory=list)  # and what wasn't, with why
    sandbox: dict | None = None  # summary of the trial run
    meta: dict = field(default_factory=dict)  # registry facts: publisher, age, downloads...
    partial: list[str] = field(default_factory=list)  # big gaps: with these, never say "No problems found"

    def add(self, finding: Finding) -> None:
        key = (finding.rule, finding.where, finding.title)
        if all((f.rule, f.where, f.title) != key for f in self.findings):
            self.findings.append(finding)

    def verdict(self) -> tuple[str, str]:
        worst = max((f.severity for f in self.findings), key=RANK.__getitem__, default="info")
        if worst == "info" and self.partial:
            return PARTLY
        return VERDICTS[worst]

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (-RANK[f.severity], f.source != "sandbox", f.rule))

    def to_dict(self) -> dict:
        code, label = self.verdict()
        return {
            "subject": self.subject,
            "kind": self.kind,
            "verdict": code,
            "verdict_label": label,
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "tools": self.tools,
            "checked": self.checked,
            "not_checked": self.not_checked,
            "sandbox": self.sandbox,
            "meta": self.meta,
            "partial": self.partial,
        }
