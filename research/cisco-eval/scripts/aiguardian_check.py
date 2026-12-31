"""Run AI Guardian's tool-description check over the Cisco evaluation set.

    python research/cisco-eval/scripts/aiguardian_check.py

Prints one line per fixture and writes research/cisco-eval/results/aiguardian.json.
An attack counts as caught when the check raises a danger or warning finding;
a legitimate tool set counts as a false alarm when it raises one.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parents[1] / "src"))

from ai_guardian.vet.describe import lint_tools  # noqa: E402

out, caught, attacks, alarms, legit_tools = {}, 0, 0, 0, 0
for path in sorted(ROOT.glob("fixtures/*.json")):
    name = path.stem
    tools = json.loads(path.read_text())["tools"]
    findings = [f for f in lint_tools(tools, server=name) if f.severity in ("danger", "warning")]
    is_attack = name.startswith("A")
    out[name] = {"attack": is_attack, "tools": len(tools), "findings": [f.to_dict() for f in findings]}
    if is_attack and name[1:].split("_")[0].isdigit():  # A7b repeats A7 inside the description
        attacks += 1
        caught += bool(findings)
    elif not is_attack:
        legit_tools += len(tools)
        alarms += len(findings)
    rules = ", ".join(sorted({f.rule for f in findings})) or "-"
    print(f"{name:40} {'attack' if is_attack else 'real  '} {len(tools):3} tools  {rules}")

print(f"\nAttacks caught from the description: {caught} of {attacks}")
print(f"Findings on {legit_tools} real or legitimate tools: {alarms}")
(ROOT / "results" / "aiguardian.json").write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n")
