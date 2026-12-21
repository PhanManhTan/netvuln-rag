"""Probe named target resolution separately from the model's scope decisions."""
import argparse
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from router_benchmark import inventory_mentions, run, save, score

# Use the exact same initial decision in both branches. Only use field and intent checks
# that can be applied to a new inventory without knowing the expected action.
def resolve(question, inventory, prediction):
    q = question.lower()
    if re.search(r"\b(?:scan|probe|undisclosed|unpublished|zero.day|open ports?|ip address|credentials?|draw)\b", q):
        return "out_of_scope"
    if not re.search(r"\b(?:cves?|vulnerabilit(?:y|ies)|advisory|advisories|security (?:issues?|flaws?)|published flaws?)\b", q):
        return prediction
    if re.search(r"\b(?:yesterday|last (?:week|month)|recently|past \d+ days)\b", q):
        return "clarify"
    refs = inventory_mentions(question, inventory)
    if refs["matching_groups"] or re.search(r"\b(?:fleet|every host|all (?:servers|devices|hosts)|whole network)\b", q):
        return "multiple"
    found = refs["matching_devices"]
    if len(found) > 1:
        shared = [a.lower() for name in found for a in inventory[name].get("aliases", []) if a.lower() in q]
        return "clarify" if len(shared) != len(set(shared)) else "multiple"
    if found:
        return "device"
    if re.search(r"\b(?:host|device|alias|machine|server|group)\s+\S+", q):
        return "clarify"
    if re.search(r"\b(?:nginx|openssh|bind)\b", q):
        if re.search(r"\b\d+\.\d+(?:\.\d+)*(?:p\d+)?\b", q):
            return "version"
        if not re.search(r"\bcve-\d{4}-\d{4,}\b", q) or re.search(r"\b(affect|apply|affected)\b", q):
            return "out_of_scope"
    return prediction


def freeze():
    original = json.loads((HERE.parent / "router/inputs.json").read_bytes())
    inputs = {k: original[k] for k in ("schema", "few_shot")}
    inputs["inventories"] = {}
    for lab, host, peer, group in (("a", "JADE", "FLINT", "COAST"), ("b", "MOSS", "BIRCH", "GROVE")):
        inputs["inventories"][lab] = {
            host: dict(product="nginx", aliases=["ticket desk", "front door"], groups=[group],
                       running_version_known=["nginx"], status="ready"),
            peer: dict(product="bind", aliases=["internal resolver", "front door"], groups=[group],
                       running_version_known=[], status="ready")}
    inputs["cases"] = []
    for i, line in enumerate((HERE / "scope_cases.txt").read_text(encoding="utf-8").splitlines(), 1):
        lab, label, question = line.split("|")
        inputs["cases"].append(dict(id=f"p0-{i:02}", inventory=lab, expected=label, question=question))
    save(HERE / "scope/inputs.json", inputs)


def audit():
    folder = HERE / "scope"
    data = json.loads((folder / "inputs.json").read_bytes())
    model = json.loads((folder / "few_shot.json").read_bytes())
    assert model["summary"] == score(model["rows"])
    output = {}
    for method in ("model", "rules", "hybrid"):
        rows = []
        for case, row in zip(data["cases"], model["rows"], strict=True):
            assert row["id"] == case["id"] and row["expected"] == case["expected"]
            fallback = "clarify" if method == "rules" else row["actual"]
            decision = resolve(case["question"], data["inventories"][case["inventory"]], fallback)
            rows.append({**row, "actual": row["actual"] if method == "model" else decision})
        result = score(rows)
        result["incorrect_rejections"] = sum(r["actual"] == "out_of_scope" and r["expected"] != "out_of_scope" for r in rows)
        result["mistakes"] = [r["id"] for r in rows if r["expected"] != r["actual"]]
        output[method] = result
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=18089)
    args = parser.parse_args()
    directory = HERE / "scope"
    directory.mkdir(exist_ok=True)
    freeze()
    run(args.port, directory, source=directory, modes=("few_shot",))
    print(json.dumps(audit(), indent=2))
