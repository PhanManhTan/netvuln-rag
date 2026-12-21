"""Replay the frozen application prompts against a local llama.cpp server."""
import argparse
from collections import Counter
import json
import re
from pathlib import Path
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent / "router"
ACTIONS = {"device", "version", "public_cve", "multiple", "clarify", "out_of_scope"}


def save(path, data):
    path.write_bytes((json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode())


def score(rows):
    pairs = Counter((row["expected"], row["actual"]) for row in rows)
    recall, f1 = {}, []
    for action in sorted(ACTIONS):
        support = sum(r["expected"] == action for r in rows)
        predictions = sum(r["actual"] == action for r in rows)
        if support:
            recall[action] = pairs[action, action] / support
            f1.append(2 * pairs[action, action] / (support + predictions))
    return dict(questions=len(rows), correct=sum(r["expected"] == r["actual"] for r in rows),
                macro_f1=sum(f1) / len(f1), recall=recall,
                out_of_scope_accepted=sum(pairs["out_of_scope", a] for a in ("device", "public_cve", "version")),
                invalid=sum(r["actual"] not in ACTIONS for r in rows),
                confusion={f"{a}->{b}": count for (a, b), count in sorted(pairs.items())})


def inventory_mentions(question, inventory):
    """Resolve literal names without guessing a target from software or the requested task."""
    def mentioned(name):
        return bool(name and re.search(r"(?<![\w-])" + re.escape(name) + r"(?![\w-])", question, re.I))

    devices, groups = set(), set()
    for device, fields in inventory.items():
        if mentioned(device) or any(map(mentioned, fields.get("aliases", []))):
            devices.add(device)
        groups.update(name for name in fields.get("groups", []) if mentioned(name))
    return {"matching_devices": sorted(devices), "matching_groups": sorted(groups)}


def run(port, out, contrast=False, mentions_only=False, *, source=None, modes=None):
    source = source or (ROOT / "contrast" if contrast else ROOT)
    inputs = json.loads((source / "inputs.json").read_bytes())
    out.mkdir(exist_ok=True, parents=True)
    modes = modes or (("few_shot", "priority", "mentions") if contrast else ("instruction", "few_shot"))
    for mode in (("mentions",) if mentions_only else modes):
        rows = []
        for case in inputs["cases"]:
            payload = {"question": case["question"], "collector_snapshot": inputs["inventories"][case["inventory"]]}
            if mode == "mentions":
                payload.update(inventory_mentions(payload["question"], payload["collector_snapshot"]))
            body = dict(messages=[dict(role="system", content=inputs[mode]),
                                  dict(role="user", content=json.dumps(payload, ensure_ascii=False, sort_keys=True,
                                                                        separators=(",", ":")))],
                        temperature=0, seed=539, max_tokens=40, cache_prompt=True,
                        chat_template_kwargs={"enable_thinking": False},
                        response_format={"type": "json_schema", "json_schema": {"name": "intent", "schema": inputs["schema"]}})
            request = Request(f"http://127.0.0.1:{port}/v1/chat/completions", json.dumps(body).encode(),
                              headers={"Content-Type": "application/json"})
            with urlopen(request, timeout=180) as response:
                result = json.load(response)
            raw = result["choices"][0]["message"]["content"]
            try:
                answer = json.loads(raw)
                actual = answer["action"] if isinstance(answer, dict) and set(answer) == {"action"} and str(answer["action"]) in ACTIONS else "invalid"
            except (ValueError, TypeError):
                actual = "invalid"
            rows.append(dict(id=case["id"], expected=case["expected"], actual=actual))
            if len(rows) % 10 == 0 or len(rows) == len(inputs["cases"]):
                print(mode, len(rows), score(rows)["correct"], flush=True)
                save(out / f"{mode}.json", {"summary": score(rows), "rows": rows})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=18087)
    parser.add_argument("--out", type=Path, default=Path("artifacts/nt539-public/router"))
    parser.add_argument("--contrast", action="store_true", help="Use the 30 scope contrast questions")
    parser.add_argument("--mentions-only", action="store_true", help="Replay the inventory hint variant alone")
    args = parser.parse_args()
    contrast = args.contrast or args.mentions_only
    run(args.port, args.out / "contrast" if contrast else args.out, contrast, args.mentions_only)
