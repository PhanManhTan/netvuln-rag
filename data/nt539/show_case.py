"""Print a frozen question, evidence, expected answer and available predictions."""
import argparse
import json
import sys

from build_training import ROOT, read


def show(key):
    for split in ("train", "validation", "test"):
        for item in read(ROOT / "training" / f"{split}.jsonl"):
            if item["id"] != key:
                continue
            meta = item["metadata"]
            print(key, split, meta["category"], meta["scenario"], sep=" | ")
            print(item["messages"][1]["content"])
            print("\nExpected answer")
            print(json.dumps(json.loads(item["messages"][2]["content"]), indent=2))
            for path in sorted((ROOT / "results").glob(f"*/*-{split}.jsonl")):
                prediction = next(row for row in read(path) if row["id"] == key)
                print(f"\n{path.parent.name}/{path.stem} (exact={prediction['exact']})")
                print(prediction["raw"])
            if split == "train":
                for file in sorted((ROOT / "results/rl").glob("*-steps.json")):
                    for step in json.loads(file.read_bytes()):
                        for group in step["groups"]:
                            if group["id"] == key:
                                print(f"\n{file.stem} (rewards={group['rewards']})")
                                print("Advantages", group.get("advantages", "No update"))
                                for index, text in enumerate(group["texts"], 1):
                                    print(f"Sample {index}", text)
            return
    for item in read(ROOT / "qa/questions.jsonl"):
        if item["id"] == key:
            print(item["question"])
            print("\nExpected", item["expected_status"], *item["expected_cves"])
            for mode in ("llm_only", "rag"):
                row = next(r for r in read(ROOT / "qa" / f"{mode}.jsonl") if r["id"] == key)
                print(f"\n{mode} ({row['predicted_status']})")
                print(row["answer"])
            return
    for item in read(ROOT / "qa/controls.jsonl"):
        if item["id"] == key:
            print(json.dumps(item, indent=2))
            return
    raise SystemExit(f"No example found for {key}")


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("id", nargs="?", default="CVE-2016-10012-01")
    show(parser.parse_args().id)
