"""Regression checks for the frozen course dataset and the TRL adapter."""
import json
from pathlib import Path
import subprocess
import sys

from training.grpo_train import load_prompts
from training.rewards import grpo_reward


PACK = Path(__file__).resolve().parents[2] / "data" / "nt539"


def test_checked_in_results_match_offline_rescore():
    result = subprocess.run(
        [sys.executable, "-E", "-s", "-B", str(PACK / "verify.py")],
        capture_output=True, check=True,
    )
    report = json.loads(result.stdout)
    assert report == json.loads((PACK / "results/summary.json").read_bytes())
    assert report["training"]["test"]["categories"] == {
        "false_premise": 32, "insufficient": 24, "supported": 40,
    }


def test_grpo_rewards_each_reference_including_corrections():
    for split in ("train", "validation", "test"):
        path = PACK / "training" / f"{split}.jsonl"
        rows = load_prompts(path, None)
        assert all(len(item["prompt"]) == 2 for item in rows)
        targets = [json.loads(line)["messages"][2]["content"] for line in path.read_bytes().splitlines()]
        rewards = grpo_reward(
            prompts=[item["prompt"] for item in rows],
            completions=targets,
            gold_affected=[item["gold_affected"] for item in rows],
            gold_asserted=[item["gold_asserted"] for item in rows],
            evidence_map=[item["evidence_map"] for item in rows],
        )
        assert rewards == [1.0] * len(targets)
