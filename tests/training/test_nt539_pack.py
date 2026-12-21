"""Regression checks for the frozen course dataset and the TRL adapter."""
import json
from pathlib import Path
import subprocess
import sys

import pytest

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


def test_policy_advantages_and_missing_evidence(monkeypatch):
    monkeypatch.syspath_prepend(str(PACK))
    from verify import group_advantages, grade_completion

    rewards = [1, 1, 0.45, 1]
    assert group_advantages(rewards, "rloo") == pytest.approx([.55 / 3, .55 / 3, -.55, .55 / 3])
    assert group_advantages(rewards, "grpo") == pytest.approx([.57735, .57735, -1.73205, .57735], abs=1e-5)
    for method in ("grpo", "rloo"):
        assert group_advantages([1.0] * 4, method) == []
    item = json.loads((PACK / "training/train.jsonl").read_bytes().splitlines()[0])
    target = item["messages"][-1]["content"]
    assert grade_completion(item, target) == (True, True, 1.0)
    assert grade_completion(item, "unstructured") == (False, False, -.5)
    assert grade_completion(item, target.replace(item["metadata"]["family"], "CVE-2099-9999"))[2] < 0


def test_router_inventory_hints_preserve_ambiguity(monkeypatch):
    monkeypatch.syspath_prepend(str(PACK))
    from router_benchmark import inventory_mentions

    inventory = {"WEB": {"aliases": ["gateway"], "groups": ["WEB-LAB"]},
                 "WEB2": {"aliases": ["gateway"]}}
    assert inventory_mentions("Which CVEs affect Web2?", inventory)["matching_devices"] == ["WEB2"]
    assert inventory_mentions("Which CVEs affect the gateway?", inventory)["matching_devices"] == ["WEB", "WEB2"]
    assert inventory_mentions("Check WEB-LAB", inventory) == {"matching_devices": [], "matching_groups": ["WEB-LAB"]}
