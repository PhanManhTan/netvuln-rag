"""Verifiable reward for the version-list task. No human labels are needed.

Gold comes from NVD CPE rules (see build_version_sft.py), so the reward is a
pure function of the model's JSON answer, the gold CVE set and the CVEs that
were actually shown in the prompt.
"""

from __future__ import annotations

import json
import re
from typing import Any

from rag.generation.answers import find_citation_ids, parse_answer
from rag.identifiers import find_cve_ids

W_F1, W_EXACT, W_VERDICT, W_CITE = 0.55, 0.15, 0.10, 0.20
HALLUCINATION_PENALTY = 0.5
FALSE_POSITIVE_PENALTY = 0.1  # shown in the prompt but not in gold: discourages listing every block
FORMAT_FAILURE = -1.0
_CLAUSE = re.compile(r"[;\n]|(?<=[.!?])\s+")


def _f1(predicted: set[str], gold: set[str]) -> float:
    if not predicted and not gold:
        return 1.0
    hits = len(predicted & gold)
    if not hits:
        return 0.0
    precision, recall = hits / len(predicted), hits / len(gold)
    return 2 * precision * recall / (precision + recall)


def _citation_recall(answer: str, cves: set[str], evidence: dict[str, str]) -> float:
    """Share of correctly named CVEs cited with the source label of that same CVE."""
    if not cves:
        return 1.0
    cited = set()
    for clause in _CLAUSE.split(answer):
        tags = find_citation_ids(clause)
        for cve in find_cve_ids(clause):
            if any(evidence.get(tag) == cve for tag in tags):
                cited.add(cve)
    return len(cited & cves) / len(cves)


def score_version_answer(text: str, gold: set[str], evidence: dict[str, str],
                         gold_asserted: set[str] | None = None) -> dict[str, float]:
    """Score one completion. `evidence` maps source labels (S1...) to the CVE shown there."""
    parsed = parse_answer(text)
    if parsed.error or not parsed.structured or parsed.affected_cves is None or parsed.verdict is None:
        return {"reward": FORMAT_FAILURE, "format_ok": 0.0}
    predicted = set(parsed.affected_cves)
    # A correction can cite a record while leaving the list of matching releases empty.
    required = gold if gold_asserted is None else gold_asserted
    asserted = set(parsed.asserted_cves or ())
    shown = set(evidence.values())
    hallucinated = set(find_cve_ids(parsed.answer)) - shown
    unsupported_citations = find_citation_ids(parsed.answer) - evidence.keys()
    expected_verdict = "affected" if gold else "insufficient_evidence"
    parts = {
        "f1": _f1(predicted, gold),
        "exact": float(predicted == gold and asserted == required),
        "verdict": float(parsed.verdict == expected_verdict),
        "citation": _citation_recall(parsed.answer, required, evidence),
    }
    false_positives = (predicted & shown) - gold
    unsupported = len(hallucinated) + len(unsupported_citations)
    penalty = min(1.0, HALLUCINATION_PENALTY * unsupported) + min(0.5, FALSE_POSITIVE_PENALTY * len(false_positives))
    reward = (W_F1 * parts["f1"] + W_EXACT * parts["exact"]
              + W_VERDICT * parts["verdict"] + W_CITE * parts["citation"] - penalty)
    return {"reward": max(-1.0, min(1.0, reward)), "format_ok": 1.0,
            "hallucinated": float(len(hallucinated)), "unsupported_citations": float(len(unsupported_citations)),
            "false_positives": float(len(false_positives)), **parts}


def _text(completion: Any) -> str:
    if isinstance(completion, str):
        return completion
    if isinstance(completion, list) and completion:  # conversational format
        return str(completion[-1].get("content", ""))
    return ""


def grpo_reward(prompts, completions, gold_affected, evidence_map, gold_asserted=None, **_):
    """TRL GRPOTrainer reward function; extra dataset columns arrive as keyword lists."""
    rewards = []
    expected = gold_affected if gold_asserted is None else gold_asserted
    for completion, gold, evidence, claims in zip(completions, gold_affected, evidence_map, expected, strict=True):
        evidence = json.loads(evidence) if isinstance(evidence, str) else evidence
        rewards.append(score_version_answer(_text(completion), set(gold), evidence, set(claims))["reward"])
    return rewards
