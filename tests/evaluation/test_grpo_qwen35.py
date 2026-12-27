"""The RL reward must prefer a complete, correctly cited list over every kind of copying mistake."""
import json

import pytest

pytest.importorskip("torch")
from training.grpo_qwen35 import KINDS, advantages, reward, select  # noqa: E402

IDS = [f"CVE-2020-{1000 + i}" for i in range(10)]


def reply(ids, labels=None):
    labels = labels or [f"S{i + 1}" for i in range(len(ids))]
    return json.dumps(dict(verdict="affected", answer=", ".join(f"{c} [{s}]" for c, s in zip(ids, labels)),
                           asserted_cves=ids, affected_cves=ids))


def row(kind="list", matches=10):
    return dict(id=kind, messages=[{}, {}, dict(content=reply(IDS))],
                metadata=dict(kind=kind, matches=matches, prompt_tokens=10, target_tokens=10,
                              evidence_map={f"S{i + 1}": c for i, c in enumerate(IDS)}))


def test_each_mistake_lowers_the_reward():
    labels = [f"S{i + 1}" for i in range(10)]
    assert reward(row(), reply(IDS)) == 1
    dropped = reward(row(), reply(IDS[:-1]))
    swapped = reward(row(), reply(IDS, [labels[1], labels[0], *labels[2:]]))
    invented = reward(row(), reply([*IDS[:-1], "CVE-2099-9999"]))
    assert dropped < 1 and swapped < 1 and invented < 0
    assert reward(row(), reply(IDS) + '"') == -1


def test_identical_rewards_give_no_update():
    assert advantages([1., 1., 1.]) is None
    best, worst = advantages([1., -1.])
    assert best > 0 > worst


def test_selection_keeps_list_questions_with_evidence(tmp_path):
    rows = [row(k) for k in [*KINDS, "detail", "correction", "no_match"]] + [row("list", 0), row("list", 2)]
    (tmp_path / "train.jsonl").write_text("\n".join(map(json.dumps, rows)), encoding="utf8")
    chosen = select(tmp_path / "train.jsonl", 100)
    assert {r["metadata"]["kind"] for r in chosen} == KINDS and all(r["metadata"]["matches"] for r in chosen)
    assert len(chosen) == len(KINDS) + 1
