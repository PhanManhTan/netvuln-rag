"""Integrity checks for paired retrieval and generation validation."""

import json
from pathlib import Path

import pytest

from config.settings import Settings
from evaluation.generation_validation import messages
from evaluation.retrieval_validation import (
    CUTOFFS, PairedRetriever, evidence_score, membership_score, select,
)
from rag.retrieval.models import SearchResult
from rag.retrieval.retriever import Retriever


def hit(identifier="CVE-2024-0001", text="First evidence", url="https://example.org/1"):
    return SearchResult(identifier, 1, identifier, "overview", text, url)


def test_anchor_needs_the_identifier_and_the_reviewed_phrase():
    anchors = {"A": ("CVE-2024-0001", "FIRST evidence")}
    items = [hit("CVE-2024-0002"), hit(text="Something else"), hit(text="First\n  evidence")]
    assert evidence_score(items[:2], anchors)["recall"] == 0
    assert evidence_score(items, anchors)["mrr"] == pytest.approx(1/3)


def test_membership_keeps_wrong_links_separate_from_correct_ids():
    gold = {"must_include": ["CVE-2024-0001"], "gold_refs": '{"CVE-2024-0001":["https://example.org/1"]}'}
    wrong = hit(url="https://example.org/other")
    assert membership_score([wrong], gold)["exact"] == 1
    assert membership_score([wrong], gold)["linked"] == 0
    assert membership_score([], gold)["misses"] == gold["must_include"]
    assert membership_score([hit(), hit("CVE-2024-9999")], gold)["precision"] == .5


def test_cached_first_stage_matches_production_rrf_for_each_depth(monkeypatch):
    items = [hit(f"CVE-2024-{i:04d}") for i in range(180)]
    monkeypatch.setattr(Retriever, "_bm25_search", lambda self, q, k, product, **kw: items[:k])
    monkeypatch.setattr(Retriever, "_dense_search", lambda self, q, k, product, **kw: items[::-1][:k])
    prod, paired = Retriever(Settings()), PairedRetriever(Settings())
    for allowed in (None, {item.vulnerability_id for item in items}):
        for k, orders in paired.rankings("test", "bind", allowed):
            assert orders["Hybrid"] == prod._hybrid_search("test", k, "bind", allowed_cves=allowed)


def test_selection_ignores_test_performance_and_excludes_truncated_profiles():
    profiles = [dict(variant=v, truncated=int(v == "whole"), chunks=n)
                for n, v in enumerate(("whole", "A", "B"), 1)]
    summary = []
    for profile in profiles:
        v = profile["variant"]
        for k in CUTOFFS:
            for task in ("semantic", "version"):
                value = min(1, k / (10 if task == "semantic" else 20))
                summary.append(dict(variant=v, split="dev", task=task, method="Hybrid", k=k,
                                    recall=value if v != "B" else value * .7, mrr=.4))
    selected = select(summary, profiles)
    assert selected["variant"] == "A"
    assert selected["hybrid_k"] == 20
    assert selected == select(summary + [dict(r, split="test", recall=1) for r in summary], profiles)


def test_baseline_does_not_receive_verified_evidence():
    case = {"question": "What affects BIND 9.18.19?", "inventory": None}
    evidence = {"version": "9.18.19", "citations": [
        {"source_id": "S1", "vulnerability_id": "CVE-2024-0001", "url": "https://example.org/1"},
    ]}
    assert messages(case, None)[1]["content"] == case["question"]
    assert "CVE-2024-0001" in messages(case, evidence)[1]["content"]


@pytest.mark.parametrize("stage", ["generation", "retrieval", "ranking"])
def test_validation_notebooks_are_private_clean_checkouts(stage):
    folder = Path("evaluation/notebooks") / f"{stage}-validation"
    metadata = json.loads((folder / "kernel-metadata.json").read_bytes())
    assert metadata["is_private"] is True
    assert metadata["id"] == f"phanmnhtn/netvuln-{stage}-validation"
    book = json.loads((folder / metadata["code_file"]).read_bytes())
    assert all(not c.get("outputs") for c in book["cells"])
    script = "\n".join("".join(c["source"]) for c in book["cells"])
    assert "git clone" in script and "python scripts/fetch_data.py" in script
    assert f"python -m evaluation.{stage}_validation" in script
    assert "b64decode" not in script
