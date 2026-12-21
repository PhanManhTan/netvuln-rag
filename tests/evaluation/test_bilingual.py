"""Offline regression checks for pairing, model inputs and advisory-level metrics."""
import json

import pandas as pd
import pytest

from data.nt539.end_to_end.score import grade
from evaluation import bilingual_generation as generation
from evaluation.bilingual import DETAIL, freeze, groups, paired, save
from evaluation.bilingual_application import RecordedAction, score_answer
from evaluation.bilingual_search import choose, fuse, score
from rag.generation.scope import ScopeRouter


def test_translation_stays_in_its_release_group(tmp_path):
    keys = [("bind", str(k)) for k in range(10)]
    assert groups(keys) == groups(list(reversed(keys)))
    assert len([v for v in groups(keys).values() if v == "dev"]) == 3
    rows = list(paired("bind/test", "bind", "dev", "English", "Vietnamese"))
    rows[1]["split"] = "test"
    with pytest.raises(ValueError, match="crossed"):
        freeze(rows, tmp_path, "test")


def test_document_rank_skips_repeated_chunks():
    result = score(["x", "x", "x", "y", "z"], ["y", "other"])
    assert result == dict(first="x", rank=2, hit1=0, hit5=1, recall5=.5, mrr5=.5)
    assert score([], ["missing"])["mrr5"] == 0
    assert fuse(["one", "shared"], ["two", "shared"], 1) == ["shared"]


def test_selection_never_accepts_test_metrics():
    rows = [dict(encoder="none", method="BM25", depth=k, tokens=128, lang=lang,
                 hit1=.5, hit5=1, recall5=1, mrr5=.7, split="dev")
            for k in (20, 5) for lang in ("vi", "en")]
    assert choose(pd.DataFrame(rows)).iloc[0].depth == 5
    rows[-1]["split"] = "test"
    with pytest.raises(ValueError, match="Dev"):
        choose(pd.DataFrame(rows))


def test_routing_replay_goes_through_runtime_schema():
    router = ScopeRouter(RecordedAction("version"), "frozen")
    assert router.decide("Which CVEs affect BIND 9.18.41?", None, None) == "version"


def test_set_membership_and_link_quality_are_distinct():
    a, b = "CVE-2024-0001", "CVE-2024-0002"
    row = dict(status="answered", expected=[a, b])
    result = score_answer(row, dict(status="answered", affected_cves=[b, a],
                          citations=[dict(vulnerability_id=c, url=DETAIL+b) for c in (a, b)]))
    assert result["exact"] == 1 and result["correct"] == 1 and result["links"] == 2
    raw = json.dumps(dict(answer=f"{b} [S1], {a} [S2]", verdict="affected",
                          asserted_cves=[b, a], affected_cves=[a, b]))
    pred = dict(gate=None, raw=raw, clipped=False)
    gold = dict(verdict="affected", ids=[a, b], claims=[a, b])
    wrong = grade(pred, gold, {"S1": a, "S2": b}, {a, b})
    assert wrong["exact"] and not wrong["strict"] and wrong["correct_links"] == 0
    assert grade(pred, gold, {"S1": b, "S2": a}, {a, b})["strict"]


def test_no_retrieval_leakage_and_no_missing_predictions(tmp_path, monkeypatch):
    monkeypatch.setattr(generation, "catalog", lambda: set())
    case = dict(id="a", question="Install BIND", inventory=None, status="out_of_scope",
                expected=[], product="bind", lang="en", kind="unrelated")
    trace = {"a": dict(status="out_of_scope", citations=[])}
    path = tmp_path / "llm.jsonl"
    save(path, [])
    with pytest.raises(ValueError, match="Missing"):
        generation.compare([case], trace, tmp_path, ["llm"])
    save(path, [dict(id="a", gate="out_of_scope", raw=None)])
    with pytest.raises(ValueError, match="always generate"):
        generation.compare([case], trace, tmp_path, ["llm"])
    save(path, [dict(id="a", gate=None, raw="{}", prompt_sha256="changed")])
    with pytest.raises(ValueError, match="Unexpected input"):
        generation.compare([case], trace, tmp_path, ["llm"])
