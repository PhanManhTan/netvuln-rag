"""Integrity checks for paired retrieval and generation validation."""

import ast
import base64
import json
from pathlib import Path

import pytest

from config.settings import Settings
from evaluation import generation_validation
from evaluation.generation_validation import inspect_example, messages, prompt_digest
from evaluation.retrieval_validation import (
    CUTOFFS, PairedRetriever, aggregate, evaluate, evidence_score, membership_score, select,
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


def test_pooled_comparison_weights_each_question_once():
    class Search:
        def rankings(self, text, product):
            yield 5, {"BM25": [hit()] if text == "match" else []}

    questions = [
        dict(id=str(i), case=str(i), split=split, product_id="bind", query=query,
             gold={"A": ("CVE-2024-0001", "First evidence")})
        for i, (split, query) in enumerate([("dev", "match"), ("test", "match"), ("test", "miss")])
    ]
    pooled = aggregate(evaluate(Search(), questions, [], "overview-128", "all"))
    assert len(pooled) == 1
    assert pooled[0]["questions"] == 3
    assert pooled[0]["recall"] == pytest.approx(2 / 3)
    assert len(evaluate(Search(), questions, [], "overview-128", "dev")) == 1


def test_baseline_does_not_receive_verified_evidence():
    case = {"question": "What affects BIND 9.18.19?", "inventory": None}
    evidence = {"version": "9.18.19", "citations": [
        {"source_id": "S1", "vulnerability_id": "CVE-2024-0001", "url": "https://example.org/1"},
    ]}
    assert messages(case, None)[1]["content"] == case["question"]
    assert "own knowledge" in messages(case, None)[0]["content"]
    assert "If there is no evidence, use empty arrays" not in messages(case, None)[0]["content"]
    assert "own knowledge" not in messages(case, evidence)[0]["content"]
    assert "CVE-2024-0001" in messages(case, evidence)[1]["content"]


def test_example_separates_scope_decisions_and_checks_recorded_prompts(monkeypatch, tmp_path):
    case = {"id": "sample", "question": "Which CVEs affect BIND?", "inventory": None}
    monkeypatch.setattr(generation_validation, "load_questions", lambda: [case])
    prompt = messages(case, None)
    records = {
        "retrieval": [{"id": "sample", "status": "out_of_scope"}],
        "graded": [{"id": "sample", "stage": s} for s in generation_validation.STAGES],
        "llm": [{"id": "sample", "gate": None, "raw": "invalid", "prompt_sha256": prompt_digest(prompt)}],
    }
    for stage in ("rag", "rag_sft", "rag_sft_grpo"):
        records[stage] = [{"id": "sample", "gate": "out_of_scope", "raw": None}]
    for name, items in records.items():
        (tmp_path / f"{name}.jsonl").write_text("\n".join(map(json.dumps, items)), encoding="utf8")
    stages = inspect_example(tmp_path, "sample")["stages"]
    assert stages["llm"]["chat"] == prompt and stages["llm"]["raw"] == "invalid"
    for name in ("rag", "rag_sft", "rag_sft_grpo"):
        assert stages[name]["chat"] is None and stages[name]["gate"] == "out_of_scope"
    case["question"] = "Different question"
    with pytest.raises(ValueError, match="Prompt differs"):
        inspect_example(tmp_path, "sample")


def saved_table(book, cell_id):
    """Read a saved table even when the cell prints progress before displaying it."""
    cell = next(c for c in book["cells"] if c["id"] == cell_id)
    for output in cell["outputs"]:
        html = "".join(output.get("data", {}).get("text/html", []))
        if "<table" in html:
            return html
    pytest.fail(f"No saved table in cell {cell_id}")


@pytest.mark.parametrize("stage,charts", [("generation", 1), ("retrieval", 4), ("ranking", 1), ("catalog", 1)])
def test_validation_notebooks_keep_readable_results_and_runnable_checkouts(stage, charts):
    folder = Path("evaluation/notebooks") / f"{stage}-validation"
    book = json.loads((folder / f"{stage}-validation.ipynb").read_bytes())
    outputs = [output for cell in book["cells"] for output in cell.get("outputs", [])]
    assert all(output["output_type"] != "error" for output in outputs)
    displays = [output["data"] for output in outputs if "data" in output]
    assert any("<table" in "".join(data.get("text/html", [])) for data in displays)
    images = [data["image/png"] for data in displays if "image/png" in data]
    assert len(images) == charts
    assert all(base64.b64decode(image).startswith(b"\x89PNG\r\n\x1a\n") for image in images)
    script = "\n".join("".join(c["source"]) for c in book["cells"])
    assert "git clone" in script
    if stage == "catalog":
        assert "catalog-v1/questions.jsonl" in script and "snapshot_download(" in script
    else:
        assert "python scripts/fetch_data.py" in script
    assert "extractall" not in script and "b64decode" not in script
    examples = {
        "generation": ("input", "direct", "context", "base-answer", "sft-answer", "rl-answer",
                       "pairs", "contrast", "scope", "gate-messages", "scope-scores"),
        "retrieval": ("release-input", "one", "release-ids"),
        "catalog": ("data", "labels", "coverage", "metrics", "products", "pairs", "example"),
        "ranking": ("record-input", "counts", "right-chunk", "example", "movement"),
    }
    saved = {c["id"] for c in book["cells"] if c.get("outputs")}
    assert set(examples[stage]) <= saved
    if stage in {"catalog", "ranking"}:
        table = saved_table(book, "metrics")
        for method in ("BM25", "Dense", "Hybrid"):
            assert f">{method}<" in table
            assert f">{method} + rerank<" in table
        for label in ("Hit@1", "Hit@5", "MRR@5"):
            assert label in table
        if stage == "ranking":
            assert "Recall@5" in table and "paired" in saved and "paired.json" in script
        else:
            assert "Macro Hit@1" in table and 'queries = cases[["product", "question"]]' in script
            product_table = saved_table(book, "products")
            for product in json.loads(Path("src/config/products.json").read_bytes())["products"]:
                assert product["display_name"] in product_table
        assert "split" not in table and 'groupby("method"' in script
        assert script.index("gold.json") < script.index("def search(") < script.index("retrieved.json")
        assert "def search(text, product)" in script
        assert "gold" not in script.split("def search(")[1].split("results =")[0]
    else:
        assert f"python -m evaluation.{stage}_validation" in script
    if stage == "retrieval":
        assert "--compare-all" in script
        assert "selection.json" not in script


def notebook_scorer(stage):
    book = Path("evaluation/notebooks") / f"{stage}-validation" / f"{stage}-validation.ipynb"
    cells = {c["id"]: "".join(c["source"]) for c in json.loads(book.read_bytes())["cells"]}
    function = ast.parse(cells["metrics"]).body[0]
    assert isinstance(function, ast.FunctionDef) and function.name == "score"
    namespace = {}
    exec(compile(ast.Module([function], type_ignores=[]), "metrics", "exec"), namespace)
    return namespace["score"]


def test_catalog_ranking_counts_distinct_documents_and_zeroes_mrr_beyond_five():
    score = notebook_scorer("catalog")
    assert score(["a", "a", "b"], ["b"]) == {
        "First result": "a", "Rank": 2, "Hit@1": 0, "Hit@5": 1, "Recall@5": 1, "MRR@5": .5,
    }
    assert score(["a", "a"], ["a"])["Hit@1"] == 1
    assert score(["b"], ["a", "b"])["Hit@1"] == 1
    assert score(["b"], ["a", "b"])["Recall@5"] == .5
    assert score(list("abcdef"), ["e"])["MRR@5"] == .2
    assert score(list("abcdef"), ["f"])["MRR@5"] == 0
    assert score([], ["b"]) == {
        "First result": None, "Rank": None, "Hit@1": 0, "Hit@5": 0, "Recall@5": 0, "MRR@5": 0,
    }


def test_fixed_chunk_scoring_requires_the_expected_passage_and_counts_an_item_once():
    score = notebook_scorer("ranking")
    labels = [{"chunks": ["a", "b"]}, {"chunks": ["x"]}]
    result = score(["wrong", "b", "a", "wrong2", "wrong3", "x"], labels)
    assert result == {"Hit@1": 0, "Hit@5": 1, "Recall@5": .5, "MRR@5": .5, "First rank": 2}
    assert score(["a"], [{"chunks": []}])["Recall@5"] == 0
