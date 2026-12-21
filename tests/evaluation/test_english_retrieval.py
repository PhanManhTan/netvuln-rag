import ast
from collections import Counter
import json
from pathlib import Path
from statistics import mean

import pytest

from evaluation.benchmarks.audit_generation import audit, read_rows, validate
from rag.generation.scope import INTENT_PROMPT

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data/benchmarks/retrieval-en"
RESULTS = ROOT / "evaluation/results/retrieval-en"


def test_english_inputs_and_router_examples():
    assert INTENT_PROMPT.isascii()
    assert all(f'"action":"{name}"' in INTENT_PROMPT for name in
               ("version", "device", "public_cve", "out_of_scope", "clarify", "multiple"))
    questions = read_rows(DATA / "semantic_cases.jsonl")
    assert all(q["language"] == "EN" for q in questions)
    assert Counter(q["split"] for q in questions) == {"dev": 18, "test": 34}
    dev = {q["case"] for q in questions if q["split"] == "dev"}
    assert dev.isdisjoint(q["case"] for q in questions if q["split"] == "test")
    questions = read_rows(DATA / "chunk_cases.jsonl")
    assert len(questions) == 18 and all(q["language"] == "en" and q["expected"] for q in questions)


def test_published_scores_recompute_from_ranks():
    for name in ("online", "semantic"):
        rows = read_rows(RESULTS / f"{name}_ranks.jsonl")
        summary = json.loads((RESULTS / f"{name}.json").read_text(encoding="utf-8"))
        questions = read_rows(DATA / ("chunk_cases.jsonl" if name == "online" else "semantic_cases.jsonl"))
        for method in {r["method"] for r in rows}:
            group = {r["id"]: r for r in rows if r["method"] == method}
            assert group.keys() == {q["id"] for q in questions}
            if name == "online":
                score = mean(sum(rank <= 5 for rank in group[q["id"]]["ranks"]) / len(q["expected"]) for q in questions)
                assert score == pytest.approx(summary["scores"][method]["all"]["chunk_recall@5"])
            else:
                for split in ("dev", "test"):
                    score = mean(group[q["id"]]["recall_at_5"] for q in questions if q["split"] == split)
                    result = next(s for s in summary if s["method"] == method and s["split"] == split)
                    assert score == pytest.approx(result["recall_at_5"])


@pytest.mark.parametrize("path", ["generation-suite/generation_suite", "generation-rl-tuning/generation_rl_tuning"])
def test_prompt_budget_preserves_required_sources(path):
    notebook = json.loads((ROOT / f"evaluation/notebooks/{path}.ipynb").read_text(encoding="utf-8"))
    functions = [node for cell in notebook["cells"] if cell["cell_type"] == "code"
                 for node in ast.parse("".join(line for line in cell["source"] if not line.startswith("%"))).body
                 if isinstance(node, ast.FunctionDef)]
    fit = next(node for node in functions if node.name == "fit_prompt")
    scope = {"chat": list, "MAX_PROMPT": 30}
    exec(compile(ast.Module(body=[fit], type_ignores=[]), path, "exec"), scope)
    row = {"id": "test", "prompt": "Q\nEvidence:\n[S1] irrelevant passage\n[S2] required",
           "evidence": [{"label": "S1", "text": "irrelevant passage"}, {"label": "S2", "text": "required"}],
           "gold": [["host", "related", "example", ["S2"]]]}
    scope["fit_prompt"](row)
    assert row["prompt"] == "Q\nEvidence:\n[S2] required"
    assert row["gold"][0][3] == ["S2"]
    scope["MAX_PROMPT"] = 2
    with pytest.raises(ValueError, match="Required evidence"):
        scope["fit_prompt"](row)


def test_audit_distinguishes_distractors_from_gold_overlap():
    row = {"id": "one", "family": "a", "task": "identify", "split": "train", "question": "Which?",
           "prompt": "Which?\n[S1] A\n[S2] B", "facts": [{"host": "web"}],
           "evidence": [{"label": f"S{i}", "cve": c, "url": "about:blank", "text": c}
                        for i, c in enumerate("AB", 1)], "gold": [["web", "related", "A", ["S1"]]]}
    second = dict(row, id="two", split="test", family="b", gold=[["web", "related", "B", ["S2"]]])
    pair = audit([row, second])["overlap"]["train_test"]
    assert pair["gold"] == 0 and pair["later_gold_in_earlier_evidence"] == ["B"]
    second["gold"][0][3] = ["S1"]
    assert list(validate(second)) == ["mismatched citation"]
