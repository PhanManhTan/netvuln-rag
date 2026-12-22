"""Protect case coverage and ensure the full replay never builds prompts from labels."""
import pytest

from evaluation.bilingual import save
from evaluation.bilingual_generation import load_application_trace
from evaluation.full_validation import extra_cases


def test_extra_templates_cover_every_release_and_both_languages():
    questions = [dict(product=p, release=v, kind="list", lang="en")
                 for p in ("openssh", "bind") for v in ("1.0", "1.1")]
    cases = list(extra_cases(questions))
    assert len({q["id"] for q in cases}) == len(questions) * 10 * 2
    for q in questions:
        group = [r for r in cases if (r["product"], r["release"]) == (q["product"], q["release"])]
        assert sorted(r["lang"] for r in group) == ["en"] * 10 + ["vi"] * 10
        assert {r["status"] for r in group} == {"answered", "insufficient_evidence", "clarification_needed",
                                                "out_of_scope"}
        stale, = [r for r in group if r["kind"] == "stale" and r["lang"] == "vi"]
        assert stale["inventory"]["running"]
        stopped, = [r for r in group if r["kind"] == "stopped" and r["lang"] == "en"]
        assert not stopped["inventory"]["running"]


def example_trace(folder):
    inputs = [
        dict(id="a", question="Which CVEs affect OpenSSH 9.8p1?", kind="list", inventory=None, split="dev"),
        dict(id="b", question="Which CVEs affect SSH-A?", kind="device", split="test",
             inventory={"device_id": "SSH-A", "version": "9.7p1"}),
    ]
    predictions = []
    for row in inputs:
        save(folder / f"application-{row['split']}.jsonl",
             [{**row, "lang": "en", "expected": ["CVE-2000-0001"], "release": "ignored"}])
        predictions.append({**row, "lang": "en", "encoder": "E5-base", "budget": 256, "status": "answered",
                            "citations": [{"source_id": "S1", "vulnerability_id": "CVE-2000-0002"}],
                            "answer": "CVE-2000-0002 [S1]"})
    return predictions


def test_generation_derives_each_release_from_question_or_inventory(tmp_path):
    predictions = example_trace(tmp_path)
    save(tmp_path / "answers.jsonl", [dict(encoder="MiniLM"), *reversed(predictions)])
    cases, trace = load_application_trace(tmp_path)
    assert [q["id"] for q in cases] == ["a", "b"]
    assert trace["a"]["version"] == "9.8p1"
    assert trace["b"]["version"] == "9.7p1"
    assert "CVE-2000-0001" not in str(trace)


@pytest.mark.parametrize("problem", ["missing", "duplicate", "question", "inventory", "budget"])
def test_replay_rejects_incomplete_or_changed_inputs(tmp_path, problem):
    predictions = example_trace(tmp_path)
    if problem == "missing":
        predictions.pop()
    elif problem == "duplicate":
        predictions.append(predictions[0])
    else:
        predictions[0][problem] = "changed"
    save(tmp_path / "answers.jsonl", predictions)
    with pytest.raises(ValueError):
        load_application_trace(tmp_path)


def test_batches_save_a_tail_and_stop_before_publishing_a_partial_result(tmp_path):
    from evaluation.full_validation import batches

    cases = [{"id": str(i)} for i in range(5)]

    def complete(part):
        return [dict(id=q["id"], correct=True) for q in part]

    out = list(batches(cases, 2, complete, tmp_path, "ok"))
    assert [r["id"] for r in out] == ["0", "1", "2", "3", "4"]
    assert len(list(tmp_path.glob("ok-*.jsonl"))) == 3
    with pytest.raises(ValueError, match="duplicate"):
        list(batches(cases, 2, lambda part: [part[0], part[0]], tmp_path, "bad"))
    assert not list(tmp_path.glob("bad-*.jsonl"))


def test_ranking_batches_require_every_method_for_each_id(tmp_path):
    from evaluation.full_validation import batches

    with pytest.raises(ValueError, match="Missing"):
        list(batches([{"id": "a"}], 1, lambda part: [dict(id="a", method="BM25")],
                     tmp_path, "ranking", ("BM25", "Dense"))


def test_filtering_only_removes_ids_and_full_matching_can_recover_more():
    from evaluation.full_validation import retrieval_rows

    questions = [dict(id="q", split="test", status="answered", expected=["a", "b", "c"]),
                 dict(id="control", status="out_of_scope")]
    results = [dict(shortlists={5: ["d"], 20: ["a", "d"]}, verified=["b", "a"]), {}]
    rows = list(retrieval_rows(questions, results))
    assert len(rows) == 5
    raw, filtered, matched = [r for r in rows if r["k"] == 20]
    assert raw["extras"] == ["d"] and raw["hits"] == 1
    assert filtered["extras"] == [] and filtered["hits"] == 1
    assert matched["hits"] == 2 and matched["misses"] == ["c"] and not matched["exact"]


def test_compare_saves_only_current_stage_in_short_tail(tmp_path, monkeypatch):
    from evaluation import bilingual_generation as generation
    from data.nt539.end_to_end.score import rows

    monkeypatch.setattr(generation, "catalog", lambda: set())
    cases = [dict(id=str(i), product="bind", lang="en", kind="missing", status="out_of_scope",
                  expected=[]) for i in range(3)]
    blocked = [dict(id=q["id"], gate="out_of_scope", clipped=False, raw=None) for q in cases]
    trace = {q["id"]: dict(status=q["status"], citations=[]) for q in cases}
    for stage in ("rag", "rag_sft"):
        save(tmp_path / f"{stage}.jsonl", blocked)
    generation.compare(cases, trace, tmp_path, ["rag", "rag_sft"], batch_size=2)
    tail, = rows(tmp_path / "batches/rag_sft-0002.jsonl")
    assert (tail["id"], tail["stage"], tail["exact"]) == ("2", "rag_sft", True)
    assert len(rows(tmp_path / "graded.jsonl")) == 6)
