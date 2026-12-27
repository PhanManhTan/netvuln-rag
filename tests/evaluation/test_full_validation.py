"""Protect case coverage and ensure the full replay never builds prompts from labels."""
from types import SimpleNamespace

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
                            "citations": [{"source_id": "S1", "vulnerability_id": "CVE-2000-0002",
                                           "url": URL + "CVE-2000-0002"}],
                            "answer": f"Heading\n[S1] CVE-2000-0002 | HIGH | 2024-02-13 | {URL}CVE-2000-0002"})
    return predictions


URL = "https://nvd.nist.gov/vuln/detail/"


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
                     tmp_path, "ranking", ("BM25", "Dense")))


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
    assert len(rows(tmp_path / "graded.jsonl")) == 6


def test_probe_reports_the_production_shortlist_after_extra_depths(monkeypatch):
    from evaluation.full_validation import RetrievalProbe
    from rag.retrieval.retriever import Retriever

    # Stand in for hybrid ranking. Every depth returns its first k identifiers.
    monkeypatch.setattr(Retriever, "_inventory_priorities",
                        lambda self, query, limit: {f"CVE-2000-{i:04d}": i for i in range(limit)})
    probe = RetrievalProbe.__new__(RetrievalProbe)
    top = probe._inventory_priorities(None, 20)
    assert {k: len(v) for k, v in probe.pools.items()} == {20: 20, 1: 1, 5: 5, 10: 10, 50: 50}
    assert probe.shortlist == top and len(probe.shortlist) == 20


@pytest.mark.parametrize("status, review, pools, valid", [
    ("answered", [], {20: ["CVE-2000-0001"]}, True),
    ("insufficient_evidence", [{"vulnerability_id": "CVE-2000-0002"}], {20: ["CVE-2000-0002"]}, True),
    ("out_of_scope", [], {}, True),
    ("answered", [], {}, False),
    ("out_of_scope", [], {20: ["CVE-2000-0001"]}, False),
])
def test_trace_accepts_a_search_that_only_found_conditional_records(monkeypatch, status, review, pools, valid):
    import evaluation.full_validation as module

    engine = SimpleNamespace()

    def replay(engine, queries, name):
        engine.pools = pools
        yield dict(id="q", status=status, citations=[], review=review)

    monkeypatch.setattr(module, "replay", replay)
    if valid:
        row, = module.trace_retrieval(engine, [dict(id="q")])
        assert row["shortlists"] == pools
    else:
        with pytest.raises(ValueError, match="retrieval trace"):
            list(module.trace_retrieval(engine, [dict(id="q")]))


def test_dated_prompt_copies_displayed_dates_and_plain_keeps_the_old_prompt(tmp_path):
    from evaluation.generation_validation import messages

    save(tmp_path / "answers.jsonl", example_trace(tmp_path))
    cases, dated = load_application_trace(tmp_path, "dated")
    _, plain = load_application_trace(tmp_path)
    new = messages(cases[0], dated["a"])[1]["content"]
    old = messages(cases[0], plain["a"])[1]["content"]
    assert new.endswith(f"[S1] CVE-2000-0002 | HIGH | 2024-02-13 | {URL}CVE-2000-0002")
    assert old.endswith(f"[S1] CVE-2000-0002 | {URL}CVE-2000-0002")
    assert "CVE-2000-0001" not in new


def test_dated_prompt_rejects_a_citation_without_its_displayed_line(tmp_path):
    predictions = example_trace(tmp_path)
    predictions[0]["answer"] = "CVE-2000-0002 [S1]"
    save(tmp_path / "answers.jsonl", predictions)
    with pytest.raises(ValueError, match="displayed evidence"):
        load_application_trace(tmp_path, "dated")
    assert load_application_trace(tmp_path)


def test_diagnosis_separates_evidence_clipping_format_and_model(tmp_path, monkeypatch):
    import json
    from evaluation import bilingual_generation as generation
    from evaluation.generation_validation import messages, prompt_digest
    from data.nt539.end_to_end.score import rows

    monkeypatch.setattr(generation, "catalog", lambda: set())
    a, b = "CVE-2000-0001", "CVE-2000-0002"

    def reply(*ids):
        return json.dumps(dict(verdict="affected", answer=", ".join(f"{c} [S{i}]" for i, c in enumerate(ids, 1)),
                               asserted_cves=list(ids), affected_cves=list(ids)))

    plans = {  # expected IDs, supplied IDs, model output, clipped
        "format": ([a], [a], reply(a) + '"', False),
        "upstream": ([a, b], [a], reply(a), False),
        "clipped": ([a], [a], reply(a)[:30], True),
        "model": ([a, b], [a, b], reply(a), False),
        "exact": ([a], [a], reply(a), False),
    }
    cases, trace, preds = [], {}, []
    for key, (expected, supplied, raw, clipped) in plans.items():
        q = dict(id=key, product="bind", lang="en", kind="list", status="answered", expected=expected,
                 question="Which CVEs affect BIND 9.18.19?", inventory=None)
        ev = dict(version="9.18.19", status="answered", citations=[
            dict(source_id=f"S{i}", vulnerability_id=c, url=URL + c) for i, c in enumerate(supplied, 1)])
        cases.append(q)
        trace[key] = ev
        preds.append(dict(id=key, gate=None, clipped=clipped, raw=raw, prompt_sha256=prompt_digest(messages(q, ev))))
    save(tmp_path / "rag.jsonl", preds)
    generation.compare(cases, trace, tmp_path, ["rag"], batch_size=10)
    graded = {r["id"]: r for r in rows(tmp_path / "graded.jsonl")}
    assert {k: r["cause"] for k, r in graded.items()} == {k: k for k in plans}
    assert graded["format"]["lenient_exact"] and not graded["format"]["exact"]
    assert graded["upstream"]["faithful"] and not graded["model"]["faithful"]
    summary, = json.loads((tmp_path / "score-all.json").read_text())
    # Invalid JSON copies nothing, so only the upstream and exact replies are faithful.
    assert (summary["generated"], summary["faithful"], summary["copy_recall"]) == (5, 2, 0.5)
    assert (summary["cause_format"], summary["lenient_exact"]) == (1, 2)
