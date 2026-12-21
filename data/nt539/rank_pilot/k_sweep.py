"""Replay recorded scope decisions and measure each actual retrieval cutoff separately."""
from unittest.mock import patch
from pipeline_probe import make_engine, OUT, json, Path
from evaluation.qa_rubric import read_answers
from rag.retrieval.retriever import Retriever


def run():
    labels = {r["case_id"]: sorted(c for c, reason in r["extra_cve_reasons"].items()
                                   if reason == "verified_missing_cpe")
              for r in read_answers(Path("data/reference/nvd/version-gold/2026-12-11/answers.csv"))}
    rag, db = make_engine()
    rows = [json.loads(x) for x in (OUT/"pipeline.jsonl").read_bytes().splitlines()]
    original = Retriever._hybrid_search
    ranked = []

    def capture(self, *args, **kwargs):
        results = original(self, *args, **kwargs)
        ranked.append([r.vulnerability_id for r in results])
        return results

    reports = []
    with patch.object(Retriever, "_hybrid_search", capture):
        for k in (3, 5, 10, 20, 50):
            for r in rows:
                if r["status"] != "answered":
                    continue
                ranked.clear()
                with patch.object(rag.scope_router, "decide", return_value=r["model"]):
                    result = rag.ask(r["question"], top_k=k)
                assert len(ranked) == 1
                confirmed = result["affected_cves"]
                assert sorted(confirmed) == sorted(r["affected"])
                assert sorted((v["vulnerability_id"],v["url"]) for v in result["citations"]) == sorted(
                    (v["vulnerability_id"],v["url"]) for v in r["citations"])
                candidates = [c["vulnerability_id"] for c in result["unverified_cve_candidates"]]
                assert not set(candidates).intersection(confirmed)
                reports.append(dict(k=k,id=r["id"],ranked=ranked[0],confirmed=confirmed,candidates=candidates,
                                    reviewed=labels[r["gold"]]))
            items = [r for r in reports if r["k"] == k]
            print(k, sum(len(set(r["ranked"]) & set(r["confirmed"])) for r in items),
                  sum(len(r["confirmed"]) for r in items), sum(len(r["candidates"]) for r in items),
                  sum(len(set(r["reviewed"]) & set(r["candidates"])) for r in items),flush=True)
    (OUT/"top_k.jsonl").write_bytes("".join(json.dumps(r)+"\n" for r in reports).encode())
    db.close()


if __name__ == "__main__":
    run()
