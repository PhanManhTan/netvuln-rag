import random

from data_pipeline.schemas import SourceReference, VersionRule, VulnerabilityRecord
from rag.generation.answers import parse_answer
from training.build_version_sft import branch, build, candidate_versions, holdout_branches
from training.rewards import score_version_answer
import csv, json


def record(cve, start, end, published="2024-05-01"):
    return VulnerabilityRecord(
        record_id=f"demo:{cve}", vulnerability_id=cve, product_id="demo", vendor="v", product="demo", display_name="Demo",
        description=f"{cve} flaw in Demo.", published=published, cvss={"score": 7.5, "severity": "HIGH", "version": "3.1"},
        sources=(SourceReference(authority="nvd", source_id=f"nvd:{cve}", source_type="nvd_cve", title="t",
                                 url=f"https://nvd.nist.gov/vuln/detail/{cve}"),),
        applicability=(VersionRule(source_id=f"nvd:{cve}", authority="nvd", status="affected",
                                   version_start_including=start, version_end_excluding=end),))


RECORDS = [record(f"CVE-2024-{i:04d}", f"{1 + i % 4}.0", f"{3 + i % 4}.5") for i in range(1, 15)]


def test_holdout_uses_minor_branch(tmp_path):
    path = tmp_path / "answers.csv"
    path.write_text("product,version\nDemo,2.1.3\n", encoding="utf-8")
    assert holdout_branches([path]) == {("demo", "2.1")}
    assert branch("9.8p1") == "9.8"


def test_rows_are_valid_scoreable_and_exclude_held_out_versions():
    held = {("demo", "2.0"), ("demo", "2.1")}
    data = build({"demo": RECORDS}, {}, held, per_product=30, seed=3, max_chars=6000, val_share=0.2)
    assert data["train"] and data["validation"]
    for row in data["train"] + data["validation"]:
        meta = row["metadata"]
        assert branch(meta["version"]) not in {"2.0", "2.1"}
        target = row["messages"][2]["content"]
        assert not parse_answer(target).error
        result = score_version_answer(target, set(meta["gold_affected"]), meta["evidence_map"])
        assert result["reward"] == 1.0, (meta, result)
        assert len(row["messages"][1]["content"]) < 8000


def test_candidate_versions_come_from_rules():
    assert {"1.0", "3.5"} <= set(candidate_versions(RECORDS))
