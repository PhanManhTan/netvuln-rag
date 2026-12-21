"""Score application rule enumeration with the resolved product and release supplied."""
from pathlib import Path
import sys
from build import HERE, ROOT, read, write

sys.path.insert(0, str(HERE.parents[2] / "src"))
try:
    from data_pipeline.schemas import VersionRule
    from data_pipeline.versioning import VersionMatcher
except ModuleNotFoundError as exc:
    if exc.name != "data_pipeline":
        raise
    from knowledge.schemas import VersionRule
    from knowledge.versioning import VersionMatcher


def enumerate_matches(matcher, records, product, version, evidence):
    result = {}
    for label, cid in evidence.items():
        record = records[cid]
        if record["product"] != product:
            continue
        rules = [VersionRule(**block["rule"], authority="nvd", source_id=label)
                 for block in record["rules"]]
        if matcher.evaluate(cid, version, rules).status.value == "affected":
            result[label] = cid
    return result


if __name__ == "__main__":
    records = {r["cve"]: r for r in read(ROOT / "rules.jsonl")}
    matcher = VersionMatcher()
    rows = []
    for item in read(HERE / "cases/probe.jsonl"):
        m = item["metadata"]
        if m["kind"] in {"zero", "one", "several", "long"}:
            matches = enumerate_matches(matcher, records, m["product_id"], m["version"], m["evidence_map"])
            rows.append(dict(id=item["id"], matches=matches))
    write(HERE / "results/enumerated.jsonl", rows)
    print("List cases checked", len(rows))
