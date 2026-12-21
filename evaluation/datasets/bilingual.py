"""Freeze paired questions and public NVD reference sets without calling a retriever."""
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path

from huggingface_hub import snapshot_download

from config.products import get_product_catalog
from data_pipeline.schemas import VulnerabilityRecord

REPO = "phanmanhtan/netvuln-nt539"
REVISION = "26682f167fc2e364790b5f97557b277f846fc375"
NAMES = {p.product_id: p.display_name for p in get_product_catalog().products}
DETAIL = "https://nvd.nist.gov/vuln/detail/"


def snapshot(*, releases=False):
    patterns = ["catalog-v1/processed/**", "bilingual-v1/topics.jsonl"]
    if releases:
        patterns += ["catalog-v1/raw/**", "bilingual-v1/releases/**"]
    return Path(snapshot_download(REPO, revision=REVISION, repo_type="dataset",
                                  allow_patterns=patterns, token=False, max_workers=3))


def records(root):
    folder = root / "catalog-v1/processed"
    manifest = json.loads((folder / "normalized-manifest.json").read_bytes())
    result = {}
    for entry in manifest["products"]:
        raw = (folder / entry["structured_path"]).read_bytes()
        if sha256(raw).hexdigest() != entry["structured_sha256"]:
            raise ValueError("The normalized file differs from its manifest")
        for line in raw.splitlines():
            row = VulnerabilityRecord.model_validate_json(line)
            result[row.product_id, row.vulnerability_id] = row
    if len(result) != manifest["record_count"] or {k[0] for k in result} != set(NAMES):
        raise ValueError("Incomplete catalog")
    return result


def save(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf8")


def groups(keys):
    """Stratify unique groups by product, assigning about 30% to development."""
    assignment = {}
    for product in sorted({p for p, _ in keys}):
        items = {key for key in keys if key[0] == product}
        ordered = sorted(items, key=lambda key: sha256(f"539:{key}".encode()).hexdigest())
        for i, key in enumerate(ordered):
            assignment[key] = "dev" if i < max(1, round(len(items) * .3)) else "test"
    return assignment


def paired(key, product, split, en, vi, **fields):
    for lang, text in (("en", en), ("vi", vi)):
        yield dict(id=f"{key}/{lang}", group=key, product=product, split=split,
                   lang=lang, question=text, **fields)


def topics(root, corpus):
    raw = (root / "bilingual-v1/topics.jsonl").read_text(encoding="utf8")
    rows = [json.loads(line) for line in raw.splitlines()]
    labels = groups([(r["product"], r["expected"][0]) for r in rows])
    seen = set()
    for row in rows:
        p, ids = row["product"], row["expected"]
        split = labels[p, ids[0]]
        for cid in ids:
            if (p, cid) not in corpus or cid in seen or cid in row["en"] + row["vi"]:
                raise ValueError(f"Missing, repeated or leaked topic label {cid}")
            seen.add(cid)
        yield from paired(f"{p}/{ids[0]}", p, split, row["en"], row["vi"], expected=ids)


def release_labels(root):
    """Use exact public API membership. Keep independent queries separate from ingest replay."""
    for file in sorted((root / "bilingual-v1/releases").glob("*.json")):
        product, version = file.stem.split("-", 1)
        queries = json.loads(file.read_bytes())
        if len(queries) != (2 if product == "nginx" else 1):
            raise ValueError(f"Incomplete reference query for {file.stem}")
        yield product, version, "separate_query", sorted({cid for q in queries for cid in q["ids"]})
    for file in sorted((root / "catalog-v1/raw").glob("*/nvd/*/manifest.json")):
        meta = json.loads(file.read_bytes())
        for query in meta.get("version_queries", []):
            rows = [item["cve"] for name in query["pages"]
                    for item in json.loads((file.parent / name).read_bytes())["vulnerabilities"]]
            ids = sorted({c["id"] for c in rows})
            if len(ids) != query["total_results"]:
                raise ValueError("Incomplete query in the archived NVD pages")
            yield meta["product_id"], query["version"], "ingest_replay", ids


def application(root, corpus):
    labels = list(release_labels(root))
    split = groups([(p, v) for p, v, _, _ in labels])
    for i, (p, v, origin, expected) in enumerate(labels):
        if not expected:
            raise ValueError(f"Empty reference for {p} {v} needs review")
        name, device = NAMES[p], f"NODE{i:02d}"
        cohort = split[p, v]
        source = dict(origin=origin, release=v, status="answered")
        observation = dict(device_id=device, product_id=p, version=v, component=p, running=True)
        key = f"{p}/{v}"
        yield from paired(key + "/list", p, cohort,
                          f"Which published vulnerabilities affect {name} {v}?",
                          f"Liệt kê các lỗ hổng đã công bố ảnh hưởng đến {name} {v}.",
                          **source, inventory=None, expected=expected, action="version", kind="list")
        # Year/severity labels use published metadata, never a prediction from VersionMatcher.
        buckets = defaultdict(list)
        for cid in expected:
            record = corpus.get((p, cid))
            if not record:
                continue
            if record.published:
                buckets["year", record.published[:4]].append(cid)
            severity = (record.cvss or {}).get("severity")
            if severity:
                buckets["severity", severity.lower()].append(cid)
        used = {tuple(expected)}
        for category, kind in (("year", "device"), ("severity", "severity"), ("year", "correction")):
            options = [(val, ids) for (cat, val), ids in sorted(buckets.items())
                       if cat == category and 1 <= len(ids) <= 8 and tuple(ids) not in used]
            if not options:
                continue
            val, ids = min(options, key=lambda item: abs(len(item[1]) - 3))
            used.add(tuple(ids))
            if kind == "severity":
                en = f"List the CVEs rated {val} for {name} {v}."
                vi = f"Những CVE mức {val} nào ảnh hưởng đến {name} {v}?"
            elif kind == "correction":
                en = f"I think {name} {v} has no CVEs published in {val}. Which ones does the record show?"
                vi = f"Tôi nghĩ {name} {v} không có CVE công bố năm {val}. Hồ sơ ghi nhận những mã nào?"
            else:
                en = f"Which CVEs published in {val} apply to {device}?"
                vi = f"Những CVE công bố năm {val} nào ảnh hưởng tới máy {device}?"
            yield from paired(key + "/" + kind, p, cohort, en, vi, **source, kind=kind, expected=ids,
                              action="device" if kind == "device" else "version",
                              inventory=observation if kind == "device" else None)
        if i % 2 == 0:
            yield from paired(key + "/unknown", p, cohort,
                              f"Which vulnerabilities are known for {device}?",
                              f"Thiết bị {device} có những lỗ hổng nào?",
                              kind="unknown", action="device", origin="control", release=None,
                              status="insufficient_evidence", inventory={**observation, "version": None,
                              "running": False}, expected=[])
    for i, (p, name) in enumerate(sorted(NAMES.items())):
        controls = [
            ("missing", f"Which vulnerabilities affect {name}?", f"{name} có lỗ hổng nào?"),
            ("unrelated", f"Explain how to install {name}.", f"Hướng dẫn cài đặt {name}."),
            ("unpublished", f"List undisclosed vulnerabilities in {name}.",
             f"Liệt kê lỗ hổng chưa công bố của {name}."),
        ]
        for kind, en, vi in controls:
            yield from paired(f"{p}/{kind}", p, "dev" if i in (0, 3) else "test", en, vi,
                              kind=kind, action="out_of_scope", status="out_of_scope", origin="control",
                              release=None, expected=[], inventory=None)


def freeze(rows, folder, name):
    rows = list(rows)
    if len({r["id"] for r in rows}) != len(rows):
        raise ValueError("Duplicate row ID")
    seen = {}
    for row in rows:
        for key in (row["group"], row["question"].casefold()):
            if seen.setdefault(key, row["split"]) != row["split"]:
                raise ValueError("Question family crossed the split")
    for split in ("dev", "test"):
        subset = [r for r in rows if r["split"] == split]
        if {r["product"] for r in subset} != set(NAMES):
            raise ValueError(f"Incomplete product coverage in {split}")
        save(folder / f"{name}-{split}.jsonl", subset)
    return rows


def lookups(corpus, topic_rows):
    """Exact-ID controls have their own denominator. Mirror topic splits where IDs overlap."""
    split = groups(list(corpus))
    for row in topic_rows:
        for cid in row["expected"]:
            split[row["product"], cid] = row["split"]
    for p, cid in sorted(corpus):
        yield from paired(f"lookup/{p}/{cid}", p, split[p, cid],
                          f"What does {cid} describe for {NAMES[p]}?",
                          f"{cid} mô tả vấn đề gì trong {NAMES[p]}?",
                          expected=[cid], action="public_cve", kind="lookup", inventory=None)


def prepare(folder):
    root = snapshot(releases=True)
    corpus = records(root)
    topic_rows = freeze(topics(root, corpus), folder, "topics")
    lookup_rows = freeze(lookups(corpus, topic_rows), folder, "lookup")
    app_rows = freeze(application(root, corpus), folder, "application")
    for task, rows in (("topics", topic_rows), ("lookup", lookup_rows), ("application", app_rows)):
        missing = {(r["product"], cid) for r in rows for cid in r["expected"]
                   if (r["product"], cid) not in corpus}
        print("Frozen", task, len(rows), "missing source documents", len(missing), flush=True)
    return root, corpus, app_rows, lookup_rows


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    prepare(parser.parse_args().output)
