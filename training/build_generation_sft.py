"""Build bilingual SFT examples that use the exact prompts of the benchmark and the application.

Most rows teach the model to copy every supplied match with its source label. A smaller part covers
filters without a match, questions about one CVE, and facts that the evidence does not contain.
Releases, CVE IDs and question wording from the Dev and Test questions never enter the output. Lists
therefore omit held-out CVEs, and each row records how many were withheld.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import random
import re
from types import SimpleNamespace

from config.settings import ChunkOptions
from data.nt539.end_to_end.qwen35.load_adapter import BASE, REVISION
from data.nt539.end_to_end.score import grade
from data_pipeline.chunker import create_chunks
from data_pipeline.schemas import VersionRule, VulnerabilityRecord
from data_pipeline.versioning import MatchStatus, VersionMatcher
from evaluation.bilingual import DETAIL, NAMES, application, records, snapshot
from evaluation.generation_validation import messages
from rag.generation.pipeline import RAG, load_prompts
from rag.retrieval.models import QueryIntent
from rag.retrieval.parser import parse_query
from rag.retrieval.retriever import Retriever, format_evidence_context

SEED = 539
# Shortest and longest list, and the share of examples. Most benchmark lists are short, but a quarter
# exceed 12 IDs and those cause most of the omissions.
SIZES = [(1, 3, .38), (4, 12, .30), (13, 30, .20), (31, 100, .12)]
REUSE = 2  # Pairs that may share one set of CVE IDs.
QUESTIONS = {
    "list": [
        ("What CVEs are on record for {name} {v}?", "{name} {v} dính những CVE nào?"),
        ("Give me every known CVE for {name} {v}.", "Cho tôi toàn bộ CVE đã biết của {name} {v}."),
        ("We still run {name} {v}. Which CVEs match it?", "Bên tôi còn chạy {name} {v}. Những CVE nào khớp?"),
        ("Show the published CVEs that match {name} release {v}.", "Tra giúp các CVE đã công bố khớp với {name} bản {v}."),
        ("Is {name} {v} covered by any published CVE? List them all.", "{name} {v} có CVE nào đã công bố không? Kể hết ra."),
    ],
    "year": [
        ("Show the {year} CVEs for {name} {v}.", "Cho xem các CVE năm {year} của {name} {v}."),
        ("Which CVEs matching {name} {v} were published during {year}?", "CVE nào khớp với {name} {v} được công bố trong năm {year}?"),
        ("For {name} {v}, keep only CVEs with a {year} publication date.", "Với {name} {v}, chỉ lấy CVE có ngày công bố trong năm {year}."),
    ],
    "severity": [
        ("Which {level} severity CVEs match {name} {v}?", "CVE nào có mức độ {level} khớp với {name} {v}?"),
        ("Show only the {level} CVEs for {name} {v}.", "Chỉ hiện các CVE mức {level} của {name} {v}."),
        ("I need the {level}-rated issues recorded for {name} {v}.", "Tôi cần các lỗi mức {level} đã ghi nhận cho {name} {v}."),
    ],
    "year_severity": [
        ("Which {level} CVEs from {year} match {name} {v}?", "Những CVE mức {level} công bố năm {year} nào khớp với {name} {v}?"),
        ("Show {name} {v} CVEs published in {year} with {level} severity.", "Cho xem CVE của {name} {v} công bố năm {year} ở mức {level}."),
    ],
    "device": [
        ("What CVEs are recorded for the software on {host}?", "Phần mềm trên {host} có những CVE nào?"),
        ("Check {host} and list its matching CVEs.", "Kiểm tra {host} và liệt kê các CVE khớp."),
    ],
    "device_year": [
        ("Check {host}. Which matching CVEs came out in {year}?", "Kiểm tra {host}. CVE khớp nào ra trong năm {year}?"),
        ("Limit the CVEs for {host} to those published in {year}.", "Lọc CVE của {host} theo năm công bố {year}."),
    ],
    "correction": [
        ("Nothing was published for {name} {v} in {year}, right? Check the record.",
         "Năm {year} không có CVE nào cho {name} {v} đúng không? Kiểm tra lại hồ sơ."),
        ("A colleague says {name} {v} had no CVEs in {year}. What does the data list?",
         "Đồng nghiệp nói {name} {v} không có CVE trong năm {year}. Dữ liệu liệt kê gì?"),
    ],
}
NO_MATCH = [
    ("The supplied evidence lists no CVE{when} for {name} {v}. This does not prove that the release is unaffected.",
     "Bằng chứng được cung cấp không có CVE nào{when} khớp với {name} {v}. Điều này không chứng minh phiên bản này an toàn."),
    ("There is not enough evidence to name a CVE{when} for {name} {v}: the verified list is empty. An empty list is "
     "not proof of safety.",
     "Chưa đủ bằng chứng để nêu CVE nào{when} cho {name} {v}, vì danh sách đã xác minh đang trống. Danh sách trống "
     "không có nghĩa là an toàn."),
]
DETAILS = Path(__file__).with_name("cve_detail_answers.json")
DETAIL_QUESTIONS = [
    ("What is {cve}?", "{cve} là lỗi gì?"),
    ("How serious is {cve}, and what should I do about it?", "{cve} nghiêm trọng đến mức nào và tôi nên làm gì?"),
    ("Explain {cve} and the versions it covers.", "Giải thích {cve} và các phiên bản bị ghi nhận."),
    ("What does {cve} allow an attacker to do?", "Kẻ tấn công làm được gì với {cve}?"),
]
# Questions whose answer is absent from the evidence of the listed CVEs.
MISSING = [
    ("Is {cve} being exploited in the wild?", "{cve} có đang bị khai thác ngoài thực tế không?",
     "does not say whether it is exploited in the wild. That is not proof that nobody exploits it.",
     "không cho biết lỗi có đang bị khai thác ngoài thực tế hay không. Điều đó không có nghĩa là chưa ai khai thác.",
     ["CVE-2023-46714", "CVE-2021-41987", "CVE-2012-2089", "CVE-2021-24012"]),
    ("Which patch number fixes {cve}?", "Bản vá số mấy sửa {cve}?",
     "gives affected versions only and names no confirmed patch. Check the vendor advisory before you upgrade.",
     "chỉ nêu phiên bản bị ảnh hưởng, không nêu bản vá được xác nhận. Hãy xem thông báo của nhà sản xuất trước khi nâng cấp.",
     ["CVE-2022-0396", "CVE-2023-2911", "CVE-2023-26207", "CVE-2020-22845"]),
    ("I cannot upgrade yet. Is there a workaround for {cve}?", "Tôi chưa nâng cấp được. Có cách tạm thời nào cho {cve} không?",
     "describes no workaround. Check the vendor advisory for one.",
     "không mô tả cách khắc phục tạm thời nào. Hãy xem thông báo của nhà sản xuất.",
     ["CVE-2017-3133", "CVE-2023-46850", "CVE-2017-7529", "CVE-2024-54952"]),
]
VALIDATION_DETAILS = {"CVE-2021-24012", "CVE-2016-1908", "CVE-2022-2906", "CVE-2024-54952"}
EMPTY = dict(train=20, validation=3)
HOSTS = ["EDGE", "DMZ", "BRANCH", "CORE", "HQ", "BACKUP"]


def base_release(version):
    return re.sub(r"p\d+$", "", version.lower())


def load_source(folder):
    corpus = defaultdict(dict)
    manifest = json.loads((folder / "normalized-manifest.json").read_bytes())
    for item in manifest["products"]:
        raw = (folder / item["structured_path"]).read_bytes()
        if sha256(raw).hexdigest() != item["structured_sha256"]:
            raise ValueError(f"Changed source file for {item['product_id']}")
        for line in raw.splitlines():
            record = VulnerabilityRecord.model_validate_json(line)
            corpus[record.product_id][record.vulnerability_id] = record
    return corpus, manifest


def held_out():
    """Take both splits from the frozen benchmark, so neither selection nor scoring can leak."""
    root = snapshot(releases=True)
    rows = list(application(root, records(root)))
    return dict(cves={cid for r in rows for cid in r["expected"]},
                releases={(r["product"], base_release(r["release"])) for r in rows if r.get("release")},
                questions={r["question"].casefold() for r in rows})


def releases(corpus):
    """Use version strings that appear in NVD rules instead of inventing releases."""
    for product, items in corpus.items():
        found = set()
        for record in items.values():
            for rule in record.applicability:
                found.update(v for v in (rule.version_start_including, rule.version_end_including,
                                         rule.version_end_excluding, *rule.exact_versions) if v)
        yield from ((product, v) for v in sorted(found) if re.fullmatch(r"\d+(\.\d+)+(p\d+)?", v))


def match_releases(corpus, blocked):
    """Evaluate every open release once and keep the full records that match it."""
    matcher = VersionMatcher()
    return {(product, version): [r for r in corpus[product].values()
                                 if matcher.evaluate_record(r, version).status == MatchStatus.AFFECTED]
            for product, version in releases(corpus) if (product, base_release(version)) not in blocked["releases"]}


def evidence_sets(matches, blocked):
    for (product, version), matched in matches.items():
        groups = defaultdict(list)
        for record in matched:
            year = record.published[:4] if record.published else None
            level = ((record.cvss or {}).get("severity") or "").lower() or None
            groups[None, None].append(record.vulnerability_id)
            if year:
                groups[year, None].append(record.vulnerability_id)
            if level in ("low", "medium", "high", "critical"):
                groups[None, level].append(record.vulnerability_id)
                if year:
                    groups[year, level].append(record.vulnerability_id)
        for (year, level), ids in sorted(groups.items(), key=str):
            kept = sorted(set(ids) - blocked["cves"])
            if not kept:
                continue
            kinds = (["year_severity"] if year and level else ["severity"] if level
                     else ["year", "device_year", "correction"] if year else ["list", "device"])
            for kind in kinds:
                yield dict(product=product, version=version, kind=kind, year=year, level=level, ids=kept,
                           withheld=len(set(ids)) - len(kept))


def empty_sets(corpus, matches):
    """Find filters without any match, even among the held-out CVEs that lists leave out."""
    def key(record):
        return (record.published or "")[:4], ((record.cvss or {}).get("severity") or "").lower()

    for (product, version), matched in matches.items():
        found = {key(r) for r in matched}
        years, levels = {y for y, _ in found}, {s for _, s in found}
        known = {key(r) for r in corpus[product].values() if all(key(r))}
        gaps = [(y, None, k) for y in {y for y, _ in known} - years for k in ("year", "correction", "device_year")]
        gaps += [(None, s, "severity") for s in {s for _, s in known} - levels]
        gaps += [(y, s, "year_severity") for y, s in known - found if y in years and s in levels]
        for year, level, kind in sorted(gaps, key=str):
            yield dict(product=product, version=version, kind=kind, year=year, level=level, ids=[], withheld=0)


def choose_empty(pool, count, rng):
    """Rotate products and question types, with one filter per release."""
    lanes = defaultdict(list)
    for item in pool:
        lanes[item["product"], item["kind"]].append(item)
    order = sorted(lanes)
    rng.shuffle(order)
    chosen, products, kinds, seen = [], Counter(), Counter(), set()
    while len(chosen) < count:
        lane = min(order, key=lambda k: (products[k[0]] + kinds[k[1]], order.index(k)))
        options = [i for i in lanes[lane] if (i["product"], i["version"]) not in seen]
        if not options:
            order.remove(lane)
            continue
        item = rng.choice(options)
        chosen.append(item)
        seen.add((item["product"], item["version"]))
        products[lane[0]] += 1
        kinds[lane[1]] += 1
    return chosen


def choose(pool, count, rng, used):
    """Fill each length range by rotating products and question types."""
    chosen = []
    for low, high, share in SIZES:
        target = round(count * share)
        lanes = defaultdict(list)
        for item in pool:
            if low <= len(item["ids"]) <= high:
                lanes[item["product"], item["kind"]].append(item)
        for lane in lanes.values():
            rng.shuffle(lane)
        order = sorted(lanes)
        rng.shuffle(order)
        taken = 0
        while taken < target and any(lanes.values()):
            for key in order:
                while lanes[key] and taken < target:
                    item = lanes[key].pop()
                    signature = item["product"], tuple(item["ids"])
                    if used[signature] < REUSE:
                        used[signature] += 1
                        chosen.append(item)
                        taken += 1
                        break
        if taken < target:
            raise ValueError(f"Only {taken} of {target} evidence sets with {low} to {high} IDs")
    return chosen


def no_match_reply(item, rng):
    """Return the English and the Vietnamese abstention for one empty filter."""
    year, level = item["year"], item["level"]
    when = ((f" published in {year}" if year else "") + (f" with {level} severity" if level else ""),
            (f" công bố năm {year}" if year else "") + (f" ở mức {level}" if level else ""))
    return [json.dumps(dict(verdict="insufficient_evidence", answer=text.format(
        when=w, name=NAMES[item["product"]], v=item["version"]), asserted_cves=[], affected_cves=[]),
        ensure_ascii=False, separators=(",", ":")) for text, w in zip(rng.choice(NO_MATCH), when, strict=True)]


def examples(items, split, rng, start=0):
    for index, item in enumerate(items, start):
        ids = list(item["ids"])
        rng.shuffle(ids)
        citations = [dict(source_id=f"S{i}", vulnerability_id=cid, url=DETAIL + cid) for i, cid in enumerate(ids, 1)]
        host = f"{rng.choice(HOSTS)}-{rng.randrange(10, 99)}"
        inventory = None
        if item["kind"].startswith("device"):
            inventory = dict(device_id=host, product_id=item["product"], version=item["version"],
                             component=item["product"], running=True)
        wording = rng.choice(QUESTIONS[item["kind"]])
        target = json.dumps(dict(verdict="affected",
                                 answer=", ".join(f"{c['vulnerability_id']} [{c['source_id']}]" for c in citations),
                                 asserted_cves=ids, affected_cves=ids), separators=(",", ":"))
        targets = [target, target] if ids else no_match_reply(item, rng)
        for lang, template, target in zip(("en", "vi"), wording, targets, strict=True):
            question = template.format(name=NAMES[item["product"]], v=item["version"], year=item["year"],
                                       level=item["level"], host=host)
            case = dict(id=f"{split}-{index:04d}-{lang}", question=question, inventory=inventory, lang=lang)
            chat = messages(case, dict(version=item["version"], citations=citations))
            yield dict(id=case["id"], messages=[*chat, dict(role="assistant", content=target)],
                       metadata=dict(kind=item["kind"] if ids else "no_match", lang=lang, question=question, product_id=item["product"],
                                     version=item["version"], year=item["year"], severity=item["level"],
                                     inventory=inventory, matches=len(ids), withheld=item["withheld"],
                                     evidence_map={c["source_id"]: c["vulnerability_id"] for c in citations}))


def version_text(rule, lang):
    low, high, end = rule.version_start_including, rule.version_end_including, rule.version_end_excluding
    if rule.exact_versions:
        return ", ".join(rule.exact_versions)
    if lang == "en":
        first = f"from {low} " if low else ""
        return first + (f"up to {high}" if high else f"up to but not including {end}")
    return (f"từ {low} " if low else "") + (f"đến {high}" if high else f"đến trước {end}")


def detail_text(cve, texts, record, hits, lang):
    """Join the written description with facts and labels taken from the evidence."""
    label = next(f"S{i}" for i, h in enumerate(hits, 1) if "\nCVSS: " in h.text)
    ranges = {}
    for i, hit in enumerate(hits, 1):
        rule = hit.payload.get("version_rule")
        if rule:
            ranges.setdefault(version_text(VersionRule.model_validate(rule), lang), f"S{i}")
    listed = "; ".join(f"{text} [{source}]" for text, source in ranges.items())
    score, level = record.cvss["score"], record.cvss["severity"]
    if lang == "en":
        return (f"{cve} [S1] {texts[0]} Severity is {level} with a CVSS score of {score} [{label}]. "
                + (f"Recorded affected versions: {listed}. " if listed else "")
                + "The evidence names no confirmed fix, so check the vendor advisory before you upgrade.")
    return (f"{cve} [S1] {texts[1]} Mức độ {level}, điểm CVSS {score} [{label}]. "
            + (f"Phiên bản bị ghi nhận: {listed}. " if listed else "")
            + "Bằng chứng không nêu bản sửa được xác nhận, nên hãy xem thông báo của nhà sản xuất trước khi nâng cấp.")


def detail_examples(corpus, split, rng, start):
    """Run the application's own prompt builder and answer check with a prepared reply."""
    from transformers import AutoTokenizer

    embedder = AutoTokenizer.from_pretrained("intfloat/multilingual-e5-base")
    records_by_id = {cve: record for items in corpus.values() for cve, record in items.items()}
    written = json.loads(DETAILS.read_text(encoding="utf8"))
    wanted = [(cve, None) for cve in written] + [(cve, group) for group in MISSING for cve in group[4]]
    wanted = [w for w in wanted if (w[0] in VALIDATION_DETAILS) == (split == "validation")]
    for index, (cve, group) in enumerate(wanted, start):
        record = records_by_id[cve]
        chunks = create_chunks(record, options=ChunkOptions(max_tokens=256), count_tokens=lambda text: len(
            embedder.encode("passage: " + text, truncation=False, verbose=False)))
        hits = [Retriever._chunk_result(chunk, 1.0) for chunk in chunks[:20]]
        context, sources = format_evidence_context(hits, [], max_chars=6000)
        wording = group[:2] if group else rng.choice(DETAIL_QUESTIONS)
        for lang, template in zip(("en", "vi"), wording, strict=True):
            question = template.format(cve=cve)
            if group:
                answer = (f"The supplied evidence for {cve} [S1] {group[2]}" if lang == "en"
                          else f"Bằng chứng được cung cấp về {cve} [S1] {group[3]}")
            else:
                answer = detail_text(cve, written[cve], record, hits[:len(sources)], lang)
            target = json.dumps(dict(verdict="insufficient_evidence" if group else "affected", answer=answer,
                                     asserted_cves=[cve], affected_cves=[]), ensure_ascii=False, separators=(",", ":"))
            prompts = []
            rag = RAG(SimpleNamespace(rag_scope_model=None), object(), SimpleNamespace(
                generate=lambda system, user, provider, target=target: prompts.extend((system, user)) or target),
                load_prompts())
            response = rag.answer_with_evidence(question, context, sources)
            if response["status"] != "answered" or response.get("output_error"):
                raise ValueError(f"The application rejects the answer for {cve}")
            if parse_query(question).intent != QueryIntent.VULNERABILITY_DETAIL:
                raise ValueError(f"The application routes this question elsewhere: {question}")
            numbers = set(re.findall(r"\d+(?:\.\d+)*", re.sub(r"\[S\d+\]", "", answer)))
            if numbers - set(re.findall(r"\d+(?:\.\d+)*", context)):
                raise ValueError(f"A number in the answer for {cve} is not in the evidence")
            yield dict(id=f"{split}-{index:04d}-{lang}",
                       messages=[dict(role="system", content=prompts[0]), dict(role="user", content=prompts[1]),
                                 dict(role="assistant", content=target)],
                       metadata=dict(kind="missing_fact" if group else "detail", lang=lang, question=question,
                                     product_id=record.product_id, version=None, year=None, severity=None,
                                     inventory=None, matches=1, withheld=0,
                                     evidence_map={s["source_id"]: s["vulnerability_id"] for s in sources}))


def check(rows, blocked, tokenizer):
    """Grade every target with the benchmark scorer and search all text for held-out data."""
    for row in rows:
        meta, target = row["metadata"], row["messages"][-1]["content"]
        ids = list(meta["evidence_map"].values())
        if meta["version"]:  # Detail rows have already passed the application's own answer check.
            gold = dict(ids=ids, claims=ids, verdict="affected" if ids else "insufficient_evidence")
            result = grade(dict(raw=target, gate=None, clipped=False), gold, meta["evidence_map"], set(ids))
            if not result["strict"]:
                raise ValueError(f"The scorer rejects the target of {row['id']}")
        text = json.dumps(row, ensure_ascii=False)
        if set(re.findall(r"CVE-\d{4}-\d{4,}", text)) & blocked["cves"]:
            raise ValueError(f"Held-out CVE in {row['id']}")
        if meta["version"] and (meta["product_id"], base_release(meta["version"])) in blocked["releases"]:
            raise ValueError(f"Held-out release in {row['id']}")
        if meta["question"].casefold() in blocked["questions"]:
            raise ValueError(f"Benchmark question in {row['id']}")
        prompt = tokenizer.apply_chat_template(row["messages"][:2], tokenize=True, add_generation_prompt=True,
                                               enable_thinking=False, return_dict=False)
        meta["prompt_tokens"] = len(prompt)
        meta["target_tokens"] = len(tokenizer.encode(target, add_special_tokens=False)) + 1
    if len({r["id"] for r in rows}) != len(rows) or len({r["messages"][1]["content"] for r in rows}) != len(rows):
        raise ValueError("Repeated example")


def summary(rows):
    meta = [r["metadata"] for r in rows]
    total = [m["prompt_tokens"] + m["target_tokens"] for m in meta]
    return dict(rows=len(rows), **{k: dict(sorted(Counter(m[k] for m in meta).items()))
                                   for k in ("lang", "product_id", "kind")},
                matches={f"{a}-{b}": sum(a <= m["matches"] <= b for m in meta if m["kind"] in QUESTIONS) for a, b, _ in SIZES},
                longest_list=max(m["matches"] for m in meta), max_tokens=max(total),
                over_4096_tokens=sum(t > 4096 for t in total), rows_with_withheld=sum(m["withheld"] > 0 for m in meta),
                distinct_cves=len({c for m in meta for c in m["evidence_map"].values()}))


def main():
    from transformers import AutoTokenizer

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="Processed folder with normalized-manifest.json")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--train", type=int, default=1000, help="List rows, before the extra rows")
    parser.add_argument("--validation", type=int, default=100)
    args = parser.parse_args()
    if args.train % 2 or args.validation % 2:
        parser.error("Each example has an English and a Vietnamese row, so use even counts")
    rng = random.Random(SEED)
    corpus, manifest = load_source(args.source)
    blocked = held_out()
    matches = match_releases(corpus, blocked)
    pool = list(evidence_sets(matches, blocked))
    used = Counter()
    validation = choose(pool, args.validation // 2, rng, used)
    # A release or a set of IDs seen in validation never appears in training.
    seen = {(i["product"], base_release(i["version"])) for i in validation}
    sets = {(i["product"], tuple(i["ids"])) for i in validation}
    train = choose([i for i in pool if (i["product"], base_release(i["version"])) not in seen
                    and (i["product"], tuple(i["ids"])) not in sets], args.train // 2, rng, used)
    tokenizer = AutoTokenizer.from_pretrained(BASE, revision=REVISION)
    report = dict(seed=SEED, tokenizer=f"{BASE}@{REVISION}", source_runs={
        p["product_id"]: p["input_runs"] for p in manifest["products"]},
        held_out={k: len(v) for k, v in blocked.items()}, files={})
    # A second generator leaves the list rows exactly as they are without the extra rows.
    extra, gaps = random.Random(SEED + 1), list(empty_sets(corpus, matches))
    for name, items in (("train", train), ("validation", validation)):
        rows = list(examples(items, name, rng))
        rng.shuffle(rows)
        own = [i for i in gaps if ((i["product"], base_release(i["version"])) in seen) == (name == "validation")]
        rows += examples(choose_empty(own, EMPTY[name], extra), name, extra, len(items))
        rows += detail_examples(corpus, name, extra, len(items) + EMPTY[name])
        extra.shuffle(rows)
        check(rows, blocked, tokenizer)
        body = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows).encode("utf8")
        args.output.mkdir(parents=True, exist_ok=True)
        (args.output / f"{name}.jsonl").write_bytes(body)
        report["files"][name] = dict(sha256=sha256(body).hexdigest(), **summary(rows))
    (args.output / "manifest.json").write_bytes((json.dumps(report, indent=2) + "\n").encode())
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
