"""Recompute the frozen NT539 measurements using Python's standard library only."""
from collections import Counter
from hashlib import sha256
import json
import math
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_training import ROOT, covers, describe, matches, read
from router_benchmark import score

CVE = re.compile(r"CVE-\d{4}-\d{4,}")
SPLITS = ("train", "validation", "test")


def check(condition, message):
    if not condition:
        raise ValueError(message)


def indexed(rows):
    table = {r["id"]: r for r in rows}
    check(len(table) == len(rows), "Duplicate question ID")
    return table


def check_training(rules, held_out):
    seen_ids, prompts, families = set(), set(), set(held_out)
    training_questions = set()
    all_questions = set()
    result = {}
    for split in SPLITS:
        rows = read(ROOT / "training" / f"{split}.jsonl")
        group = {r["metadata"]["family"] for r in rows}
        questions = {r["metadata"]["question"] for r in rows}
        all_questions.update(questions)
        overlap = len(questions & training_questions)
        if split == "train":
            training_questions = questions
        check(not families.intersection(group), f"Cross-split CVE in {split}")
        families.update(group)
        counts, products = Counter(), Counter()
        no_id = 0
        for row in rows:
            key = row["id"]
            m = row["metadata"]
            system, user, answer = row["messages"]
            check([msg["role"] for msg in (system, user, answer)] == ["system", "user", "assistant"], key)
            prompt = user["content"]
            check(prompt.splitlines()[0] == m["question"], key)
            target = json.loads(answer["content"])
            check(m["split"] == split and key not in seen_ids and prompt not in prompts, key)
            seen_ids.add(key)
            prompts.add(prompt)
            counts[m["category"]] += 1
            products[rules[m["family"]]["product"]] += 1
            named = set(CVE.findall(m["question"]))
            no_id += not named
            check(set(CVE.findall(prompt + answer["content"])) <= group, f"Leaked CVE in {key}")
            candidates = m["evidence_map"]
            inv = m["inventory"]
            family = m["family"]
            source = rules[family]
            scenario = m["scenario"]
            check((family in candidates.values()) == (scenario != "missing_source"), key)
            check(bool(named) == (scenario not in {"release_list", "inventory_list", "alias_list"}), key)
            check(not named or named == {family}, key)
            check((source["product"] != m["product_id"]) == (scenario == "wrong_product"), key)
            check((m["version"] is None) == (scenario == "missing_release"), key)
            check(matches(source, m["version"]) == (scenario not in {"false_range", "missing_release"}), key)
            if scenario in {"true_year", "false_year"}:
                check((int(source["published"][:4]) == m["year"]) == (scenario == "true_year"), key)
                check(str(m["year"]) in m["question"], key)
            if scenario == "stale_claim":
                note = re.search(r"runs \S+ ([\d.]+)\. Does", m["question"])
                check(note and not matches(source, note[1]) and inv and inv["running"], key)
            if scenario in {"missing_release", "stopped_service", "inventory_list", "alias_list"}:
                check(inv and inv["running"] == (scenario != "stopped_service"), key)
            eligible = set()
            if inv:
                check(inv["version"] == m["version"] and json.dumps(inv, separators=(",", ":")) in prompt, key)
            for label, cid in candidates.items():
                record = rules[cid]
                check(f"[{label}] {describe(record)}" in prompt, f"Source mismatch in {key}")
                if named and cid not in named or inv and not inv["running"]:
                    continue
                if m["year"] and m["year"] != int(record["published"][:4]):
                    continue
                if record["product"] == m["product_id"] and matches(record, m["version"]):
                    eligible.add(cid)
            check(eligible == set(target["affected_cves"]) == set(m["gold_affected"]), key)
            check(target["verdict"] == ("affected" if eligible else "insufficient_evidence"), key)
            cited = set(re.findall(r"(CVE-\d{4}-\d{4,}) \[(S\d+)\]", target["answer"]))
            check(all(candidates.get(tag) == c for c, tag in cited), f"Wrong citation in {key}")
            check({c for c, _ in cited} == set(target["asserted_cves"]) == set(CVE.findall(target["answer"])), key)
            if m["category"] == "false_premise":
                check(m["family"] in target["asserted_cves"], f"Missing correction in {key}")
                check(scenario in {"false_range", "false_year", "wrong_product", "stale_claim"}, key)
            elif m["category"] == "insufficient":
                check(not target["asserted_cves"] and not eligible, key)
            else:
                check(m["category"] == "supported" and eligible, key)
        result[split] = dict(rows=len(rows), families=len(group), categories=dict(counts), products=dict(products),
                             questions_without_cve_id=no_id, distinct_questions=len(questions),
                             distinct_questions_seen_in_train=overlap)
    check(len(seen_ids) == 1200, "Expected 1,200 unique examples")
    result["distinct_questions"] = len(all_questions)
    return result


def supported(q, cid, url, rules):
    r = rules.get(cid)
    if not r or url != r["url"] or q["product_id"] != r["product"]:
        return False
    release = q["id"].split("-")[1]
    version, _, update = release.partition("p")
    if "list_by_year" in q["id"] and not r["published"].startswith("2026-"):
        return False
    if "list_by_severity" in q["id"] and r["severity31"] != "HIGH":
        return False
    for block in r["rules"]:
        rule = block["rule"]
        if rule.get("status") != "affected" or rule.get("cpe_update", "*") not in ("*", "p" + update if update else "-"):
            continue
        if rule.get("all_versions") or covers(rule, version):
            return True
    return False


def paired(questions, rules, catalog):
    result = {}
    for mode in ("llm_only", "rag"):
        answers = indexed(read(ROOT / "qa" / f"{mode}.jsonl"))
        check(answers.keys() == questions.keys(), f"Incomplete {mode} pairs")
        exact = abstained = valid = links = expected = complete = asserted = absent = unknown_answers = 0
        pending_mentions = pending_answers = pending_absent = 0
        for key, q in questions.items():
            a = answers[key]
            gold = set(q["expected_cves"])
            check(gold <= catalog and all(supported(q, c, rules[c]["url"], rules) for c in gold), key)
            ids = set(a["asserted_cves"])
            confirmed, _, appendix = a["answer"].partition("NVD candidates without CPE data, pending verification")
            check(set(CVE.findall(confirmed)) == ids, f"Unaccounted claim in {key}")
            pending = set(CVE.findall(appendix))
            check(not pending.intersection(ids), f"Ambiguous claim in {key}")
            pending_mentions += len(pending)
            pending_answers += bool(pending)
            pending_absent += len(pending - catalog)
            exact += ids == gold and a["predicted_status"] == q["expected_status"]
            abstained += a["predicted_status"] == "insufficient_evidence"
            asserted += len(ids)
            absent += len(ids - catalog)
            unknown_answers += bool(ids - catalog)
            expected += len(gold)
            urls = {e["url"] for e in a["citations"]}
            complete += urls == set(q["expected_source_urls"])
            for entry in a["citations"]:
                url = entry["url"]
                cid = entry.get("vulnerability_id", url.rsplit("/", 1)[-1])
                links += 1
                valid += (cid in ids & gold and url in q["expected_source_urls"]
                          and url in confirmed and supported(q, cid, url, rules))
        n = len(answers)
        result[mode] = dict(questions=n, exact=exact, accuracy=exact/n, abstained=abstained,
                            supported_links=valid, returned_links=links, required_links=expected,
                            citation_precision=valid/links if links else None, citation_set_accuracy=complete/n,
                            asserted_ids=asserted, outside_catalog=absent,
                            id_absence_rate=absent/asserted if asserted else None,
                            answer_absence_rate=unknown_answers/n, pending_mentions=pending_mentions,
                            answers_with_pending=pending_answers, pending_outside_catalog=pending_absent)
    return result


def grade_completion(item, text):
    """Independently regrade a saved completion without importing the GPU runner."""
    try:
        reply = json.loads(text)
        answer = reply["answer"]
        if not isinstance(answer, str):
            raise ValueError
        gold = json.loads(item["messages"][-1]["content"])
        correct = reply.get("verdict") == gold["verdict"]
        for field in ("asserted_cves", "affected_cves"):
            if not isinstance(reply[field], list) or not all(isinstance(v, str) for v in reply[field]):
                raise ValueError
            correct &= set(reply[field]) == set(gold[field])
        labels = item["metadata"]["evidence_map"]
        refs = re.findall(r"(CVE-\d{4}-\d{4,})\s*\[(S\d+)\]", answer)
        cited = {c for c, _ in refs}
        grounded = (cited == set(CVE.findall(answer)) == set(gold["asserted_cves"])
                    and all(labels.get(label) == cid for cid, label in refs)
                    and len(refs) == len(re.findall(r"\[S\d+\]", answer)))
        mentioned = set(reply["asserted_cves"] + reply["affected_cves"]) | set(CVE.findall(answer))
        unsupported = bool(mentioned - set(labels.values()))
        return correct, grounded, .15 + .55 * correct + .30 * grounded - .5 * unsupported
    except (KeyError, ValueError, TypeError):
        return False, False, -.5


def generation_flags(item, text):
    return grade_completion(item, text)[:2]


def verify_outputs(folder, stages):
    checksums = json.loads((folder / "checksums.json").read_bytes())
    for file in folder.glob("*.json*"):
        if file.name != "checksums.json":
            check(sha256(file.read_bytes()).hexdigest() == checksums[file.name], file.name)
    run = json.loads((folder / "run.json").read_bytes())
    for split in SPLITS:
        raw = (ROOT / "training" / f"{split}.jsonl").read_bytes()
        check(sha256(raw).hexdigest() == run["hashes"][split], f"Wrong Kaggle input for {split}")
    scores = json.loads((folder / "scores.json").read_bytes())
    train_questions = {r["metadata"]["question"] for r in read(ROOT / "training/train.jsonl")}
    breakdown = {}
    for name in stages:
        split = name.split("-")[1]
        expected = indexed(read(ROOT / "training" / f"{split}.jsonl"))
        answers = indexed(read(folder / f"{name}.jsonl"))
        check(expected.keys() == answers.keys(), f"Incomplete {name}")
        by_category = {}
        scenarios = Counter()
        supported_errors = Counter()
        fenced = parsed = verdict_matches = unwrapped_exact = 0
        new_questions = {"exact": 0, "n": 0}
        for key, row in answers.items():
            item = expected[key]
            claims, grounded = generation_flags(item, row["raw"])
            raw = row["raw"].strip()
            fenced += raw.startswith(chr(96) * 3)
            clean = re.sub(r"^\x60\x60\x60(?:json)?\s*|\s*\x60\x60\x60$", "", raw)
            try:
                decoded = json.loads(clean)
            except ValueError:
                decoded = None
            if isinstance(decoded, dict):
                parsed += 1
                target = json.loads(item["messages"][-1]["content"])
                verdict_matches += decoded.get("verdict") == target["verdict"]
                unwrapped_exact += all(generation_flags(item, clean))
            if not row["exact"]:
                scenarios[item["metadata"]["scenario"]] += 1
            check((claims, grounded, claims and grounded) ==
                  (row["claims_exact"], row["grounded"], row["exact"]), f"Invalid score for {name}/{key}")
            cat = item["metadata"]["category"]
            if cat == "supported" and not row["exact"]:
                expected_ids = set(item["metadata"]["gold_affected"])
                if not isinstance(decoded, dict) or not isinstance(decoded.get("affected_cves"), list) or not all(
                    isinstance(v, str) for v in decoded["affected_cves"]
                ):
                    error = "invalid_structure"
                else:
                    ids = set(decoded["affected_cves"])
                    if not ids:
                        error = "empty_match_set"
                    elif ids == expected_ids:
                        error = "verdict_claim_or_citation"
                    elif ids < expected_ids:
                        error = "missing_ids"
                    elif expected_ids < ids:
                        error = "extra_ids"
                    else:
                        error = "missing_and_extra"
                supported_errors[error] += 1
            bucket = by_category.setdefault(cat, {"exact": 0, "n": 0})
            bucket["n"] += 1
            bucket["exact"] += row["exact"]
            if item["metadata"]["question"] not in train_questions:
                new_questions["n"] += 1
                new_questions["exact"] += row["exact"]
        totals = {k: sum(r[k] for r in answers.values()) for k in ("exact", "claims_exact", "grounded", "clipped")}
        check(scores[name] == dict(n=len(expected), **totals), name)
        breakdown[name] = dict(**scores[name], by_category=by_category, unseen_question_text=new_questions,
                               supported_errors=dict(supported_errors),
                               errors_by_scenario=dict(scenarios), markdown_fences=fenced,
                               parsed_after_unwrapping=parsed, exact_after_unwrapping=unwrapped_exact,
                               verdict_matches_after_unwrapping=verdict_matches)
    return run, breakdown


def check_pilot():
    folder = ROOT / "results/kaggle"
    run, breakdown = verify_outputs(folder, ("sft-validation", "grpo-validation", "base-test", "sft-test", "grpo-test"))
    losses = json.loads((folder / "sft-loss.json").read_bytes())
    groups = json.loads((folder / "groups.json").read_bytes())
    check(len(losses) == math.ceil(run["train_rows"]/8) and all(map(math.isfinite, losses)), "SFT loss")
    check(len(groups) == run["groups"] and sum("grad_norm" in g for g in groups) == run["updates"], "GRPO groups")
    check(all(math.isfinite(g.get("grad_norm", 0)) and all(map(math.isfinite, g["rewards"])) for g in groups),
          "Nonfinite GRPO results")
    chosen = max(("sft", "grpo"), key=lambda s: breakdown[s+"-validation"]["exact"])
    check(chosen == run["chosen_on_validation"], "Adapter selection")
    return dict(selected=chosen, groups=len(groups), updates=run["updates"], results=breakdown)


def group_advantages(rewards, method):
    """Reconstruct the relative training signals from a single group of completions."""
    n = len(rewards)
    mean = sum(rewards) / n
    std = math.sqrt(sum((r - mean) ** 2 for r in rewards) / n)
    if std <= 1e-5:
        return []
    if method == "grpo":
        return [(r - mean) / (std + 1e-6) for r in rewards]
    if method == "rloo":
        return [r - (sum(rewards) - r) / (n - 1) for r in rewards]
    raise ValueError(method)


def check_rl(pilot):
    folder = ROOT / "results/rl"
    run, breakdown = verify_outputs(folder, ("grpo-validation", "rloo-validation", "grpo-test", "rloo-test"))
    previous = ROOT / "results/kaggle"
    hashes = json.loads((previous / "checksums.json").read_bytes())
    check(run["sft_sha256"] == hashes["sft/adapter_model.safetensors"], "Unexpected starting adapter")
    check(run["groups_per_method"] == 48 and run["samples_per_group"] == 4, "Unexpected RL budget")
    train = indexed(read(ROOT / "training/train.jsonl"))
    publication_year = {r["cve"]: r["published"][:4] for r in read(ROOT / "rules.jsonl")}
    counts = Counter()
    scheduled = []
    for key, row in train.items():
        scenario = row["metadata"]["scenario"]
        if counts[scenario] < 4:
            scheduled.append(key)
            counts[scenario] += 1
    validation = {"sft": pilot["results"]["sft-validation"]["exact"]}
    parent = indexed(read(previous / "sft-test.jsonl"))
    stats = {}
    for method in ("grpo", "rloo"):
        steps = json.loads((folder / f"{method}-steps.json").read_bytes())
        groups = [g for step in steps for g in step["groups"]]
        check([g["id"] for g in groups] == scheduled and len(steps) == 16, method)
        for i, step in enumerate(steps):
            check(step["seed"] == run["seed"] + 3*i and len(step["groups"]) == 3, method)
            check(any("advantages" in g for g in step["groups"]) == ("grad_norm" in step), method)
            check(math.isfinite(step.get("grad_norm", 0)), "Invalid gradient norm")
        full_credit = year_omitted = 0
        for g in groups:
            rewards = [grade_completion(train[g["id"]], text)[2] for text in g["texts"]]
            meta = train[g["id"]]["metadata"]
            if meta["scenario"] == "false_year":
                for raw, reward in zip(g["texts"], rewards):
                    if reward == 1.0:
                        full_credit += 1
                        prose = CVE.sub("", json.loads(raw)["answer"])
                        year_omitted += publication_year[meta["family"]] not in re.findall(r"\b\d{4}\b", prose)
            check(len(rewards) == len(g["rewards"]) == 4 and
                  all(abs(a-b) < 1e-5 for a, b in zip(rewards, g["rewards"])), "Rollout reward mismatch")
            advantages = [] if g["clipped"] else group_advantages(rewards, method)
            logged = g.get("advantages", [])
            check(len(advantages) == len(logged) and all(abs(a-b) < 1e-4 for a, b in zip(advantages, logged)),
                  "Advantage mismatch")
        stats[method] = dict(active=sum("advantages" in g for g in groups),
                             updates=sum("grad_norm" in s for s in steps))
        check(stats[method] == run["steps"][method], method)
        multi = [g for g in groups if len(train[g["id"]]["metadata"]["gold_affected"]) > 1]
        stats[method]["multi_match_groups"] = len(multi)
        stats[method]["active_multi_match_groups"] = sum("advantages" in g for g in multi)
        stats[method]["full_credit_year_corrections"] = full_credit
        stats[method]["full_credit_missing_year"] = year_omitted
        stats[method]["clipped_groups"] = sum(bool(g["clipped"]) for g in groups)
        validation[method] = breakdown[method+"-validation"]["exact"]
        rows = indexed(read(folder / f"{method}-test.jsonl"))
        stats[method]["gains_over_sft"] = [k for k in rows if rows[k]["exact"] and not parent[k]["exact"]]
        stats[method]["losses_vs_sft"] = [k for k in rows if parent[k]["exact"] and not rows[k]["exact"]]
    chosen = max(validation, key=validation.get)
    check(validation == run["validation"] and chosen == run["chosen_on_validation"], "Validation selection")
    return dict(selected=chosen, steps=stats, results=breakdown)


def filter_proposed_ids(proposed, evidence, product, version, rules):
    """Remove unsupported proposals using only the supplied records and resolved release."""
    return {cid for cid in proposed if cid in evidence and rules[cid]["product"] == product
            and matches(rules[cid], version)}


def check_version_filter(rules, split, file):
    """Score affected sets only. This diagnostic does not rewrite answers or add missing IDs."""
    items = indexed(read(ROOT / "training" / f"{split}.jsonl"))
    answers = indexed(read(file))
    totals = Counter(dict(n=0, before=0, after=0, correct_ids_removed=0, wrong_ids_removed=0))
    for key, item in items.items():
        meta = item["metadata"]
        if meta["category"] != "supported":
            continue
        proposed = set(json.loads(answers[key]["raw"])["affected_cves"])
        kept = filter_proposed_ids(proposed, set(meta["evidence_map"].values()),
                                   meta["product_id"], meta["version"], rules)
        gold = set(meta["gold_affected"])
        totals["n"] += 1
        totals["before"] += proposed == gold
        totals["after"] += kept == gold
        totals["correct_ids_removed"] += len((proposed - kept) & gold)
        totals["wrong_ids_removed"] += len((proposed - kept) - gold)
    return dict(totals)


def check_contrast():
    folder = ROOT / "router/contrast"
    cases = indexed(json.loads((folder / "inputs.json").read_bytes())["cases"])
    check(len(cases) == 30 and set(Counter(r["expected"] for r in cases.values()).values()) == {5},
          "Expected five examples of each action")
    result = {}
    for name in ("few_shot", "priority", "mentions"):
        run = json.loads((folder / (name + ".json")).read_bytes())
        rows = indexed(run["rows"])
        check(rows.keys() == cases.keys() and all(rows[k]["expected"] == cases[k]["expected"] for k in rows),
              f"Contrast inputs changed for {name}")
        stats = score(run["rows"])
        check(run["summary"] == stats, name)
        stats["incorrect_rejections"] = sum(
            r["actual"] == "out_of_scope" and r["expected"] != "out_of_scope" for r in rows.values())
        result[name] = stats
    return result


def data_profile(rules, questions):
    """Contrast training coverage with the observed question and answer sizes."""
    sizes = [len(q["expected_cves"]) for q in questions.values()]
    result = {"paired_answer_size": {"min": min(sizes), "max": max(sizes)}}
    for split in SPLITS:
        items = read(ROOT / "training" / f"{split}.jsonl")
        predictions = {} if split == "train" else indexed(read(ROOT / "results/kaggle" / f"sft-{split}.jsonl"))
        verdicts, lists, boundaries, passes = Counter(), Counter(), Counter(), Counter()
        for item in items:
            meta = item["metadata"]
            verdicts[json.loads(item["messages"][2]["content"])["verdict"]] += 1
            if not CVE.search(meta["question"]):
                size = len(meta["gold_affected"])
                lists[str(size)] += 1
                if predictions:
                    passes["list_multiple" if size > 1 else "list_single"] += predictions[item["id"]]["exact"]
            if meta["category"] == "supported":
                blocks = rules[meta["family"]]["rules"]
                v = meta["version"]
                if any(v in b["rule"].get("exact_versions", []) for b in blocks):
                    kind = "exact_version"
                elif any(v == b["rule"].get("version_end_including") for b in blocks):
                    kind = "inclusive_upper"
                else:
                    kind = "neighbor"
                boundaries[kind] += 1
                if predictions:
                    passes[kind] += predictions[item["id"]]["exact"]
        result[split] = dict(verdicts=dict(verdicts), id_free_by_match_count=dict(lists),
                             max_sources=max(len(i["metadata"]["evidence_map"]) for i in items),
                             supported_boundaries=dict(boundaries), sft_passes=dict(passes) if predictions else None)
    return result


def verify():
    metadata = json.loads((ROOT / "catalog/manifest.json").read_bytes())
    data = (ROOT / "catalog" / metadata["file"]).read_bytes()
    check(sha256(data).hexdigest() == metadata["sha256"], "Catalog checksum mismatch")
    catalog = set(data.decode("ascii").splitlines())
    check(len(catalog) == metadata["cve_count"], "Catalog size mismatch")
    rules = {r["cve"]: r for r in read(ROOT / "rules.jsonl")}
    check(len(rules) == 322 and rules.keys() <= catalog, "Rule coverage mismatch")
    check(len({block["chunk_id"] for r in rules.values() for block in r["rules"]}) == 1992, "Rule chunks")
    qs = indexed(read(ROOT / "qa/questions.jsonl"))
    check(len(qs) == 18 and not any(CVE.search(q["question"]) for q in qs.values()), "Expected ID-free questions")
    held_out = {c for q in qs.values() for c in q["expected_cves"]}
    report = dict(catalog_size=len(catalog), held_out_cves=len(held_out), paired=paired(qs, rules, catalog),
                  training=check_training(rules, held_out), router={})
    controls = indexed(read(ROOT / "qa/controls.jsonl"))
    check(len(controls) == 21, "Incomplete application controls")
    passed = 0
    for key, row in controls.items():
        check("cve" not in row["question"].lower(), key)
        gold = qs[row["gold_id"]] if row["gold_id"] else {}
        correct = (row["actual_status"] == row["expected_status"]
                   and set(row["actual_cves"]) == set(gold.get("expected_cves", []))
                   and set(row["urls"]) == set(gold.get("expected_source_urls", [])))
        check(row["correct"] == correct, key)
        passed += correct
    report["controls"] = {"questions": len(controls), "passed": passed}
    inputs = json.loads((ROOT / "router/inputs.json").read_bytes())
    expected = {key: row["expected"] for key, row in indexed(inputs["cases"]).items()}
    check(len(expected) == 120, "Expected 120 router questions")
    for name in ("instruction", "few_shot"):
        run = json.loads((ROOT / "router" / f"{name}.json").read_bytes())
        rows = run["rows"]
        check(len(rows) == 120 and {r["id"]: r["expected"] for r in rows} == expected, name)
        stats = score(rows)
        check(stats == run["summary"], "Router scores differ")
        # The first synthetic inventory was examined during prompt development.
        untouched = {r["id"] for r in inputs["cases"] if r["inventory"] != "synthetic-19"}
        remaining = score([r for r in rows if r["id"] in untouched])
        stats["remaining_90_correct"] = remaining["correct"]
        report["router"][name] = stats
    report["kaggle"] = check_pilot()
    report["rl_comparison"] = check_rl(report["kaggle"])
    report["contrast"] = check_contrast()
    report["data_profile"] = data_profile(rules, qs)
    report["proposed_id_filter"] = {
        split: check_version_filter(rules, split, ROOT / "results/kaggle" / f"sft-{split}.jsonl")
        for split in ("validation", "test")
    }
    return report


if __name__ == "__main__":
    print(json.dumps(verify(), indent=2))
