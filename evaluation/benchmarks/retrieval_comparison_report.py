"""Summarize fresh retrieval runs and separately rescore the archived rankings."""

from __future__ import annotations

import argparse
import csv
from collections import defaultdict
from html import escape
import json
from pathlib import Path
from random import Random
from statistics import mean

from evaluation.lab_dataset import read_jsonl
from evaluation.retrieval_benchmark import write_json


def archive_summary(archive):
    questions = {row["id"]: row for row in read_jsonl(archive / "questions.jsonl")}
    grouped = defaultdict(list)
    seen = set()
    for row in read_jsonl(archive / "rankings.jsonl"):
        question = questions[row["qid"]]
        configuration = row["strategy"], row["method"]
        key = (*configuration, row["qid"])
        if key in seen or row["split"] != question["split"]:
            raise ValueError("Archived rankings do not match the frozen question roster")
        seen.add(key)
        hits = sum(hit["matched"] for hit in row["hits"][:5])
        recall = hits / len(question["anchors"])
        if abs(recall - row["recall5"]) > 1e-12:
            raise ValueError(f"Archived Recall@5 mismatch: {key}")
        grouped[configuration].append((question["split"], recall, row["ndcg10"]))
    result = []
    for (strategy, name), rows in grouped.items():
        if len(rows) != len(questions):
            raise ValueError(f"Incomplete archived configuration: {strategy}, {name}")
        result.append({"strategy": "Section" if strategy == "Theo mục" else "128-token overlap",
                       "method": name, "dev_recall_at_5": mean(score for split, score, _ in rows if split == "dev"),
                       "dev_ndcg_at_10": mean(score for split, _, score in rows if split == "dev"),
                       "test_recall_at_5": mean(score for split, score, _ in rows if split == "test"),
                       "test_ndcg_at_10": mean(score for split, _, score in rows if split == "test")})
    return sorted(result, key=lambda row: (-row["dev_recall_at_5"], -row["dev_ndcg_at_10"], row["method"], row["strategy"]))


def compare_by_case(rankings, selection, baseline):
    score_sets = defaultdict(dict)
    for row in rankings:
        configuration = row["strategy"], row["method"]
        if row["split"] == "test" and configuration in {selection, baseline}:
            score_sets[configuration][row["question_id"]] = (row["case"], row["recall_at_5"])
    left, right = score_sets[selection], score_sets[baseline]
    if not left or left.keys() != right.keys():
        return None
    groups = defaultdict(list)
    for question_id, (case_id, value) in left.items():
        groups[case_id].append(value - right[question_id][1])
    cluster = list(groups.values())
    if len(cluster) < 2:
        return None
    rng = Random(539)
    draws = sorted(mean(x for case in rng.choices(cluster, k=len(cluster)) for x in case) for _ in range(3000))
    return {"delta_recall_at_5": mean(x for case in cluster for x in case),
            "case_groups": len(cluster), "bootstrap_95_percent_interval": [draws[75], draws[2924]]}


def percent(value):
    return "n/a" if value is None else f"{100 * value:.1f}%"


def html_table(headers, rows):
    head = "".join(f"<th>{escape(str(value))}</th>" for value in headers)
    body = "".join("<tr>" + "".join(f"<td>{escape(str(value))}</td>" for value in row) + "</tr>" for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as file:
        return list(csv.DictReader(file))


def ranking_breakdown(rows, selected):
    groups = defaultdict(list)
    for row in rows:
        if row["split"] != "test" or (row["strategy"], row["method"]) not in selected:
            continue
        for field in ("language", "scope"):
            groups[row["strategy"], row["method"], field, row[field]].append(row["recall_at_5"])
    return [{"strategy": strategy, "method": method, "field": field, "value": value,
             "questions": len(scores), "recall_at_5": mean(scores)}
            for (strategy, method, field, value), scores in sorted(groups.items())]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    args = parser.parse_args()
    root = args.run
    production = json.loads((root / "production/report.json").read_bytes())
    ranking = json.loads((root / "ranking/report.json").read_bytes())
    routing = json.loads((root / "routing-final/report.json").read_bytes())
    context = json.loads((root / "context/report.json").read_bytes())
    archived = archive_summary(args.archive)
    history = args.archive.parents[2]
    original_ranking = read_csv(history / "v1/retrieval-benchmark/summary.csv")
    original_chunks = read_csv(history / "v2/retrieval-benchmark/chunking/summary.csv")
    original_encoders = read_csv(history / "v3/retrieval-benchmark/embedding-models/summary.csv")
    scope_archive = history / "v4/retrieval-benchmark/network-scope"
    original_routing = read_csv(scope_archive / "routing.csv")
    original_context = read_csv(scope_archive / "semantic.csv")
    original_grouping = read_csv(scope_archive / "grouping.csv")
    archive_best_test = max(archived, key=lambda item: (item["test_recall_at_5"], item["test_ndcg_at_10"]))
    current = sorted((row for row in production["summary"] if row["cohort"] == "nvd_only"),
                     key=lambda row: (-(row["evidence_delivery_recall"] or 0), -(row["cve_recall_at_5"] or 0),
                                      -(row["unverified_candidate_recall"] or 0), row["mode"]))
    dev = sorted((row for row in ranking["summary"] if row["split"] == "dev"),
                 key=lambda row: (-row["recall_at_5"], -row["ndcg_at_10"], row["strategy"], row["method"]))
    held_out = {(row["strategy"], row["method"]): row for row in ranking["summary"] if row["split"] == "test"}
    winner_key = dev[0]["strategy"], dev[0]["method"]
    baseline_key = "sections", "MiniLM RRF"
    winner = held_out[winner_key]
    baseline = held_out.get(baseline_key)
    measured = read_jsonl(root / "ranking/rankings.jsonl")
    delta = compare_by_case(measured, winner_key, baseline_key) if baseline else None
    best_test = max(held_out.values(), key=lambda row: (row["recall_at_5"], row["ndcg_at_10"]))
    breakdown = ranking_breakdown(measured, {winner_key, baseline_key})
    paired = ranking.get("paired_rerank_summary", [])
    write_json(root / "comparison.json", {
        "production_nvd_only_order": current, "semantic_dev_pick": dev[0], "semantic_dev_pick_on_test": winner,
        "semantic_current_baseline_on_test": baseline, "semantic_best_observed_test": best_test,
        "paired_test_delta": delta, "semantic_configurations": len(dev),
        "semantic_test_breakdown": breakdown,
        "semantic_paired_reranking": paired,
        "archived_configurations": len(archived), "archived_dev_pick": archived[0], "archived_best_observed_test": archive_best_test,
        "routing": routing, "inventory_context": context, "prior_chunk_ranking": original_ranking,
        "prior_chunking_strategies": original_chunks, "prior_embedding_models": original_encoders,
        "prior_scope_routing": original_routing, "prior_context_retrieval": original_context,
        "prior_grouped_version_checks": original_grouping,
    })
    with (root / "archived_rescore.csv").open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=list(archived[0]))
        writer.writeheader()
        writer.writerows(archived)

    pipeline_table = html_table(
        ("Method", "Recall@5", "Recall@30", "Evidence delivered", "Unverified evidence", "Single-device selection", "Fleet coverage"),
        [(row["mode"], percent(row["cve_recall_at_5"]), percent(row["cve_recall_at_30"]),
          percent(row["evidence_delivery_recall"]), percent(row["unverified_candidate_recall"]),
          percent(row["single_device_selection_accuracy"]), percent(row["fleet_device_coverage"])) for row in current],
    )
    additional_delivery = {(row["mode"], row["cohort"]): row for row in production["summary"]}
    delivery_table = html_table(
        ("Method", "All cases", "NVD-only cases", "Cases requiring a vendor advisory"),
        [(row["mode"], *(percent(additional_delivery[row["mode"], cohort]["evidence_delivery_recall"])
                         for cohort in ("all", "nvd_only", "requires_vendor_advisory"))) for row in current],
    )
    method_headers = ("Chunking", "Method", "Dev Recall@5", "Test Recall@5", "Evidence nDCG@10")
    method_rows = [(row["strategy"], row["method"], percent(row["recall_at_5"]),
                    percent(held_out[row["strategy"], row["method"]]["recall_at_5"]),
                    percent(held_out[row["strategy"], row["method"]]["ndcg_at_10"])) for row in dev]
    leaders = method_rows[:5]
    if baseline:
        baseline_row = next(row for row in method_rows if row[:2] == baseline_key)
        if baseline_row not in leaders:
            leaders.append(baseline_row)
    router_table = html_table(
        ("Route", "Questions", "Exact route", "Intent"),
        [(label, routing[key]["questions"], percent(routing[key]["exact_route_accuracy"]), percent(routing[key]["intent_accuracy"]))
         for label, key in (("Automatic on all questions", "automatic_all"),
                            ("Automatic on single-device questions", "automatic_single_device_subset"),
                            ("Explicit device ID on the same subset", "explicit_device_id_subset"))],
    )
    context_table = html_table(
        ("Query input", "Method", "Recall@5", "Truncated queries", "Max input tokens"),
        [(row["variant"].replace("_", " "), row["method"], percent(row["recall_at_5"]),
          f'{row["truncated_questions"]}/{row["questions"]}', row["max_input_tokens"]) for row in context["summary"]],
    )
    breakdown_table = html_table(
        ("Chunking", "Method", "Group", "Questions", "Test Recall@5"),
        [(row["strategy"], row["method"], row["value"], row["questions"], percent(row["recall_at_5"])) for row in breakdown],
    )
    paired_test = [row for row in paired if row["split"] == "test"]
    paired_section = ""
    if paired_test:
        paired_table = html_table(
            ("Chunking", "Method", "Test questions", "Recall@5", "Recall@10", "Evidence nDCG@10"),
            [(row["strategy"], row["method"], row["questions"], percent(row["recall_at_5"]),
              percent(row["recall_at_10"]), percent(row["ndcg_at_10"]))
             for row in paired_test],
        )
        paired_section = ("<h2>Paired cross-encoder reranking</h2>"
                          "<p>Both rerankers reordered the same ten candidates on one question per advisory case. "
                          "The matched first-stage baselines are shown on the same subset.</p>" + paired_table)
    styles = """
    body{font:16px/1.5 system-ui,sans-serif;color:#1c2632;background:#f7f8fa;margin:0}
    main{max-width:1100px;margin:2rem auto;padding:0 1.25rem 3rem}
    table{width:100%;border-collapse:collapse;background:white;margin:1rem 0 2rem}
    td,th{text-align:left;padding:.55rem .75rem;border-bottom:1px solid #e1e8ef;font-variant-numeric:tabular-nums}
    th{background:#e8eff5} a{color:#065b83} h2{margin-top:2rem} small{color:#48576a}
    tbody tr:nth-child(even){background:#f5f8fc} summary{cursor:pointer} details{overflow-x:auto}
    """
    native = escape(str(current[0]["mode"]))
    picked = escape(f'{winner["strategy"]} / {winner["method"]}')
    observed = escape(f'{best_test["strategy"]} / {best_test["method"]}')
    archive_pick = escape(f'{archived[0]["strategy"]} / {archived[0]["method"]}')
    interval = (f'The paired held-out difference against section chunks with MiniLM RRF was '
                f'{delta["delta_recall_at_5"] * 100:+.1f} percentage points. The case bootstrap 95% interval was '
                f'{delta["bootstrap_95_percent_interval"][0] * 100:+.1f} to '
                f'{delta["bootstrap_95_percent_interval"][1] * 100:+.1f} points.' if delta else "")
    (root / "report.html").write_text(f"""<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Retrieval benchmark comparison</title><style>{styles}</style><main>
<h1>Retrieval benchmark comparison</h1>
<h2>Production retrieval</h2>
<p><strong>{native}</strong> ranked first on the NVD-only cohort after ties in evidence delivery and Recall@5 were broken by recovery of unverified candidates. All six modes ran on the same {production['questions']} QA100 questions and {production['index_points']} index chunks. The pipeline probe measures retrieved and delivered evidence with generation disabled.</p>
{pipeline_table}
<p><small>Delivery includes CVEs in the prompt and structured citations rendered by the application. Required CVEs are positive labels or minimum findings. Extra findings are not scored as false positives in this cohort.</small></p>
<h3>Evidence delivery by corpus coverage</h3>
{delivery_table}
<h2>Question routing before retrieval</h2>
<p>On held-out English questions with full Collector snapshots, the exact route checks intent, scope, targets, CVE and abstention reason. The explicit-device run supplies a known target as an upper bound. It measures how retrieval behaves once a caller has selected the device.</p>
{router_table}
<p>{routing['automatic_all']['unknown_allowed_retrieval']} gold <code>unknown</code> cases entered retrieval under automatic routing.</p>
<h2>Inventory in the retrieval query</h2>
<p>The device-topic ablation uses {context['questions']} questions and a {context['inventory_devices']}-device synthetic snapshot. It excludes {context['excluded_questions']} questions whose reference CVEs are missing from the current corpus. The same product scope and lexical query apply to all five variants. E5-small truncates dense inputs to {context['encoder_input_limit']} tokens.</p>
{context_table}
<h2>Semantic evidence ranking</h2>
<p><strong>{picked}</strong> was selected on development Recall@5 and scored {percent(winner['recall_at_5'])} on the held-out questions. {interval}</p>
<p>The highest held-out Recall@5 was {percent(best_test['recall_at_5'])} with <strong>{observed}</strong>. {ranking['scored_questions']} of {ranking['planned_questions']} questions had all annotated terms in the current advisory corpus. The run used {len(dev)} configurations, supplied the known product scope and replayed Qwen rewrite strings from the prior run.</p>
<p>The token-limited chunkers used the MiniLM tokenizer. MiniLM used a 128-token encoder limit, and E5 and BGE used a shared 512-token cap. Evidence nDCG discounts the first appearance of each required evidence anchor.</p>
{breakdown_table}
{html_table(method_headers, leaders)}
<details><summary>All {len(dev)} ranking configurations</summary>{html_table(method_headers, method_rows)}</details>
{paired_section}
<h2>Prior Kaggle comparison</h2>
<p>All {len(archived)} archived configurations were rescored from their saved positions on the original corpus. The development pick was <strong>{archive_pick}</strong> with {percent(archived[0]['test_recall_at_5'])} held-out Recall@5.</p>
<p>The summary JSON also includes the prior CVE-and-section routing comparison and the archived inventory-context experiment, including the full snapshot input variant.</p>
<p><a href="comparison.json">Summary JSON</a>, <a href="production/summary.csv">Production CSV</a>, <a href="ranking/summary.csv">Ranking CSV</a>, <a href="archived_rescore.csv">Archived CSV</a></p>
</main></html>\n""", encoding="utf-8")
    print(f"Wrote {root / 'report.html'}")


if __name__ == "__main__":
    main()
