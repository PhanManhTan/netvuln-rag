"""Compare chunking, encoders, frozen rewrites and reranking on reviewed semantic queries."""

from __future__ import annotations

import argparse
import csv
import json
import re
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
from math import log2
from pathlib import Path
from statistics import mean
from time import perf_counter

import numpy as np

from data_pipeline.process import processed_snapshot_paths
from evaluation.lab_dataset import read_jsonl
from evaluation.retrieval_benchmark import read_chunks, write_json, write_jsonl
from evaluation.version_benchmark import DEFAULT_CATALOG
from config.settings import get_settings
from rag.retrieval.bm25 import BM25Index


ENCODERS = {
    "MiniLM": ("sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2", "e8f8c211226b894fcb81acc59f3b34ba3efd5f42", "", ""),
    "E5-small": ("intfloat/multilingual-e5-small", "614241f622f53c4eeff9890bdc4f31cfecc418b3", "passage: ", "query: "),
    "E5-base": ("intfloat/multilingual-e5-base", "d128750597153bb5987e10b1c3493a34e5a4502a", "passage: ", "query: "),
    "BGE-M3": ("BAAI/bge-m3", "5617a9f61b028005a4858fdac845db406aefb181", "", ""),
}
RERANKERS = {
    "mMiniLM": ("cross-encoder/mmarco-mMiniLMv2-L12-H384-v1", "1427fd652930e4ba29e8149678df786c240d8825"),
    "BGE-v2-M3": ("BAAI/bge-reranker-v2-m3", "953dc6f6f85a1b2dbfca4c34a2796e7dde08d41e"),
}
STRATEGIES = ("sections", "sentences_128", "overlap_128")


@dataclass(frozen=True)
class Document:
    key: str
    product_id: str
    cve: str
    section: str
    text: str


def locate_model(model, revision, caches):
    path = Path("models--" + model.replace("/", "--")) / "snapshots" / revision
    for cache in caches:
        folder = cache / path
        if (folder / "config.json").is_file() and any((folder / name).is_file() for name in ("model.safetensors", "pytorch_model.bin")):
            return folder
    raise FileNotFoundError(f"Pinned model is unavailable: {model}@{revision}")


def consensus_term(text):
    return " ".join(text.casefold().split())


def anchor_hits(document, anchors):
    text = consensus_term(document.text)
    return {anchor for anchor, (cve, term) in anchors.items() if cve == document.cve and term in text}


def collapse_source_repetitions(chunks):
    # Exact duplicates add candidates without adding evidence. Keep distinct source text.
    unique = {}
    for chunk in chunks:
        key = (chunk.product_id, chunk.vulnerability_id, chunk.section, chunk.text)
        unique.setdefault(key, Document(chunk.chunk_id, chunk.product_id, chunk.vulnerability_id, chunk.section, chunk.text))
    return list(unique.values())


def split_document(document, strategy, tokenizer):
    if strategy == "sections" or document.section != "overview":
        return [document]
    raw = document.text
    if len(tokenizer.encode(raw)) <= 128:
        return [document]
    header = f"{document.cve} {document.product_id}\n"
    max_body = 128 - len(tokenizer.encode(header))
    pieces = []

    def windows(text, overlap):
        offsets = tokenizer(text, add_special_tokens=False, return_offsets_mapping=True)["offset_mapping"]
        begin = 0
        while begin < len(offsets):
            end = min(begin + max_body, len(offsets))
            while len(tokenizer.encode(header + text[offsets[begin][0]:offsets[end - 1][1]])) > 128:
                end -= 1
            yield text[offsets[begin][0]:offsets[end - 1][1]]
            if end == len(offsets):
                break
            begin = max(begin + 1, end - overlap)

    if strategy == "overlap_128":
        pieces.extend(windows(raw, 32))
    else:
        current = ""
        for sentence in re.split(r"(?<=[.!?])\s+|\n+", raw):
            proposal = f"{current} {sentence}".strip()
            if len(tokenizer.encode(header + proposal)) <= 128:
                current = proposal
                continue
            if current:
                pieces.append(current)
            current = sentence
            if len(tokenizer.encode(header + sentence)) > 128:
                pieces.extend(windows(sentence, 0))
                current = ""
        if current:
            pieces.append(current)
    return [Document(f"{document.key}:{strategy}:{i}", document.product_id, document.cve, document.section, header + piece)
            for i, piece in enumerate(pieces)]


def load_questions(archive, documents):
    originals = read_jsonl(archive / "questions.jsonl")
    rewrites = {row["id"]: row for row in read_jsonl(archive / "rewrites.jsonl")}
    eligible, excluded = [], []
    for row in originals:
        product = row["product"].casefold()
        anchors = {key: (item["cve"], consensus_term(item["term"])) for key, item in row["anchors"].items()}
        present = set().union(*(anchor_hits(doc, anchors) for doc in documents if doc.product_id == product))
        if set(anchors) != present:
            excluded.append({"id": row["id"], "missing_anchors": sorted(set(anchors) - present)})
            continue
        rewrite = rewrites[row["id"]]
        eligible.append({**row, "product_id": product, "gold": anchors, "plain_rewrite": rewrite["rewrite"]["text"],
                         "context_rewrite": rewrite["context"]["text"]})
    return eligible, excluded


def ordered(scores, limit):
    return np.argsort(-scores, kind="stable")[:limit].tolist()


def rrf(lexical, dense_lists, limit):
    scores = defaultdict(float)
    for rankings, weight in [(lexical, 1.0), *((item, 1.0 / len(dense_lists)) for item in dense_lists)]:
        for rank, index in enumerate(rankings, start=1):
            scores[index] += weight / (60 + rank)
    return sorted(scores, key=lambda index: (-scores[index], index))[:limit]


def rank_row(question, strategy, method, docs, order, pool):
    gold = question["gold"]
    seen = set()
    hits = []
    for rank, index in enumerate(order[:10], start=1):
        doc = docs[index]
        new = anchor_hits(doc, gold) - seen
        seen.update(new)
        hits.append({"rank": rank, "chunk_id": doc.key, "cve": doc.cve, "section": doc.section, "gain": len(new)})
    gain5 = sum(hit["gain"] for hit in hits[:5])
    gain10 = sum(hit["gain"] for hit in hits)
    discount = sum(hit["gain"] / log2(hit["rank"] + 1) for hit in hits)
    pooled = set().union(*(anchor_hits(docs[index], gold) for index in pool))
    return {
        "question_id": question["id"], "case": question["case"], "split": question["split"],
        "language": question["language"], "scope": question["scope"], "strategy": strategy, "method": method,
        "hit_at_5": bool(gain5), "recall_at_5": gain5 / len(gold), "recall_at_10": gain10 / len(gold),
        "mrr_at_10": next((1 / hit["rank"] for hit in hits if hit["gain"]), 0.0),
        "ndcg_at_10": discount / len(gold),
        "candidate_recall": len(pooled) / len(gold), "hits": hits,
    }


def save_array_checkpoint(path, values):
    temporary = path.with_suffix(".partial")
    with temporary.open("wb") as stream:
        np.save(stream, values, allow_pickle=False)
    temporary.replace(path)


def embedding_vectors(name, specification, caches, texts, batch_size, checkpoint_root):
    model, revision, document_prefix, query_prefix = specification
    inputs = sorted({document_prefix + text for text in texts["documents"]} | {query_prefix + text for text in texts["queries"]})
    digest = sha256(json.dumps([model, revision, inputs], ensure_ascii=False).encode("utf-8")).hexdigest()
    checkpoints = checkpoint_root / name / digest
    checkpoints.mkdir(parents=True, exist_ok=True)
    encoder = None
    matrices = []
    calculated = 0
    start = perf_counter()
    # Keep batches of similar lengths together and use fixed-size checkpoints across retries.
    work = sorted(range(len(inputs)), key=lambda index: (len(inputs[index]), index))
    for begin in range(0, len(work), 64):
        positions = work[begin:begin + 64]
        file = checkpoints / f"{begin:05}.npy"
        if file.is_file():
            values = np.load(file, allow_pickle=False)
        else:
            if encoder is None:
                from sentence_transformers import SentenceTransformer

                folder = locate_model(model, revision, caches)
                encoder = SentenceTransformer(str(folder), local_files_only=True, device="cpu",
                                              model_kwargs={"weights_only": True}, trust_remote_code=False)
                encoder.max_seq_length = min(512, encoder.max_seq_length)
            values = encoder.encode([inputs[index] for index in positions], normalize_embeddings=True,
                                    batch_size=batch_size, show_progress_bar=False)
            save_array_checkpoint(file, values)
            calculated += len(positions)
            print(f"{name}: checkpointed {begin + len(positions)}/{len(inputs)} strings.", flush=True)
        matrices.append(values)
    matrix = np.concatenate(matrices)[np.argsort(work)]
    print(f"{name}: {calculated} encoded, {len(inputs) - calculated} reused in {perf_counter() - start:.1f}s.", flush=True)
    return dict(zip(inputs, matrix, strict=True)), document_prefix, query_prefix


def summarize(rows):
    metrics = ("recall_at_5", "hit_at_5", "recall_at_10", "mrr_at_10", "ndcg_at_10", "candidate_recall")
    groups = defaultdict(list)
    for row in rows:
        groups[row["strategy"], row["method"], row["split"]].append(row)
    return [{"strategy": strategy, "method": method, "split": split, "questions": len(group),
             **{metric: mean(row[metric] for row in group) for metric in metrics}}
            for (strategy, method, split), group in sorted(groups.items())]


def reranker_predictions(folder, name, revision, pairs, args):
    from sentence_transformers import CrossEncoder

    digest = sha256(json.dumps([revision, pairs], ensure_ascii=False).encode("utf-8")).hexdigest()
    checkpoints = args.out.parent / "rerank-checkpoints" / name / digest
    checkpoints.mkdir(parents=True, exist_ok=True)
    encoder = None
    predictions = []
    for begin in range(0, len(pairs), 48):
        file = checkpoints / f"{begin:05}.npy"
        if file.is_file():
            values = np.load(file, allow_pickle=False)
        else:
            if encoder is None:
                encoder = CrossEncoder(str(folder), max_length=512, local_files_only=True,
                                       device="cpu", trust_remote_code=False)
            batch = pairs[begin:begin + 48]
            values = encoder.predict(batch, batch_size=args.batch_size, show_progress_bar=False)
            save_array_checkpoint(file, values)
            print(f"{name}: checkpointed {begin + len(batch)}/{len(pairs)} pairs.", flush=True)
        predictions.append(values)
    return np.concatenate(predictions)


def compare_rankers(args, caches, corpora, questions, pools, candidates):
    pairs = {}
    for strategy, method in candidates:
        documents = corpora[strategy]
        for question in questions:
            order = pools[strategy, method, question["id"]][:args.rerank_top]
            for index in order:
                pairs.setdefault((question["query"], documents[index].text), len(pairs))

    output = []
    for name in args.rerankers:
        model, revision = RERANKERS[name]
        try:
            folder = locate_model(model, revision, caches)
        except FileNotFoundError:
            if args.allow_missing:
                print(f"Skipping unavailable reranker {name}.", flush=True)
                continue
            raise
        start = perf_counter()
        print(f"{name}: reranking {len(pairs)} shared pairs from {len(questions)} questions.", flush=True)
        predictions = reranker_predictions(folder, name, revision, list(pairs), args)
        print(f"{name}: scored or reused {len(pairs)} shared pairs in {perf_counter() - start:.1f}s.", flush=True)
        for strategy, method in candidates:
            docs = corpora[strategy]
            for question in questions:
                order = pools[(strategy, method, question["id"])]
                head = sorted(order[:args.rerank_top], key=lambda index: -float(predictions[pairs[question["query"], docs[index].text]]))
                output.append(rank_row(question, strategy, f"{method} + {name}", docs, head + order[args.rerank_top:], order))
    return output


def rerank_candidates(first_summary, pools, sample_id):
    dev = sorted((row for row in first_summary if row["split"] == "dev" and " RRF" in row["method"]),
                 key=lambda row: (-row["recall_at_5"], -row["ndcg_at_10"], row["strategy"], row["method"]))
    candidates = [("sections", "MiniLM RRF"), ("sections", "E5-small RRF")]
    if dev:
        candidates.append((dev[0]["strategy"], dev[0]["method"]))
    return list(dict.fromkeys(item for item in candidates if (*item, sample_id) in pools))


def paired_rerank_subset(args, caches, corpora, questions):
    """Reuse first-stage positions and score both rerankers on the same case sample."""
    first_stage = read_jsonl(args.out / "first_stage_rankings.jsonl")
    recorded_questions = read_jsonl(args.out / "questions.jsonl")
    if questions != recorded_questions:
        # Tuples in in-memory labels become JSON lists after export.
        if json.loads(json.dumps(questions)) != recorded_questions:
            raise ValueError("The saved first-stage questions differ from the current cohort")
    question_ids = {question["id"] for question in questions}
    recorded_ids = defaultdict(list)
    for row in first_stage:
        recorded_ids[row["strategy"], row["method"]].append(row["question_id"])
    if not recorded_ids or any(len(ids) != len(question_ids) or set(ids) != question_ids for ids in recorded_ids.values()):
        raise ValueError("The first-stage checkpoint is missing questions or contains duplicate rankings")
    cases = defaultdict(list)
    for question in questions:
        cases[question["split"], question["case"]].append(question)
    subset = []
    for index, (_, items) in enumerate(sorted(cases.items())):
        choices = sorted(items, key=lambda item: (item["language"], item["scope"], item["id"]))
        subset.append(choices[(0, 3, 1, 2)[index % 4] % len(choices)])
    selected_ids = {question["id"] for question in subset}
    indices = {strategy: {doc.key: index for index, doc in enumerate(docs)} for strategy, docs in corpora.items()}
    pools = {(row["strategy"], row["method"], row["question_id"]):
             [indices[row["strategy"]][hit["chunk_id"]] for hit in row["hits"]]
             for row in first_stage if row["question_id"] in selected_ids}
    candidates = [("sections", method) for method in ("MiniLM RRF", "E5-small RRF")]
    if any((*candidate, subset[0]["id"]) not in pools for candidate in candidates):
        raise ValueError("Paired reranking requires the MiniLM and E5-small section RRF baselines")
    print(f"Paired rerank replay: {len(subset)} questions from {len(cases)} cases, {len(candidates)} shared pools.", flush=True)
    reranked = compare_rankers(args, caches, corpora, subset, pools, candidates)
    baseline = []
    for strategy, method in candidates:
        for question in subset:
            order = pools[strategy, method, question["id"]]
            baseline.append(rank_row(question, strategy, method, corpora[strategy], order, order))
    return first_stage, candidates, baseline + reranked


def rank_first_stage(corpora, questions, vectors, limit):
    pools = {}
    rows = []
    for strategy, documents in corpora.items():
        groups = defaultdict(list)
        for index, document in enumerate(documents):
            groups[document.product_id].append(index)
        bm25 = {product: BM25Index([documents[index].text for index in group]) for product, group in groups.items()}
        matrices = {
            (name, product): np.stack([values[prefix + documents[index].text] for index in group])
            for name, (values, prefix, _) in vectors.items()
            for product, group in groups.items()
        }
        for question in questions:
            product = question["product_id"]
            group = groups[product]
            lexical_scores = np.asarray(bm25[product].scores(question["query"]))
            lexical = [group[index] for index in ordered(lexical_scores, limit) if lexical_scores[index] > 0]
            methods = {"BM25": lexical}
            for name, (values, _, prefix) in vectors.items():
                matrix = matrices[name, product]
                dense = {}
                for key in ("query", "plain_rewrite", "context_rewrite"):
                    scores = matrix @ values[prefix + question[key]]
                    dense[key] = [group[index] for index in ordered(scores, limit)]
                original = dense["query"]
                methods[f"{name} Dense"] = original
                methods[f"{name} RRF"] = rrf(lexical, [original], limit)
                methods[f"{name} RRF + rewrite"] = rrf(lexical, [original, dense["plain_rewrite"]], limit)
                methods[f"{name} RRF + inventory rewrite"] = rrf(lexical, [original, dense["context_rewrite"]], limit)
            for method, order in methods.items():
                pools[strategy, method, question["id"]] = order
                rows.append(rank_row(question, strategy, method, documents, order, order))
        print(f"Ranked all methods on {strategy} ({len(documents)} chunks).", flush=True)
    return pools, rows


def benchmark(args):
    from dataclasses import replace
    from transformers import AutoTokenizer

    args.out.mkdir(parents=True, exist_ok=True)
    first_stage = args.out / "first_stage_rankings.jsonl"
    if first_stage.exists() and not args.resume_first_stage:
        raise FileExistsError(f"Use a fresh output directory or --resume-first-stage: {first_stage}")
    caches = [args.model_cache, args.minilm_cache]
    model, revision, _, _ = ENCODERS["MiniLM"]
    tokenizer = AutoTokenizer.from_pretrained(locate_model(model, revision, caches), local_files_only=True)
    settings = replace(get_settings(), product_config_file=DEFAULT_CATALOG.resolve(), processed_data_dir=args.processed)
    # The semantic cohort is labeled against advisory descriptions. The pipeline
    # comparison separately indexes all sections, including applicability rules.
    chunks = [chunk for chunk in read_chunks(processed_snapshot_paths(settings)["chunks"]) if chunk.section == "overview"]
    sections = collapse_source_repetitions(chunks)
    corpora = {strategy: [piece for doc in sections for piece in split_document(doc, strategy, tokenizer)] for strategy in STRATEGIES}
    questions, excluded = load_questions(args.archive, sections)
    if not questions:
        raise ValueError("No archived question has verifiable evidence anchors in the current corpus")
    if args.resume_first_stage:
        first_stage, candidates, paired_rows = paired_rerank_subset(args, caches, corpora, questions)
        output_report(args, corpora, questions, excluded, candidates, first_stage, paired_rows)
        return
    write_json(args.out / "excluded_questions.json", excluded)
    write_jsonl(args.out / "questions.jsonl", questions)
    print(f"{len(questions)} questions have all verified anchors; {len(excluded)} excluded for missing evidence.", flush=True)
    texts = {"documents": {doc.text for corpus in corpora.values() for doc in corpus},
             "queries": {row[key] for row in questions for key in ("query", "plain_rewrite", "context_rewrite")}}
    vectors = {}
    for name in args.encoders:
        try:
            vectors[name] = embedding_vectors(name, ENCODERS[name], caches, texts, args.batch_size, args.out.parent / "embedding-checkpoints")
        except FileNotFoundError:
            if not args.allow_missing:
                raise
            print(f"Skipping unavailable encoder {name}.", flush=True)

    pools, rows = rank_first_stage(corpora, questions, vectors, args.candidate_top)
    temporary = first_stage.with_suffix(".partial")
    write_jsonl(temporary, rows)
    temporary.replace(first_stage)
    candidates = rerank_candidates(summarize(rows), pools, questions[0]["id"])
    if candidates and args.rerankers:
        rows.extend(compare_rankers(args, caches, corpora, questions, pools, candidates))
    output_report(args, corpora, questions, excluded, candidates, rows, [])


def output_report(args, corpora, questions, excluded, candidates, rows, paired_rows):
    summary = summarize(rows)
    paired_summary = summarize(paired_rows)
    write_jsonl(args.out / "rankings.jsonl", rows)
    if paired_rows:
        write_jsonl(args.out / "paired_rerank_rankings.jsonl", paired_rows)
    for filename, results in (("summary.csv", summary), ("paired_rerank_summary.csv", paired_summary)):
        if results:
            with (args.out / filename).open("w", encoding="utf-8", newline="") as file:
                writer = csv.DictWriter(file, fieldnames=list(results[0]))
                writer.writeheader()
                writer.writerows(results)
    write_json(args.out / "report.json", {
        "planned_questions": len(questions) + len(excluded), "scored_questions": len(questions),
        "excluded_questions": len(excluded), "corpus_sizes": {name: len(docs) for name, docs in corpora.items()},
        "encoders": sorted({row["method"].removesuffix(" Dense") for row in rows if row["method"].endswith(" Dense")}),
        "candidate_top": args.candidate_top, "rerank_top": args.rerank_top,
        "chunk_tokenizer": ENCODERS["MiniLM"][0],
        "encoder_input_limit": {"MiniLM": 128, "E5-small": 512, "E5-base": 512, "BGE-M3": 512},
        "reranked_pools": candidates, "rewrite_source": "Archived Qwen rewrites replayed without generating new text",
        "evidence_labels": "Archived CVE and evidence terms matched to the current frozen corpus",
        "evidence_ndcg": "Sum of logarithmically discounted first appearances, divided by the number of required evidence anchors",
        "questions_sha256": sha256((args.archive / "questions.jsonl").read_bytes()).hexdigest(),
        "rewrites_sha256": sha256((args.archive / "rewrites.jsonl").read_bytes()).hexdigest(),
        "summary": summary,
        "paired_rerank_summary": paired_summary,
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--processed", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--minilm-cache", type=Path, required=True)
    parser.add_argument("--model-cache", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--encoders", nargs="+", choices=ENCODERS, default=list(ENCODERS))
    parser.add_argument("--rerankers", nargs="*", choices=RERANKERS, default=list(RERANKERS))
    parser.add_argument("--candidate-top", type=int, default=30)
    parser.add_argument("--rerank-top", type=int, default=12)
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--allow-missing", action="store_true")
    parser.add_argument("--resume-first-stage", action="store_true",
                        help="Reuse saved first-stage rankings and rerank one question per case for both rerankers")
    args = parser.parse_args()
    if not 10 <= args.rerank_top <= args.candidate_top or args.batch_size < 1:
        parser.error("Use a positive batch size and candidate_top >= rerank_top >= 10")
    if args.resume_first_stage and args.rerank_top != 10:
        parser.error("Saved rankings retain ten candidates per method and question, so resume requires --rerank-top 10")
    benchmark(args)


if __name__ == "__main__":
    main()
