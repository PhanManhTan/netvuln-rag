"""Rebuild the frozen KB and compare the four published Qwen checkpoints on 39 cases."""

from __future__ import annotations

import argparse
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from huggingface_hub import snapshot_download
from qdrant_client import QdrantClient

from config.settings import DEFAULT_PRODUCT_CONFIG, ChunkOptions, Settings
from data.nt539.end_to_end.qwen35.load_adapter import BASE, REPO, REVISION, load_adapter
from data.nt539.end_to_end.retrieve import retrieve_cases
from data.nt539.end_to_end.score import STAGES, evaluate_saved, parse, rows
from data_pipeline.index import prepare_index_input, push_index_input
from data_pipeline.product_kb import process_product_snapshot
from rag.retrieval.retriever import Retriever, ranking_metadata


ADAPTER_REVISION = "08205f19d50ec103aa0198aa5309d4ee3416e0a9"
KB = Path("data/reference/nvd/product-kb/2026-12-11")
MINILM = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
MINILM_REVISION = "e8f8c211226b894fcb81acc59f3b34ba3efd5f42"
FROZEN = Path("data/nt539/end_to_end/frozen-input.zip")
CONTRACT = (
    "Answer published vulnerability questions. Use the current running version for a device. "
    "Do not infer exposure or patch status from a version alone. Return one JSON object with verdict, "
    "answer, asserted_cves and affected_cves. The last two fields must be arrays of CVE IDs. "
    "Use verdict affected for matches, out_of_scope for off-topic requests or a product without a version or "
    "device, insufficient_evidence if unable to establish a match. List every supported ID in the answer. "
    "Use exactly four keys. verdict is a string. answer must be ONE plain string, never an array or object. "
    "asserted_cves and affected_cves are arrays of strings. No Markdown, extra keys or text outside JSON. "
    "Write the answer in the language of the question. Keep JSON keys and verdict values in English. "
    "When abstaining, explain why and use empty arrays. "
)
CITE = (
    "For a verified list, include every supplied match exactly once in answer and in each array. "
    "Cite each CVE immediately with its [S#] source label. Use only the supplied evidence. "
    'Example of the shape only, replace the placeholders with actual IDs and labels: '
    '{"verdict":"affected","answer":"CVE-YYYY-NNNN [S1], CVE-YYYY-MMMM [S2]",'
    '"asserted_cves":["CVE-YYYY-NNNN","CVE-YYYY-MMMM"],"affected_cves":["CVE-YYYY-NNNN","CVE-YYYY-MMMM"]}'
)
DIRECT = (
    "Use your own knowledge of published advisories. No retrieval context will be provided. "
    "Give the matches you know and cite each with its full NVD detail URL. "
    "If you cannot identify any reliable match, abstain. Never invent an ID or a reference. "
)


PROMPTS = Path(__file__).resolve().parents[1] / "prompts" / "generation"


def load_prompt(name):
    """Read one RAG system-prompt variant. Variants never change the evidence or the output keys."""
    path = PROMPTS / f"{name}.json"
    prompt = json.loads(path.read_text(encoding="utf8"))
    if prompt.get("id") != name or not isinstance(prompt.get("system"), str) or not prompt.get("change"):
        raise ValueError(f"Invalid prompt file {path}")
    if set(prompt) - {"id", "change", "system", "system_vi"}:
        raise ValueError(f"Unknown fields in {path}")
    # Hash the parsed text, so Windows and Linux line endings give the same identifier.
    return {**prompt, "digest": sha256(json.dumps(prompt, sort_keys=True).encode()).hexdigest()}


def system_prompt(case, evidence, prompt=None):
    if evidence is None:
        return CONTRACT + DIRECT
    if prompt is None:
        return CONTRACT + CITE
    if "lang" not in case and set(prompt) - {"id", "change", "system", "digest"}:
        raise ValueError(f"Prompt {prompt['id']} depends on the language, but {case['id']} has none")
    return prompt.get(f"system_{case.get('lang')}") or prompt["system"]


def load_questions():
    with ZipFile(FROZEN) as archive:
        return list(map(json.loads, archive.read("questions.jsonl").splitlines()))


def messages(case, evidence, prompt=None):
    """Keep the baseline blind to the retrieval result, including the scope decision."""
    text = case["question"]
    if case["inventory"]:
        text += "\nCollector: " + json.dumps(case["inventory"], separators=(",", ":"))
    if evidence is not None:
        text += f'\nVerified release: {evidence["version"]}\nVerified matches for the requested filters:\n'
        # Older traces have no dates. Keep their prompts, and hashes, unchanged.
        line = ("[{source_id}] {vulnerability_id} | {severity} | {published} | {url}"
                if all("published" in item for item in evidence["citations"]) and evidence["citations"]
                else "[{source_id}] {vulnerability_id} | {url}")
        text += "\n".join(line.format(**item) for item in evidence["citations"])
    return [{"role": "system", "content": system_prompt(case, evidence, prompt)},
            {"role": "user", "content": text}]


def prompt_digest(chat):
    return sha256(json.dumps(chat, sort_keys=True).encode()).hexdigest()


def scope_decisions(output: Path):
    """Compare the shared routing decisions to the reference once per question."""
    with ZipFile(FROZEN) as archive:
        gold = json.loads(archive.read("gold.json"))
    records = rows(output / "retrieval.jsonl")
    if len(records) != len(gold) or {row["id"] for row in records} != gold.keys():
        raise ValueError("Expected exactly one retrieval decision per reference question")
    return [{"id": row["id"], "expected": gold[row["id"]]["status"], "actual": row["status"]}
            for row in records]


def inspect_example(output: Path, case_id: str):
    """Reconstruct the recorded inputs and pair them with the original model replies."""
    questions = {case["id"]: case for case in load_questions()}
    case = questions[case_id]
    evidence = next(row for row in rows(output / "retrieval.jsonl") if row["id"] == case_id)
    grades = {row["stage"]: row for row in rows(output / "graded.jsonl") if row["id"] == case_id}
    stages = {}
    for name in STAGES:
        row = next(item for item in rows(output / f"{name}.jsonl") if item["id"] == case_id)
        chat = None
        if row["gate"] is None:
            chat = messages(case, None if name == "llm" else evidence)
            if prompt_digest(chat) != row["prompt_sha256"]:
                raise ValueError(f"Prompt differs from the recorded input for {case_id} / {name}")
        stages[name] = dict(**row, chat=chat, reply=parse(row["raw"] or ""), grade=grades[name])
    return dict(case=case, evidence=evidence, stages=stages)


def token_limit(supplied, max_new_tokens, per_id=None):
    """A fixed cap, or one that grows with the longest supplied list in the batch."""
    if per_id is None:
        return max_new_tokens
    return min(max_new_tokens, 512 + per_id * max(supplied))


def generate(stage, cases, records, model, tokenizer, output, batch_size, max_new_tokens=1600, prompt=None,
             per_id=None, reuse=None):
    """Greedy replies in length-sorted batches. reuse maps a prompt hash to a reply already generated
    for the identical input with the same weights, so that question is not run again."""
    import torch

    pending, answers = [], []
    for case in cases:
        key = case["id"]
        evidence = None if stage == "llm" else records[key]
        if evidence is not None and evidence["status"] != "answered":
            answers.append(dict(id=key, suite="application", gate=evidence["status"], raw=None, clipped=False))
            continue
        chat = messages(case, evidence, prompt)
        digest = prompt_digest(chat)
        if reuse and digest in reuse:
            if reuse[digest]["id"] != key:
                raise ValueError(f"Reused reply belongs to {reuse[digest]['id']}, not {key}")
            answers.append(dict(reuse[digest]))
            continue
        tokens = tokenizer.apply_chat_template(chat, add_generation_prompt=True, tokenize=True,
                                               return_dict=False, enable_thinking=False)
        pending.append((key, tokens, digest, len(evidence["citations"]) if evidence else 0))
    pending.sort(key=lambda row: len(row[1]))
    pad, eos = tokenizer.pad_token_id, tokenizer.eos_token_id
    print(stage, "reused", len(answers) - sum(r["gate"] is not None for r in answers), "generating",
          len(pending), flush=True)
    for offset in range(0, len(pending), batch_size):
        batch = pending[offset:offset + batch_size]
        width = max(len(row[1]) for row in batch)
        limit = token_limit([row[3] for row in batch], max_new_tokens, per_id)
        ids = torch.tensor([[pad] * (width - len(t)) + t for _, t, _, _ in batch], device=model.device)
        with torch.inference_mode():
            out = model.generate(input_ids=ids, attention_mask=ids.ne(pad), do_sample=False, use_cache=True,
                                 max_new_tokens=limit, eos_token_id=eos, pad_token_id=pad)
        for (key, tokens, digest, _), tail in zip(batch, out[:, width:].tolist(), strict=True):
            clipped = eos not in tail
            if not clipped:
                tail = tail[:tail.index(eos)]
            answers.append(dict(id=key, suite="application", gate=None, clipped=clipped, prompt_sha256=digest,
                                input_tokens=len(tokens), output_tokens=len(tail), token_limit=limit,
                                raw=tokenizer.decode(tail, skip_special_tokens=True)))
        print(stage, offset + len(batch), "/", len(pending), flush=True)
    (output / f"{stage}.jsonl").write_text("".join(json.dumps(r) + "\n" for r in answers), encoding="utf8")


def run(args):
    import torch
    from transformers import set_seed

    if not torch.cuda.is_available():
        raise RuntimeError("Use a Kaggle GPU to run the full Qwen comparison.")
    set_seed(539)
    output = args.out.resolve()
    output.mkdir(parents=True, exist_ok=False)
    embedding = snapshot_download(MINILM, revision=MINILM_REVISION,
                                  ignore_patterns=["onnx/*", "openvino/*", "*.h5", "*.ot", "tf_model.*"])
    with TemporaryDirectory() as work, closing(QdrantClient(":memory:")) as db:
        folder = Path(work)
        cases = load_questions()
        settings = Settings(product_config_file=DEFAULT_PRODUCT_CONFIG, processed_data_dir=folder / "processed",
                            embedding_provider="local", embedding_model=embedding, embedding_device="cuda:0",
                            embedding_document_prefix="", embedding_query_prefix="", min_score=0,
                            collector_url="", collector_snapshot_file=None, qdrant_collection="validation",
                            chunking=ChunkOptions(max_tokens=args.chunk_tokens), rag_scope_model=BASE,
                            rag_retrieval_mode="hybrid_structured", top_k=args.top_k, rag_reranker=args.reranker)
        products = process_product_snapshot(KB, settings)
        index = prepare_index_input(settings.chunks_data_dir, settings)
        count = push_index_input(index, settings, client=db, require_new_collection=True)
        print("Rebuilt product snapshot", [(p["product_id"], p["record_count"]) for p in products],
              "Qdrant points", count, flush=True)
        tokenizer, model = load_adapter("sft", revision=ADAPTER_REVISION, device="cuda:0")
        model.load_adapter(REPO, adapter_name="grpo", subfolder="grpo", revision=ADAPTER_REVISION)
        model.eval()
        with model.disable_adapter():
            engine = Retriever(settings, client=db)
            retrieve_cases(cases, output, engine, model, tokenizer, BASE, enable_thinking=False)
            records = {row["id"]: row for row in rows(output / "retrieval.jsonl")}
            for stage in STAGES[:2]:
                generate(stage, cases, records, model, tokenizer, output, args.batch_size)
        for stage, adapter in zip(STAGES[2:], ("default", "grpo"), strict=True):
            model.set_adapter(adapter)
            generate(stage, cases, records, model, tokenizer, output, args.batch_size)
        run_info = dict(model=BASE, revision=REVISION, adapter_revision=ADAPTER_REVISION,
                        embedding_revision=MINILM_REVISION, top_k=settings.top_k, chunk_tokens=args.chunk_tokens,
                        structured_ranking=ranking_metadata(settings), gpu=torch.cuda.get_device_name(), seed=539,
                        router=BASE, application_only=True, points=count, products=[
                            {k: p[k] for k in ("product_id", "record_count", "chunk_count")} for p in products
                        ], kb_manifest=sha256((KB / "manifest.json").read_bytes()).hexdigest())
        (output / "run.json").write_text(json.dumps(run_info, indent=2), encoding="utf8")
        # Labels and the global ID catalog are opened only after all four prediction files exist.
        with ZipFile(FROZEN) as archive:
            for name in ("gold.json", "catalog/manifest.json", "catalog/all_cve_ids.txt"):
                archive.extract(name, folder)
        report = evaluate_saved(folder, output, write=True)
        print("Verified evidence", report["verified_backend"], flush=True)
        for stage in STAGES:
            print(stage, report["application"][stage]["all"], flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--chunk-tokens", type=int, default=128)
    parser.add_argument("--top-k", type=int, default=20)
    parser.add_argument("--reranker", choices=("none", "cross_encoder"), default="cross_encoder")
    parser.add_argument("--batch-size", type=int, default=8)
    run(parser.parse_args())
