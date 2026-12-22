"""Compare the same Qwen model with and without the recorded application evidence."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from time import perf_counter
from zipfile import ZipFile

from huggingface_hub import hf_hub_download
import pandas as pd

from data.nt539.end_to_end.qwen35.load_adapter import REPO as ADAPTERS, load_adapter
from data.nt539.end_to_end.score import STAGES, grade, rows, summarize
from evaluation.bilingual import DETAIL, REPO, save
from evaluation.generation_validation import ADAPTER_REVISION, FROZEN, generate, messages, prompt_digest


def load_trace(revision):
    def read(name):
        return rows(Path(hf_hub_download(repo_id=REPO, repo_type="dataset", revision=revision,
                                       filename=f"bilingual-v1/{name}.jsonl", token=False)))

    cases = read("application-test")
    trace = read("answers")
    if [r["id"] for r in cases] != [r["id"] for r in trace] or len(set(r["id"] for r in cases)) != len(cases):
        raise ValueError("Unpaired questions and application evidence")
    return cases, {r["id"]: r for r in trace}


def load_application_trace(folder):
    """Replay both splits using only the E5-base answers saved by embedding_application."""
    from config.products import get_product_catalog
    from rag.retrieval.parser import parse_query

    cases = []
    for split in ("dev", "test"):
        part = rows(folder / f"application-{split}.jsonl")
        if not part or any(q["split"] != split for q in part):
            raise ValueError(f"Invalid {split} application questions")
        cases.extend(part)
    expected = {q["id"]: q for q in cases}
    if len(expected) != len(cases):
        raise ValueError("Duplicate application question")

    trace = {}
    source = folder / "application-results.jsonl"
    for row in rows(source if source.exists() else folder / "answers.jsonl"):
        if row["encoder"] != "E5-base":
            continue
        key = row["id"]
        if key not in expected or key in trace or row["budget"] != 256:
            raise ValueError(f"Unexpected E5-base answer {key}")
        q = expected[key]
        if any(row[k] != q[k] for k in ("question", "inventory", "lang", "split", "kind")):
            raise ValueError(f"Application inputs differ for {key}")
        # Recover the requested version from input only. Gold CVEs stay with the scorer.
        parsed = parse_query(q["question"], catalog=get_product_catalog())
        release = q["inventory"]["version"] if q["inventory"] else parsed.version
        if row["status"] == "answered" and (not release or not row["citations"]):
            raise ValueError(f"Missing release or evidence for {key}")
        trace[key] = dict(version=release, status=row["status"], answer=row["answer"],
                          citations=row["citations"])
    if trace.keys() != expected.keys():
        raise ValueError("Missing E5-base predictions")
    return cases, trace


def catalog():
    with ZipFile(FROZEN) as archive:
        raw = archive.read("catalog/all_cve_ids.txt")
        if sha256(raw).hexdigest() != json.loads(archive.read("catalog/manifest.json"))["sha256"]:
            raise ValueError("Unexpected catalog")
    known = set(raw.decode().splitlines())
    if len(known) != 450599:
        raise ValueError("Unexpected catalog size")
    return known


def compare(cases, trace, folder, stages, batch_size=10):
    """Validate all prompt hashes and decisions, saving each completed batch separately."""
    if batch_size < 1:
        raise ValueError("Batch size must be positive")
    known = catalog()
    scored, seen = [], {}
    for stage in stages:
        output = rows(folder / f"{stage}.jsonl")
        replies = {r["id"]: r for r in output}
        if len(output) != len(cases) or set(replies) != {r["id"] for r in cases}:
            raise ValueError("Missing or repeated predictions")
        for index, q in enumerate(cases, 1):
            key = q["id"]
            pred = replies[key]
            evidence = trace[key]
            sources = {}
            if stage == "llm" and pred["gate"] is not None:
                raise ValueError("The knowledge-only baseline must always generate")
            if pred["gate"] is None:
                chat = messages(q, None if stage == "llm" else evidence)
                if prompt_digest(chat) != pred["prompt_sha256"] or pred["raw"] is None:
                    raise ValueError(f"Unexpected input for {stage}/{key}")
            elif pred["raw"] is not None:
                raise ValueError("A blocked question cannot have a model answer")
            if stage != "llm":
                expected_gate = None if evidence["status"] == "answered" else evidence["status"]
                if pred["gate"] != expected_gate:
                    raise ValueError("Inconsistent scope decision")
                digest = pred.get("prompt_sha256")
                if seen.setdefault(key, digest) != digest:
                    raise ValueError("RAG prompts differ between conditions")
                for citation in evidence["citations"]:
                    cid = citation["vulnerability_id"]
                    if citation["url"] == DETAIL + cid:
                        sources[citation["source_id"]] = cid
            target = dict(ids=q["expected"], claims=q["expected"],
                          verdict="affected" if q["status"] == "answered" else q["status"])
            measures = grade(pred, target, sources, known)
            scored.append(dict(id=key, product=q["product"], stage=stage, lang=q["lang"], kind=q["kind"],
                               split=q.get("split", "test"),
                               group="lists" if q["status"] == "answered" else "controls", **measures))
            if index % batch_size == 0 or index == len(cases):
                start = (index - 1) // batch_size * batch_size
                save(folder / "batches" / f"{stage}-{start:04d}.jsonl", scored[-(index - start):])
                print("Verified batch", stage, index, "/", len(cases), flush=True)
    save(folder / "graded.jsonl", scored)
    for group in ("all", "split", "lang", "group", "product", "kind"):
        report = []
        for stage in stages:
            subset = [r for r in scored if r["stage"] == stage]
            keys = ["all"] if group == "all" else sorted({r[group] for r in subset})
            for key in keys:
                group_rows = [r for r in subset if group == "all" or r[group] == key]
                report.append(dict(stage=stage, subset=key, **summarize(group_rows)))
        (folder / f"score-{group}.json").write_text(json.dumps(report, indent=2))
    frame = pd.read_json(folder / "score-all.json")
    print("Results", frame[["stage", "n", "exact", "strict", "clipped", "gated", "accuracy",
                           "affected_recall", "citation_precision", "citation_coverage",
                           "absent", "raw_ids"]].to_string(index=False), flush=True)


class SummaryClient:
    def __init__(self, model, tokenizer):
        self.model, self.tokenizer = model, tokenizer

    def generate(self, system, user, provider):
        from data.nt539.end_to_end.qwen35.load_adapter import answer
        messages = [dict(role="system", content=system), dict(role="user", content=user)]
        self.last = answer(self.tokenizer, self.model, messages)
        return self.last


def summarize_examples(cases, trace, folder, model, tokenizer):
    """Probe one paired list per product. The raw text is kept for manual review."""
    from config.settings import Settings
    from rag.generation.pipeline import RAG

    client = SummaryClient(model, tokenizer)
    rag = RAG(Settings(rag_scope_model=""), llm=client)
    examples = []
    selected = set()
    for case in cases:
        key = case["product"], case["lang"]
        if case["kind"] != "list" or key in selected:
            continue
        selected.add(key)
        original = trace[case["id"]]["answer"]
        context = []
        for line in original.splitlines():
            if line.startswith("[S") and line.count("|") == 3:
                context.append(line.split("] ", 1)[1].rsplit(" | ", 1)[0])
        if not context:
            raise ValueError(f"No input for summary probe {case['id']}")
        response = {"answer": original}
        client.last = None
        rag._summarize_inventory(case["question"], "\n".join(context), response, None, case["lang"])
        if not response["answer"].endswith(original):
            raise ValueError("Summary changed the cited inventory")
        examples.append(dict(id=case["id"], product=key[0], lang=key[1], question=case["question"],
                             raw=client.last, status=response["summary_status"], preserved=True))
    save(folder / "summaries.jsonl", examples)
    print("Summary probes", len(examples), flush=True)


def run(folder, stages, revision, *, summaries=False, application_output=None, batch_size=8):
    import torch
    from transformers import set_seed
    set_seed(539)
    folder.mkdir(parents=True, exist_ok=True)
    cases, trace = load_application_trace(application_output) if application_output else load_trace(revision)
    print("Questions", len(cases), "Conditions", stages, flush=True)
    inputs = [{k: q[k] for k in ("id", "inventory", "question")} for q in cases]
    tokenizer, model = load_adapter("sft", revision=ADAPTER_REVISION, device="cuda:0")
    if "rag_sft_grpo" in stages:
        model.load_adapter(ADAPTERS, adapter_name="grpo", subfolder="grpo", revision=ADAPTER_REVISION)
    model.eval()
    if summaries:
        with model.disable_adapter():
            summarize_examples(cases, trace, folder, model, tokenizer)
    for stage in stages:
        start = perf_counter()
        if stage in ("llm", "rag"):
            with model.disable_adapter():
                generate(stage, inputs, trace, model, tokenizer, folder, batch_size=batch_size)
        else:
            model.set_adapter("default" if stage == "rag_sft" else "grpo")
            generate(stage, inputs, trace, model, tokenizer, folder, batch_size=batch_size)
        print("Completed", stage, len(cases), "questions on", torch.cuda.get_device_name(),
              round(perf_counter()-start, 1), "s", flush=True)
    compare(cases, trace, folder, stages, batch_size)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--stages", choices=STAGES, nargs="+", default=STAGES)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--trace-revision", help="Pinned Hub commit for application evidence")
    source.add_argument("--application-output", type=Path, help="Full E5-base output from embedding_application")
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--summaries", action="store_true", help="Also probe the optional summary on 12 lists")
    parser.add_argument("--score-only", action="store_true")
    args = parser.parse_args()
    if args.score_only:
        inputs = load_application_trace(args.application_output) if args.application_output else load_trace(args.trace_revision)
        compare(*inputs, args.output, args.stages, args.batch_size)
    else:
        run(args.output, args.stages, args.trace_revision, summaries=args.summaries,
            application_output=args.application_output, batch_size=args.batch_size)
