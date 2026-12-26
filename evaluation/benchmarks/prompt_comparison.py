"""Choose the RAG system prompt on Dev. Every variant sees the same questions, evidence and weights.

The selection rule is fixed before any reply is generated:
  1. Only the base model with evidence ("rag") decides. Other stages are reported for diagnosis.
  2. A variant must beat base on at least MARGIN more questions than it loses, counting a question as
     correct only when the strict score holds: the exact verdict and ID set, every ID cited with its
     label and no clipped reply. English and Vietnamese copies share evidence, so the pairs are not
     independent, and a smaller margin is reported as no measurable difference.
  3. Among variants that clear the margin, prefer more strict answers, then more faithful copies,
     then fewer clipped replies, then the larger net gain. Otherwise keep base.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from time import perf_counter

from data.nt539.end_to_end.score import rows
from evaluation.bilingual import save
from evaluation.bilingual_generation import (EVIDENCE, compare, generation_inputs, load_application_trace,
                                             select_split)
from evaluation.generation_validation import ADAPTER_REVISION, generate, load_prompt, messages, prompt_digest

DEFAULT_PROMPTS = ("base", "legend", "once", "vi_system", "vi_example")
STAGES = ("rag", "rag_sft")
SELECTION_STAGE = "rag"
MARGIN = 3
RULE = (f"Stage {SELECTION_STAGE} decides. A variant replaces base only with at least {MARGIN} more strict "
        "wins than losses on paired questions. Ties go to more strict answers, more faithful copies, "
        "fewer clipped replies and then the larger net gain.")


def fingerprint(cases, trace, prompt):
    """One hash over every RAG prompt, to check that two runs read the same evidence."""
    digests = [[q["id"], prompt_digest(messages(q, trace[q["id"]], prompt))] for q in cases
               if trace[q["id"]]["status"] == "answered"]
    return sha256(json.dumps(digests).encode()).hexdigest()


def paired(variant, base):
    """Strict wins and losses on the same questions, overall and per language."""
    base = {r["id"]: r for r in base}
    if set(base) != {r["id"] for r in variant}:
        raise ValueError("Variant and base cover different questions")
    counts = dict(wins=0, losses=0, changed=0, wins_en=0, losses_en=0, wins_vi=0, losses_vi=0)
    for row in variant:
        before = base[row["id"]]
        win, loss = row["strict"] and not before["strict"], before["strict"] and not row["strict"]
        counts["wins"] += win
        counts["losses"] += loss
        counts["changed"] += (row["strict"], row["exact"], row["faithful"], row["cited"]) != (
            before["strict"], before["exact"], before["faithful"], before["cited"])
        if row["lang"] in ("en", "vi"):
            counts[f"wins_{row['lang']}"] += win
            counts[f"losses_{row['lang']}"] += loss
    return dict(**counts, net=counts["wins"] - counts["losses"])


def choose(table, stage=SELECTION_STAGE, margin=MARGIN):
    """Apply the declared rule to rows of one stage. Base wins every tie."""
    candidates = [r for r in table if r["stage"] == stage and r["prompt"] != "base" and r["net"] >= margin]
    if not candidates:
        return "base"
    best = max(candidates, key=lambda r: (r["strict"], r["faithful"], -r["clipped"], r["net"]))
    return best["prompt"]


def load_model():
    from data.nt539.end_to_end.qwen35.load_adapter import load_adapter
    tokenizer, model = load_adapter("sft", revision=ADAPTER_REVISION, device="cuda:0")
    model.eval()
    return model, tokenizer


def generator_settings(prompt, evidence, split, batch_size, max_new_tokens, per_id):
    return dict(prompt={k: prompt[k] for k in ("id", "digest")}, evidence=evidence, split=split,
                batch_size=batch_size, max_new_tokens=max_new_tokens, tokens_per_id=per_id,
                adapter_revision=ADAPTER_REVISION)


def run(application_output, output, names=DEFAULT_PROMPTS, stages=STAGES, *, split="dev", batch_size=4,
        max_new_tokens=6144, per_id=100, evidence="dated", hours=None):
    if not names or names[0] != "base":
        raise ValueError("List base first. Every variant is paired with it.")
    if len(set(names)) != len(names) or SELECTION_STAGE not in stages:
        raise ValueError(f"Use distinct prompts and include the {SELECTION_STAGE} stage")
    prompts = [load_prompt(name) for name in names]
    cases, trace = load_application_trace(application_output, evidence)
    cases = select_split(cases, split)
    inputs = generation_inputs(cases)
    output.mkdir(parents=True, exist_ok=True)
    print_id = fingerprint(cases, trace, prompts[0])
    manifest = dict(rule=RULE, margin=MARGIN, selection_stage=SELECTION_STAGE, stages=list(stages),
                    questions=len(cases), evidence_fingerprint=print_id,
                    prompts=[{k: p[k] for k in ("id", "change", "digest")} for p in prompts],
                    **{k: v for k, v in generator_settings(prompts[0], evidence, split, batch_size,
                                                           max_new_tokens, per_id).items() if k != "prompt"})
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2))
    print("Questions", len(cases), "Split", split, "Prompts", names, "Stages", list(stages), flush=True)
    print("Evidence fingerprint", print_id, flush=True)

    start, model, tokenizer, skipped = perf_counter(), None, None, []
    for stage in stages:
        reuse = {}
        for prompt in prompts:
            folder = output / prompt["id"]
            folder.mkdir(exist_ok=True)
            settings = generator_settings(prompt, evidence, split, batch_size, max_new_tokens, per_id)
            saved = folder / f"{stage}-settings.json"
            if (folder / f"{stage}.jsonl").exists():
                recorded = json.loads(saved.read_text())
                if {k: recorded.get(k) for k in settings} != settings:
                    raise ValueError(f"{folder / stage} was generated with other settings")
                print("Reusing saved", prompt["id"], stage, flush=True)
            elif hours is not None and perf_counter() - start > hours * 3600:
                skipped.append([prompt["id"], stage])
                print("Time limit reached, skipped", prompt["id"], stage, flush=True)
                continue
            else:
                if model is None:
                    model, tokenizer = load_model()
                began = perf_counter()
                options = dict(batch_size=batch_size, max_new_tokens=max_new_tokens, prompt=prompt,
                               per_id=per_id, reuse=reuse)
                if stage == "rag":
                    with model.disable_adapter():
                        generate(stage, inputs, trace, model, tokenizer, folder, **options)
                elif stage == "rag_sft":
                    model.set_adapter("default")
                    generate(stage, inputs, trace, model, tokenizer, folder, **options)
                else:
                    raise ValueError(f"Unsupported stage {stage}")
                saved.write_text(json.dumps(dict(**settings, seconds=round(perf_counter() - began, 1),
                                                 gpu=gpu_name()), indent=2))
                print("Completed", prompt["id"], stage, round(perf_counter() - began, 1), "s", flush=True)
            # Identical chats with identical weights reuse one reply, so only changed prompts can differ.
            reuse.update({r["prompt_sha256"]: r for r in rows(folder / f"{stage}.jsonl") if r["gate"] is None})
    return report(output, cases, trace, prompts, stages, skipped)


def gpu_name():
    import torch
    return torch.cuda.get_device_name() if torch.cuda.is_available() else "cpu"


def report(output, cases, trace, prompts, stages, skipped=()):
    """Verify every saved reply, then pair each variant with base on the same questions."""
    graded = {}
    for prompt in prompts:
        folder = output / prompt["id"]
        done = [s for s in stages if (folder / f"{s}.jsonl").exists()]
        if done:
            compare(cases, trace, folder, done, prompt=prompt)
            graded[prompt["id"]] = rows(folder / "graded.jsonl")
    table = []
    for stage in stages:
        base = [r for r in graded.get("base", []) if r["stage"] == stage]
        if not base:
            continue
        for prompt in prompts:
            items = [r for r in graded.get(prompt["id"], []) if r["stage"] == stage]
            if not items:
                continue
            score = next(r for r in json.loads((output / prompt["id"] / "score-all.json").read_text())
                         if r["stage"] == stage)
            table.append(dict(stage=stage, prompt=prompt["id"], n=score["n"], exact=score["exact"],
                              strict=score["strict"], faithful=score["faithful"], generated=score["generated"],
                              clipped=score["clipped"], cause_format=score["cause_format"],
                              cause_model=score["cause_model"], cause_upstream=score["cause_upstream"],
                              valid_citation_coverage=score["valid_citation_coverage"],
                              **paired(items, base)))
    complete = all(any(r["stage"] == SELECTION_STAGE and r["prompt"] == p["id"] for r in table) for p in prompts)
    selected = choose(table)
    best = {s: choose(table, s) for s in stages}
    result = dict(rule=RULE, selected=selected, complete=complete, best_by_stage=best,
                  skipped=[list(s) for s in skipped], table=table)
    (output / "selection.json").write_text(json.dumps(result, indent=2))
    save(output / "comparison.jsonl", table)
    columns = ["stage", "prompt", "n", "exact", "strict", "faithful", "clipped", "cause_format", "cause_model",
               "wins", "losses", "net", "wins_vi", "losses_vi"]
    print("Prompt comparison")
    print("  ".join(columns))
    for row in table:
        print("  ".join(str(row[c]) for c in columns))
    print("Selected", selected, "Complete", complete, "Best by stage", best, flush=True)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--application-output", type=Path, required=True,
                        help="Full E5-base output from embedding_application or full_validation")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--prompts", nargs="+", default=list(DEFAULT_PROMPTS))
    parser.add_argument("--stages", nargs="+", choices=STAGES, default=list(STAGES))
    parser.add_argument("--split", choices=("dev", "test", "all"), default="dev")
    parser.add_argument("--evidence", choices=EVIDENCE, default="dated")
    parser.add_argument("--batch-size", type=int, default=4)
    parser.add_argument("--max-new-tokens", type=int, default=6144)
    parser.add_argument("--tokens-per-id", type=int, default=100,
                        help="Cap each batch at 512 plus this many tokens per supplied ID. Use 0 for the fixed cap")
    parser.add_argument("--hours", type=float, help="Start no new generation after this many hours")
    parser.add_argument("--score-only", action="store_true")
    args = parser.parse_args()
    per_id = args.tokens_per_id or None
    if args.score_only:
        questions, evidence_trace = load_application_trace(args.application_output, args.evidence)
        report(args.output, select_split(questions, args.split), evidence_trace,
               [load_prompt(n) for n in args.prompts], args.stages)
    else:
        run(args.application_output, args.output, tuple(args.prompts), tuple(args.stages), split=args.split,
            batch_size=args.batch_size, max_new_tokens=args.max_new_tokens, per_id=per_id,
            evidence=args.evidence, hours=args.hours)
