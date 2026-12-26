"""Inspect the effect of continuing a frozen Qwen LoRA checkpoint with GRPO."""
import argparse
from pathlib import Path

from data.nt539.end_to_end.score import parse, rows
from evaluation.bilingual import save
from evaluation.bilingual_generation import ADAPTER_REVISION, ADAPTERS, EVIDENCE, load_adapter, load_application_trace
from evaluation.generation_validation import messages, prompt_digest

STAGES = ("rag_sft", "rag_sft_grpo")


def paired_replies(cases, trace, folder):
    """Pair by ID and actual prompt. Exclude shared scope stops from text comparisons."""
    scores = {(r["id"], r["stage"]): r for r in rows(folder / "graded.jsonl")}
    outputs = {}
    for stage in STAGES:
        items = rows(folder / f"{stage}.jsonl")
        outputs[stage] = {r["id"]: r for r in items}
        if len(items) != len(cases) or set(outputs[stage]) != {q["id"] for q in cases}:
            raise ValueError(f"Unpaired predictions in {stage}")

    for q in cases:
        key = q["id"]
        source = trace[key]
        left, right = (outputs[s][key] for s in STAGES)
        if source["status"] != "answered":
            if any(r["gate"] != source["status"] or r["raw"] is not None for r in (left, right)):
                raise ValueError(f"Inconsistent stop for {key}")
            continue
        digest = prompt_digest(messages(q, source))
        expected = set(q["expected"])
        supplied = {c["vulnerability_id"] for c in source["citations"]}
        pair = []
        for stage, pred in zip(STAGES, (left, right), strict=True):
            if pred["gate"] or pred.get("prompt_sha256") != digest or pred["raw"] is None:
                raise ValueError(f"Unmatched model input for {key}")
            reply = parse(pred["raw"])
            ids = {cid.upper() for cid in reply["affected_cves"]} if reply else set()
            score = scores[key, stage]
            if len(ids & expected) != score["recovered"] or bool(reply) != score["valid"]:
                raise ValueError(f"Score does not describe {key}")
            pair.append(dict(stage=stage, valid=bool(reply), recovered=score["recovered"],
                             cited=score["cited"], exact=score["exact"], declared=sorted(ids),
                             missed=sorted(expected - ids), unsupported=sorted(ids - supplied),
                             answer=reply["answer"] if reply else pred["raw"]))
        a, b = pair
        yield dict(id=key, question=q["question"], split=q["split"], lang=q["lang"],
                   required=len(expected), supplied=len(supplied), unavailable=sorted(expected - supplied),
                   raw_changed=left["raw"] != right["raw"], answer_changed=a["answer"] != b["answer"],
                   set_changed=a["declared"] != b["declared"], delta=b["recovered"] - a["recovered"],
                   citation_delta=b["cited"] - a["cited"], replies=pair)


def choose_example(pairs):
    """Prefer a changed recall, then a changed set, citation count or text. Break ties by length and ID."""
    def key(p):
        missed = any(set(reply["missed"]) - set(p["unavailable"]) for reply in p["replies"])
        return (not p["delta"], not p["set_changed"], not p["citation_delta"],
                not p["answer_changed"], not p["raw_changed"], not missed, p["required"], p["id"])
    return min(pairs, key=key)


def weight_changes(model):
    """Compare numeric LoRA parameters by layer, independently of checkpoint serialization."""
    import torch

    def weights(adapter):
        tag = f".{adapter}."
        return {name.replace(tag, "."): p.detach().float().cpu()
                for name, p in model.named_parameters() if ".lora_" in name and tag in name}

    before, after = weights("default"), weights("grpo")
    if not before or before.keys() != after.keys():
        raise ValueError("Unpaired adapter layers")
    for layer, value in before.items():
        other = after[layer]
        if other.shape != value.shape or not torch.isfinite(other).all() or not torch.isfinite(value).all():
            raise ValueError(f"Invalid LoRA weights in {layer}")
        difference = (value - other).abs()
        yield dict(layer=layer, parameters=value.numel(), changed=difference.count_nonzero().item(),
                   max_absolute_change=difference.max().item())


def token_probe(model, tokenizer, chat, sft_text):
    """Compare next-token probabilities on a fixed prefix of the recorded SFT reply."""
    import torch

    prompt = tokenizer.apply_chat_template(chat, tokenize=True, add_generation_prompt=True,
                                           return_dict=False, enable_thinking=False)
    completion = tokenizer.encode(sft_text, add_special_tokens=False)[:128]
    if not completion:
        raise ValueError("Empty model response")
    ids = torch.tensor([prompt + completion[:-1]], device=model.device)
    probabilities = []
    with torch.inference_mode():
        for adapter in ("default", "grpo"):
            model.set_adapter(adapter)
            model.eval()
            hidden = model.base_model.model.model(input_ids=ids, use_cache=False).last_hidden_state
            logits = model.get_output_embeddings()(hidden[0, len(prompt) - 1:])
            probabilities.append(logits.float().softmax(dim=-1).cpu())
    a, b = probabilities
    steps = torch.arange(len(completion))
    i = (a[steps, completion] - b[steps, completion]).abs().argmax().item()
    for stage, probs in zip(STAGES, probabilities, strict=True):
        best = probs[i].argmax().item()
        yield dict(stage=stage, position=i + 1, positions_checked=len(completion),
                   context=tokenizer.decode(completion[:i])[-80:], sft_token=tokenizer.decode([completion[i]]),
                   probability=probs[i, completion[i]].item(), first_choice=tokenizer.decode([best]))


def run(folder, source, evidence="dated"):
    cases, trace = load_application_trace(source, evidence)
    pairs = list(paired_replies(cases, trace, folder))
    example = choose_example(pairs)
    save(folder / "adapter-pairs.jsonl", pairs)
    save(folder / "adapter-example.jsonl", [example])
    print("Verified paired replies", len(pairs), "shared stops", len(cases) - len(pairs), flush=True)
    tokenizer, model = load_adapter("sft", revision=ADAPTER_REVISION, device="cuda:0")
    model.load_adapter(ADAPTERS, adapter_name="grpo", subfolder="grpo", revision=ADAPTER_REVISION)
    save(folder / "adapter-weights.jsonl", weight_changes(model))
    key = example["id"]
    case = next(q for q in cases if q["id"] == key)
    raw = next(q["raw"] for q in rows(folder / "rag_sft.jsonl") if q["id"] == key)
    save(folder / "adapter-tokens.jsonl", token_probe(model, tokenizer, messages(case, trace[key]), raw))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--application-output", type=Path, required=True)
    parser.add_argument("--evidence", choices=EVIDENCE, default="dated",
                        help="Use the prompt format of the saved predictions")
    args = parser.parse_args()
    run(args.output, args.application_output, args.evidence)
