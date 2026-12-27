"""Ask one question in the terminal and compare the model alone, RAG, RAG + SFT and RAG + SFT + GRPO.

    python -m evaluation.model_demo --mode all|llm|rag|sft|grpo [--text "..."]

While it runs, "/sft" switches without loading the model again. "/sft <question>" also asks, and Enter
alone repeats the last question.
The LLM condition sees only the question. The three RAG conditions read the same evidence from the
application. Needs a GPU.
"""
import argparse
import re
import warnings
from dataclasses import replace
from pathlib import Path
from time import perf_counter

from data.nt539.end_to_end.score import ID, parse
from evaluation.generation_validation import messages

# Mode: (name shown, adapter used)
CONDITIONS = dict(llm=("LLM", None), rag=("RAG", None), sft=("RAG + SFT", "default"),
                  grpo=("RAG + SFT + GRPO", "rl"))
MODES = ("all", *CONDITIONS)
# The model alone answers in plain text. The evaluation asks it for JSON, which it needs for scoring.
LLM_PROMPT = "You are a network security assistant. Answer from your own knowledge, in the language of the question."


def selected(mode):
    """Return the conditions that one mode runs."""
    return list(CONDITIONS) if mode == "all" else [mode]


def inputs(question, found):
    """Build the evaluation prompt from the application's own answer. Return None when it stopped the question."""
    device = found.get("device")
    inventory = device and dict(device_id=device["device_id"], product_id=device["product_id"],
                                version=device["version"], component=device["component"], running=True)
    case = dict(question=question, inventory=inventory)
    if found["status"] != "answered" or found["parsed_query"]["intent"] != "version_inventory":
        return case, None
    version = device["version"] if device else found["parsed_query"]["version"]
    return case, dict(version=version, citations=found["citations"])


def chat_for(key, case, evidence):
    """Give the model alone its own prompt. The RAG conditions use the evaluation prompt."""
    if key == "llm":
        return [dict(role="system", content=LLM_PROMPT), dict(role="user", content=case["question"])]
    return messages(case, evidence)


def check(text, evidence, stopped=True):
    """Compare a reply with the retrieved evidence. This is not a score against reference labels."""
    supplied = {c["vulnerability_id"] for c in evidence["citations"]} if evidence else set()
    reply = parse(text)
    listed = ({c.upper() for c in reply["affected_cves"]} if reply else set(ID.findall(text.upper())))
    form = "JSON" if reply else "bad JSON" if text.lstrip().startswith("{") else "text"
    return dict(format=form if stopped else "cut off",
                copied=f"{len(listed & supplied)}/{len(supplied)}" if evidence else "no search", other=len(listed - supplied))


def command(line):
    """Split "/mode sft question", "/sft question" or "sft" into a mode and a question. The mode is None without one."""
    found = re.match(r"(?:(?:/|--)?mode[\s=:]+|/)?(\w+)\s*(.*)", line, re.IGNORECASE)
    named = found and found[1].lower() in MODES and (found.start(1) > 0 or not found[2])
    return (found[1].lower(), found[2].strip()) if named else (None, line)


def attempt(action, *args):
    """Report a failure, such as a lost connection, and keep the loaded models."""
    try:
        action(*args)
    except Exception as error:
        print(f"\nFailed: {type(error).__name__}: {error}\nPress Enter to try the last question again.")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--mode", choices=MODES, default="all")
    parser.add_argument("--sft", type=Path, default=Path("artifacts/sft-v2-run/adapter"))
    parser.add_argument("--rl", type=Path, default=Path("artifacts/grpo-v2-run/rl/adapter"))
    parser.add_argument("--snapshot", type=Path, help="Saved network system for questions about a device",
                        default=Path("evaluation/datasets/inventory/network-system-20261227.json"))
    parser.add_argument("--text", help="Ask one question and exit")
    parser.add_argument("--max-new-tokens", type=int, default=2048)
    args = parser.parse_args(argv)
    ready = {folder: (folder / "adapter_model.safetensors").is_file() for folder in (args.sft, args.rl)}
    if not ready[args.sft]:
        parser.error(f"No SFT adapter in {args.sft}.")
    if "grpo" in selected(args.mode) and not ready[args.rl]:
        parser.error(f"No GRPO adapter in {args.rl}. Use --mode llm, rag or sft until its training ends.")
    if not args.snapshot.is_file():
        parser.error(f"No saved network system at {args.snapshot}.")

    warnings.filterwarnings("ignore", message="TRITON_DEFAULT_FP_FUSION")
    import torch
    if not torch.cuda.is_available() or torch.cuda.mem_get_info()[0] < 11 * 2**30:
        parser.error("The demo needs a GPU with 11 GB free. Wait for other GPU jobs to finish.")
    from transformers import TextStreamer
    from data.nt539.end_to_end.qwen35.load_adapter import load_adapter
    from config.settings import get_settings
    from rag.generation.pipeline import RAG

    # A saved snapshot is always older than the live limit.
    settings = replace(get_settings(), collector_url="", collector_snapshot_file=args.snapshot.resolve(),
                       collector_max_age_seconds=10 * 365 * 86400.)
    rag = RAG(settings, summarize_structured=False)
    tokenizer, model = load_adapter("sft", repo=str(args.sft))
    if ready[args.rl]:
        model.load_adapter(str(args.rl), adapter_name="rl")
    model.eval()

    def generate(chat):
        ids = tokenizer.apply_chat_template(chat, add_generation_prompt=True, tokenize=True, enable_thinking=False,
                                            return_dict=False)
        batch = torch.tensor([ids], device=model.device)
        with torch.inference_mode():
            out = model.generate(input_ids=batch, attention_mask=torch.ones_like(batch), do_sample=False,
                                 max_new_tokens=args.max_new_tokens, eos_token_id=tokenizer.eos_token_id,
                                 pad_token_id=tokenizer.pad_token_id,
                                 streamer=TextStreamer(tokenizer, skip_prompt=True, skip_special_tokens=True))
        tail = out[0, len(ids):].tolist()
        return tokenizer.decode(tail, skip_special_tokens=True), tokenizer.eos_token_id in tail

    def reply(key, case, evidence):
        name, adapter = CONDITIONS[key]
        print(f"\n===== {name} =====", flush=True)
        chat, start = chat_for(key, case, evidence), perf_counter()
        if adapter:
            model.set_adapter(adapter)
            text, stopped = generate(chat)
        else:
            with model.disable_adapter():
                text, stopped = generate(chat)
        return name, text, stopped, perf_counter() - start

    def ask(question, mode):
        keys, results, evidence = selected(mode), [], None
        if "llm" in keys:  # The question goes straight to the model: no search and no device data.
            results.append(reply("llm", dict(question=question), None))
        if keys != ["llm"]:
            found = rag.ask(question)
            case, evidence = inputs(question, found)
            print(f"\nSearch: {found['status']}, {len(found['citations'])} verified CVEs", flush=True)
            if evidence is None:
                print(found["answer"])
                print("RAG stops here. Ask for the CVEs of one release or device.")
            else:
                results += [reply(key, case, evidence) for key in keys if key != "llm"]
        if not results:
            return
        print(f"\n{'Condition':18}{'Format':>9}{'Evidence CVEs copied':>23}{'Other CVE IDs':>16}{'Seconds':>10}")
        for name, text, stopped, seconds in results:
            row = check(text, evidence, stopped)
            print(f"{name:18}{row['format']:>9}{row['copied']:>23}{row['other']:>16}{seconds:>10.1f}")

    if args.text:
        ask(args.text, args.mode)
        return
    # One search loads the embedding model and the reranker, so the first question does not wait for them.
    print("Loading the search models...", flush=True)
    attempt(rag.ask, "Which CVEs affect BIND 9.18.41?")
    mode, last = args.mode, ""
    print("Switch model: /llm /rag /sft /grpo /all. Enter repeats the last question. /exit stops.")
    while True:
        try:
            question = input(f"\n[{mode}] Question: ").strip()
        except (EOFError, KeyboardInterrupt):
            return
        if question in ("/exit", "/quit"):
            return
        wanted, question = command(question)
        if wanted is None and question.startswith("/"):
            print("Unknown command. Use /llm /rag /sft /grpo /all or /exit.")
            continue
        if wanted:
            if "grpo" in selected(wanted) and not ready[args.rl]:
                print("The GRPO adapter was not ready when the demo started.")
                continue
            mode = wanted
            print(f"Switched to {'all four models' if mode == 'all' else CONDITIONS[mode][0]}.")
            if not question:
                continue
        last = question or last
        if last:
            attempt(ask, last, mode)


if __name__ == "__main__":
    main()
