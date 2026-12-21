"""Continue the Qwen3.5 SFT adapter with one on-policy update per eligible group."""

import json
import math
from collections import Counter
from hashlib import sha256
from pathlib import Path

import torch
from p0_reward import facts, score
from transformers import set_seed

TRAIN_SHA256 = "44adee4aff88d2d639dad065b3939027a0c0ed7382a8b63f2b78612e75d655d9"
SEED = 539
PROMPTS_PER_KIND = 2
GROUP_SIZE = 4
MAX_NEW_TOKENS = 480
LEARNING_RATE = 5e-6
EXPECTED_LORA_PARAMETERS = 1_597_440


def training_examples(source: Path) -> list[dict]:
    """Select the first two prompts of each kind in the original file order."""
    data = source.read_bytes()
    assert sha256(data).hexdigest() == TRAIN_SHA256
    examples = list(map(json.loads, data.splitlines()))
    assert len(examples) == 144

    counts = Counter()
    selected = []
    for row in examples:
        kind = row["metadata"]["kind"]
        if counts[kind] < PROMPTS_PER_KIND:
            counts[kind] += 1
            selected.append(row)
    assert len(counts) == 8 and set(counts.values()) == {PROMPTS_PER_KIND}
    return selected


@torch.no_grad()
def sample_group(model, tokenizer, prompt: list[int]) -> list[list[int]]:
    """Keep each completion through its first EOS so padding never contributes to the loss."""
    model.eval()
    batch = torch.tensor([prompt] * GROUP_SIZE, device=model.device)
    eos = tokenizer.eos_token_id
    tokens = model.generate(
        input_ids=batch,
        attention_mask=torch.ones_like(batch),
        do_sample=True,
        max_new_tokens=MAX_NEW_TOKENS,
        temperature=1.0,
        top_k=0,
        top_p=1.0,
        use_cache=True,
        pad_token_id=tokenizer.pad_token_id,
        eos_token_id=eos,
    )
    completions = tokens[:, len(prompt) :].tolist()
    return [tokens[: tokens.index(eos) + 1] if eos in tokens else tokens for tokens in completions]


def grade_group(row: dict, tokenizer, completions: list[list[int]]) -> dict:
    """Use the reference only for scoring, after sampling has finished."""
    texts = tokenizer.batch_decode(completions, skip_special_tokens=True)
    target = json.loads(row["messages"][-1]["content"])
    evidence = row["metadata"]["evidence_map"]
    correction = facts(row)
    rewards = [
        score(text, target["affected_cves"], target["asserted_cves"], evidence, correction)["reward"]
        for text in texts
    ]
    return {
        "id": row["id"],
        "texts": texts,
        "rewards": rewards,
        "clipped": sum(tokenizer.eos_token_id not in tokens for tokens in completions),
    }


def group_advantages(record: dict, device) -> torch.Tensor | None:
    """Skip truncated groups and groups without a meaningful reward difference."""
    if record["clipped"]:
        return None
    rewards = torch.tensor(record["rewards"], device=device)
    spread = rewards.std(unbiased=False)
    if spread <= 1e-5:
        return None
    return (rewards - rewards.mean()) / (spread + 1e-6)


def completion_loss(model, prompt: list[int], completion: list[int]) -> torch.Tensor:
    """Predict only completion tokens. The last prompt position predicts the first token."""
    ids = torch.tensor([prompt + completion], device=model.device)
    backbone = model.base_model.model.model
    hidden = backbone(input_ids=ids, use_cache=False).last_hidden_state
    logits = model.get_output_embeddings()(hidden[0, len(prompt) - 1 : -1])
    return torch.nn.functional.cross_entropy(logits.float(), ids[0, len(prompt) :])


def update_adapter(model, optimizer, parameters, prompt, completions, advantages) -> float:
    """Accumulate one completion at a time to fit the T4, then take one LoRA step."""
    model.train()
    optimizer.zero_grad(set_to_none=True)
    for completion, advantage in zip(completions, advantages, strict=True):
        (advantage * completion_loss(model, prompt, completion) / GROUP_SIZE).backward()
    norm = float(torch.nn.utils.clip_grad_norm_(parameters, 1.0))
    assert math.isfinite(norm)
    optimizer.step()
    return norm


def continue_grpo(model, tokenizer, source: Path, out: Path) -> int:
    """Train the loaded SFT adapter and save both the reward trace and the resulting weights."""
    examples = training_examples(source)
    model.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})
    parameters = [parameter for parameter in model.parameters() if parameter.requires_grad]
    assert sum(parameter.numel() for parameter in parameters) == EXPECTED_LORA_PARAMETERS
    optimizer = torch.optim.AdamW(parameters, lr=LEARNING_RATE)

    groups = []
    for index, row in enumerate(examples):
        set_seed(SEED + index)
        prompt = tokenizer.apply_chat_template(
            row["messages"][:2],
            tokenize=True,
            add_generation_prompt=True,
            enable_thinking=False,
            return_dict=False,
        )
        completions = sample_group(model, tokenizer, prompt)
        record = grade_group(row, tokenizer, completions)
        advantages = group_advantages(record, model.device)
        if advantages is not None:
            record["grad_norm"] = update_adapter(
                model, optimizer, parameters, prompt, completions, advantages
            )

        groups.append(record)
        (out / "groups.json").write_text(json.dumps(groups, indent=2) + "\n")
        print("GRPO", len(groups), record.get("grad_norm"), flush=True)

    model.gradient_checkpointing_disable()
    model.eval()
    model.save_pretrained(out / "grpo", safe_serialization=True)
    return sum("grad_norm" in record for record in groups)
