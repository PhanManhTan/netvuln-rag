"""Load the NT539 text-only adapter on its pinned Qwen3.5 backbone."""
from pathlib import Path

BASE = "Qwen/Qwen3.5-2B"
REVISION = "15852e8c16360a2fea060d615a32b45270f8a8fc"
REPO = "phanmanhtan/netvuln-nt539-qwen35-2b-lora"


def load_adapter(variant="sft", repo=REPO, revision=None, device=None):
    """Return the tokenizer and PEFT model. Supply a local repository path or Hub ID."""
    import torch
    from huggingface_hub import snapshot_download
    from peft import PeftModel
    from transformers import AutoTokenizer, Qwen3_5ForCausalLM, Qwen3_5ForConditionalGeneration

    if variant not in {"sft", "grpo"}:
        raise ValueError("Choose sft or grpo")
    subdir = "grpo" if variant == "grpo" else ""
    folder = Path(repo)
    if not folder.is_dir():
        files = [(Path(subdir) / name).as_posix() for name in ("adapter_config.json", "adapter_model.safetensors")]
        folder = Path(snapshot_download(repo, revision=revision, allow_patterns=files))
    source = folder / subdir
    if not (source / "adapter_model.safetensors").is_file():
        raise FileNotFoundError(f"No {variant} weights at {source}")
    device = device or ("cuda:0" if torch.cuda.is_available() else "cpu")
    tokenizer = AutoTokenizer.from_pretrained(BASE, revision=REVISION)
    full = Qwen3_5ForConditionalGeneration.from_pretrained(
        BASE, revision=REVISION, dtype=torch.float32, device_map={"": device}, attn_implementation="sdpa"
    )
    with torch.device("meta"):
        model = Qwen3_5ForCausalLM(full.config.text_config)
    model.model = full.model.language_model
    model.lm_head = full.lm_head
    model.generation_config = full.generation_config
    del full
    model = PeftModel.from_pretrained(model, str(source), is_trainable=False).eval()
    if any(p.is_meta for p in model.parameters()):
        raise RuntimeError("Some parameters are still uninitialized")
    if sum(p.numel() for n, p in model.named_parameters() if ".lora_" in n) != 1_597_440:
        raise RuntimeError("Unexpected LoRA parameter count")
    return tokenizer, model


def answer(tokenizer, model, messages):
    """Decode a supplied system/user conversation using the benchmark settings."""
    import torch

    ids = tokenizer.apply_chat_template(
        messages, add_generation_prompt=True, tokenize=True, enable_thinking=False, return_dict=False
    )
    batch = torch.tensor([ids], device=model.device)
    with torch.inference_mode():
        result = model.generate(
            input_ids=batch, attention_mask=torch.ones_like(batch), do_sample=False, use_cache=True,
            max_new_tokens=1600, eos_token_id=tokenizer.eos_token_id, pad_token_id=tokenizer.pad_token_id,
        )
    return tokenizer.decode(result[0, len(ids):], skip_special_tokens=True)
