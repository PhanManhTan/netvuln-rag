"""Check a release against the pinned Qwen3.5 text architecture without loading base weights."""
import argparse
from pathlib import Path
import tempfile

from load_adapter import BASE, REPO, REVISION


def check_layout(revision, grpo, public):
    import torch
    from huggingface_hub import hf_hub_download
    from peft import PeftConfig, get_peft_model, get_peft_model_state_dict
    from safetensors.torch import load_file
    from transformers import Qwen3_5Config, Qwen3_5ForCausalLM

    with tempfile.TemporaryDirectory() as cache:
        config = hf_hub_download(BASE, "config.json", revision=REVISION, token=False,
                                 endpoint="https://huggingface.co", local_dir=cache)
        base = Qwen3_5Config.from_json_file(config)
        base.text_config._name_or_path = BASE
        for variant in (["", "grpo"] if grpo else [""]):
            folder = Path(cache) / "adapter" / variant
            for name in ("adapter_config.json", "adapter_model.safetensors"):
                hf_hub_download(REPO, name, subfolder=variant or None, revision=revision, token=not public,
                                endpoint="https://huggingface.co", local_dir=Path(cache) / "adapter")
            cfg = PeftConfig.from_pretrained(str(folder))
            if (cfg.base_model_name_or_path, cfg.revision) != (BASE, REVISION):
                raise ValueError("Base model metadata mismatch")
            with torch.device("meta"):
                model = get_peft_model(Qwen3_5ForCausalLM(base.text_config), cfg)
            expected = get_peft_model_state_dict(model, save_embedding_layers=False)
            actual = load_file(str(folder / "adapter_model.safetensors"))
            if set(expected) != set(actual) or len(actual) != 60:
                raise ValueError("Checkpoint keys do not match the backbone")
            for name, tensor in actual.items():
                if tensor.shape != expected[name].shape or not torch.isfinite(tensor).all():
                    raise ValueError(f"Invalid tensor {name}")
            print(variant or "sft", len(actual), "tensors compatible with", BASE, REVISION)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", help="Exact Hub model repository commit")
    parser.add_argument("--grpo", action="store_true")
    parser.add_argument("--public", action="store_true")
    args = parser.parse_args()
    check_layout(args.revision, args.grpo, args.public)
