"""Package the NT539 LoRA weights, optionally publish and verify a Hub commit."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import tempfile

from load_adapter import BASE, REPO, REVISION

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
WORK = ROOT / "artifacts/nt539-public"
SFT = "d4feec02c36343890850ed47c3e80f02b8f202f3ed4f17f0dab3b1804e040561"
HUB = "https://huggingface.co"


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def check(condition, message):
    if not condition:
        raise ValueError(message)


def package_weights(src, dst, expected):
    import torch
    from safetensors.torch import load_file

    weights = src / "adapter_model.safetensors"
    check(digest(weights) == expected, "Checkpoint checksum mismatch")
    cfg = json.loads((src / "adapter_config.json").read_bytes())
    check(cfg["r"] == 8 and cfg["lora_alpha"] == 16 and cfg["peft_type"] == "LORA"
          and cfg["task_type"] == "CAUSAL_LM" and cfg["inference_mode"]
          and set(cfg["target_modules"]) == {"in_proj_qkv", "q_proj", "v_proj"}, "Unexpected adapter")
    tensors = load_file(str(weights))
    check(len(tensors) == 60 and sum(x.numel() for x in tensors.values()) == 1597440, "Unexpected shapes")
    for name, value in tensors.items():
        check(value.ndim == 2 and torch.isfinite(value).all().item(), "Invalid weights")
        side = name.split(".")[-2]
        check(side in {"lora_A", "lora_B"} and name.split(".")[-3] in cfg["target_modules"], "Invalid key")
        other = "lora_B" if side == "lora_A" else "lora_A"
        check(name.replace(side, other) in tensors and value.shape[int(side == "lora_B")] == 8, "Invalid pair")
    cfg.update(base_model_name_or_path=BASE, revision=REVISION)
    dst.mkdir(parents=True, exist_ok=True)
    (dst / "adapter_config.json").write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    shutil.copyfile(weights, dst / weights.name)


def package(path, sft, grpo):
    package_weights(sft, path, SFT)
    shutil.copyfile(HERE / "load_adapter.py", path / "load_adapter.py")
    card = (HERE / "model_card.md").read_text(encoding="utf-8")
    if grpo:
        from verify import verify
        results = verify()
        run = results["run"]
        if run["updates"]:
            check(run["adapters"]["grpo"] != SFT, "GRPO weights did not change")
            package_weights(grpo, path / "grpo", run["adapters"]["grpo"])
            card += f"\nThe experimental `grpo/` adapter includes {run['updates']} updates. Load it with " \
                    + "`load_adapter('grpo')`. Both variants start directly from the same pinned base.\n"
        card += "\n" + (HERE / "results/table.md").read_text(encoding="utf-8")
    (path / "README.md").write_text(card, encoding="utf-8")
    files = {p.relative_to(path).as_posix(): digest(p) for p in sorted(path.rglob("*")) if p.is_file()}
    (path / "sha256.json").write_text(json.dumps(files, indent=2) + "\n", encoding="utf-8")
    files["sha256.json"] = digest(path / "sha256.json")
    return files


def upload(path, files, parent, public):
    from huggingface_hub import HfApi, hf_hub_download

    api = HfApi(endpoint=HUB, token=True)
    check(api.whoami()["name"] == REPO.split("/")[0], "Unexpected Hub account")
    if not parent:
        check(not public, "Create a private repository before approving public updates")
        api.create_repo(repo_id=REPO, repo_type="model", private=True, exist_ok=False)
    info = api.model_info(REPO)
    check(info.private == (not public) and info.id == REPO, "Unexpected repository visibility or name")
    if parent:
        check(parent == info.sha, "Unexpected parent revision")
    else:
        check(all(f.rfilename == ".gitattributes" for f in info.siblings), "Repository is not empty")
    commit = api.upload_folder(repo_id=REPO, folder_path=path, repo_type="model",
                               allow_patterns=list(files), parent_commit=info.sha,
                               commit_message="Add Qwen3.5 NT539 adapters and usage notes")
    print("Uploaded", REPO, commit.oid, flush=True)
    verify_remote(api, hf_hub_download, files, commit.oid, public)


def verify_remote(api, download, files, revision, public):
    info = api.model_info(REPO, revision=revision, token=False if public else True)
    check(info.private == (not public) and info.sha == revision, "Unexpected remote state")
    check({f.rfilename for f in info.siblings} - {".gitattributes"} == set(files), "Unexpected file list")
    with tempfile.TemporaryDirectory(dir=WORK) as cache:
        for name, expected in files.items():
            remote = download(repo_id=REPO, filename=name, revision=revision, token=not public, endpoint=HUB,
                              local_dir=cache, force_download=True)
            check(digest(Path(remote)) == expected, f"Download mismatch for {name}")
    print("Verified", len(files), "files at", revision, "private", info.private)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sft", type=Path, default=WORK / "q35-output-v3/q35/r8/r8")
    parser.add_argument("--grpo", type=Path, help="Kaggle GRPO folder after the offline audit")
    parser.add_argument("--parent", help="Exact previous Hub commit when updating the release")
    parser.add_argument("--public", action="store_true", help="Allow a pre-approved public repository and verify anonymously")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--upload", action="store_true")
    mode.add_argument("--check-remote", metavar="COMMIT")
    args = parser.parse_args()
    WORK.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=WORK) as folder:
        path = Path(folder)
        files = package(path, args.sft, args.grpo)
        print("Validated", sorted(files), flush=True)
        if args.upload or args.check_remote:
            try:
                if args.upload:
                    upload(path, files, args.parent, args.public)
                else:
                    from huggingface_hub import HfApi, hf_hub_download
                    verify_remote(HfApi(endpoint=HUB, token=True), hf_hub_download, files, args.check_remote, args.public)
            except ValueError as exc:
                if str(exc) in {"Unexpected repository visibility or name", "Unexpected parent revision"}:
                    raise SystemExit(str(exc)) from None
                raise SystemExit("Hub input or integrity check failed") from None
            except Exception as exc:
                code = getattr(getattr(exc, "response", None), "status_code", None)
                raise SystemExit(f"Hub operation failed ({type(exc).__name__}, HTTP {code})") from None


if __name__ == "__main__":
    main()
