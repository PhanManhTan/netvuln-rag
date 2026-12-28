# Training

[sft_qwen35.py](sft_qwen35.py) trains the model that the application evaluation uses. It needs `transformers==5.5.3`, `kernels<0.13` and `peft==0.19.1`. The data is the [sft-v2](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539/tree/main/sft-v2) folder, built by [build_generation_sft.py](build_generation_sft.py).

```bash
export PYTHONPATH=src:.
torchrun --nproc-per-node 2 -m training.sft_qwen35 --data <sft-v2 folder> --output artifacts/sft/qwen35
```

Use `--nproc-per-node 1` on one GPU. Each epoch saves an adapter for `load_adapter(repo="artifacts/sft/qwen35/epoch-1")`.

To score the trained adapter, follow [Run the evaluation](../docs/run-evaluation.md). [p0_reward.py](p0_reward.py) scores a reply for GRPO training in [grpo_qwen35.py](grpo_qwen35.py).
