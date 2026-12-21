# Training

Run `python scripts/fetch_data.py` from the project root once to restore the [pinned dataset](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539). Paths to data files below refer to the restored checkout.

For the Qwen3.5 experiment, start with [continue_grpo](../data/nt539/end_to_end/qwen35/adapt.py). It takes two examples per scenario family, samples four replies, grades them with [score](p0_reward.py), and updates only trainable adapter weights when the rewards differ and all replies finish. [grpo_train.py](grpo_train.py) is the separate TRL command-line trainer.

The serving router asks for one `IntentDecision.action`. The archived routing SFT dataset targets the larger `QueryTarget` object. Use `python -m evaluation.scope_model_comparison --intent-only --out artifacts/intent.json` to measure instruction-only and few-shot classification first. For a new intent adapter, map training labels with `intent_label`, use the serving inventory format, keep test rows held out, and evaluate it with the same command plus `--fine-tuned-model`.

| Task | Input | Target |
| --- | --- | --- |
| Route a question | User question and full Collector snapshot | Intent, scope, selected targets, product, version, CVE, and filters |
| Generate a cited answer | User question and retrieved advisory evidence | Verdict, explanation, and source labels |

Use [the routing dataset guide](../data/sft/query-routing-en/README.md) to export the parser CSV to SFT messages. For generation training, [`build_version_sft.py`](build_version_sft.py) builds software-version questions and evidence blocks with version decisions from the matcher.

Activate the project's Python environment before running these commands. The [Version Gold notebooks](../evaluation/notebooks/README.md) show how to compile the frozen NVD snapshot, build the training data, train the two adapters, and benchmark saved checkpoints.

Install the same package versions as the Kaggle notebook with `uv pip install -r requirements.txt . transformers==4.57.6 trl==0.23.1 peft==0.17.1 bitsandbytes==0.49.2`.

## T4 memory limits

Kaggle assigned a Tesla T4 even though the run requested an L4. SFT ran out of VRAM in attention at the start of training with a 6,400-token training limit. The notebook then reported missing adapter and result files because the training command had failed. Check the actual GPU with `nvidia-smi` before choosing a profile.

The T4 retry kept all 1,200 train and 120 validation rows. Rebuilding evidence with `--max-chars 5000` gave a longest training sequence of 2,906 tokens using the pinned Qwen tokenizer. An SFT limit of 3,072 covered the prompt and completion of every row. GRPO used a 2,816-token prompt limit and 768-token completion limit. The benchmark kept its 12,000-character evidence budget and 1,024-token output budget across both models.

## Choose settings for the machine

| Where | What to change | T4 retry | Larger single NVIDIA GPU |
| --- | --- | --- | --- |
| Data builder | `--max-chars` | `5000` | Increase if the task needs more evidence. Measure prompt and full sequence lengths again. |
| SFT | `--max-length` | `3072` | Use a limit that fits the longest prompt plus answer. |
| SFT | `--batch-size` and `--gradient-accumulation` | `1` and `16` | Try `2` and `8` for the same 16 rows per optimizer step. |
| GRPO | `--batch-size`, `--gradient-accumulation`, `--generations` | `1`, `4`, `4` | Try `2`, `2`, `4` to keep four completions per group on one GPU. |
| GRPO | `--max-prompt-length` and `--max-completion` | `2816` and `768` | Increase if the prompt or generated answer is being clipped. Recheck VRAM. |
| SFT, GRPO, checkpoint benchmark | `--precision` | `fp16` | Try `bf16` on a GPU with native CUDA BF16 support. |
| Checkpoint benchmark | `--quantization` | `nf4` | Try `none` for 16-bit weights if they and the KV cache fit. Measure latency with the same setting for every stage. |
| Checkpoint benchmark | `--embedding-device` | `cpu` | Try `cuda` if VRAM can hold the embedding model alongside the LLM. |

`--precision` takes precedence over `NETVULN_GPU_PRECISION`. Both training scripts and the checkpoint benchmark fall back to `fp16`. Set common variables in the terminal or notebook before starting a command. Use `CUDA_VISIBLE_DEVICES` to select a GPU. The profiles above are for one GPU. [PyTorch BF16 support](https://docs.pytorch.org/docs/2.15/generated/torch.cuda.is_bf16_supported.html) · [Hugging Face quantization settings](https://huggingface.co/docs/transformers/v4.57.0/main_classes/quantization#transformers.BitsAndBytesConfig)

For allocator fragmentation, the T4 notebook sets `PYTORCH_CUDA_ALLOC_CONF=expandable_segments:True` before loading PyTorch. Lower the sequence length or microbatch when allocations themselves fill the GPU. [PyTorch CUDA memory management](https://docs.pytorch.org/docs/stable/notes/cuda.html#cuda-memory-management)

## Example for a larger GPU

Build the data first using the notebook's frozen inputs and point `--data` at its output directory. These PowerShell commands assume the builder wrote `artifacts/training/t4-data`. They keep the T4 sequence budgets so you can measure the effect of the hardware settings first.

```powershell
$env:NETVULN_GPU_PRECISION = "bf16"
python training/sft_qlora.py `
    --data artifacts/training/t4-data `
    --output artifacts/training/sft `
    --model Qwen/Qwen3-4B-Instruct-2507 `
    --epochs 1 `
    --batch-size 2 `
    --gradient-accumulation 8 `
    --max-length 3072
python training/grpo_train.py `
    --data artifacts/training/t4-data `
    --adapter artifacts/training/sft `
    --output artifacts/training/rl `
    --model Qwen/Qwen3-4B-Instruct-2507 `
    --batch-size 2 `
    --gradient-accumulation 2 `
    --generations 4 `
    --temperature 1.0 `
    --max-prompt-length 2816 `
    --max-completion 768 `
    --max-steps 4
```

Check `training_signal.json` after the short GRPO run. `steps_with_varied_rewards` and `steps_with_nonzero_gradient` show whether there was a learning signal. When comparing checkpoints, keep the question IDs, hardware, embedding device, precision, quantization and token budgets fixed. The separate benchmark notebook saves its runtime settings in `result.json`.
