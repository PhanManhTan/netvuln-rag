# Run the evaluation

Follow the [setup steps](../README.md#run-the-project) up to the installation first, and run every command from the repository root.

There are five test sets. The first four check retrieval and version matching without a language model. The fifth compares the language model alone, RAG and RAG + SFT. Qdrant and API keys are not needed.

| Test set | What it checks | Size | Batches | Our result |
| --- | --- | ---: | ---: | --- |
| `extra` | Does the application read the product, version and device correctly? | 680 questions | 34 | 680/680 |
| `lookup` | Does a CVE ID return the right record and link? | 698 questions | 35 | 698/698 |
| `ranking` | Which search method puts the right document first? | 120 questions, 24 setups | 24 | 104/120 for the setup we use |
| `application` | Does version matching return the complete CVE list? | 282 questions | 15 | 254/282 |
| Generation | Does the model write the complete CVE list? | the same 282 questions | 36 per condition | 10, 245 and 254 of 282 |

**Prepare once:**

```bash
uv pip install "transformers==5.5.3" "kernels<0.13" "peft==0.19.1" accelerate pandas matplotlib
python scripts/fetch_data.py
RUN=artifacts/eval
```

**Run the first four test sets**, one at a time and in any order. Add `--device cpu` if you have no NVIDIA GPU. `extra` and `lookup` are practical on a CPU, while `ranking` is slow.

```bash
python -m evaluation.full_validation --suite extra       --batch-size 20 --output $RUN/full
python -m evaluation.full_validation --suite lookup      --batch-size 20 --output $RUN/full
python -m evaluation.full_validation --suite ranking     --batch-size 20 --output $RUN/full
python -m evaluation.full_validation --suite application --batch-size 20 --output $RUN/full
```

Each batch prints `Verified batch extra 20 / 680` and is saved in `$RUN/full/batches/`. A test set is finished when it prints `Verified suite`. A stopped test set starts again from its first batch.

**Run the generation test set**, one condition at a time. This needs an NVIDIA GPU with 16 GB of memory and the output of `application`.

```bash
python -m evaluation.bilingual_generation --application-output $RUN/full --stages llm --batch-size 8 --output $RUN/generation
python -m evaluation.bilingual_generation --application-output $RUN/full --stages rag --batch-size 8 --output $RUN/generation
```

On an RTX 4060 Ti, the model alone took about 2 hours and RAG took 33 minutes. If the GPU runs out of memory, use `--batch-size 4`.

**Train and test the SFT adapter.** The training set has 1,130 examples and excludes the test questions, their releases and 250 held-out CVEs.

```bash
hf download phanmanhtan/netvuln-nt539 --repo-type dataset --include "sft-v2/*" --local-dir artifacts/sft-data
torchrun --nproc-per-node 1 -m training.sft_qwen35 --data artifacts/sft-data/sft-v2 --output artifacts/sft/qwen35
python -m evaluation.bilingual_generation --application-output $RUN/full --stages rag_sft --adapter artifacts/sft/qwen35/epoch-1 --batch-size 8 --output $RUN/generation
```

Each epoch took about 80 minutes. We stopped after two of the three planned epochs. Both gave the same score on the 96 questions reserved for choosing a checkpoint, so we kept the earlier one, as decided in advance. These weights are not published yet. Without `--adapter`, `rag_sft` loads an older adapter from Hugging Face. The [training guide](../training/README.md) covers the settings.

**Train and test the GRPO adapter (optional).** It continues from the SFT adapter and took 137 minutes. It did not improve the score.

```bash
python -m training.grpo_qwen35 --data artifacts/sft-data/sft-v2 --adapter artifacts/sft/qwen35/epoch-1 --output artifacts/grpo/qwen35
python -m evaluation.bilingual_generation --application-output $RUN/full --stages rag_sft --adapter artifacts/grpo/qwen35/adapter --batch-size 8 --output $RUN/grpo
```

The second command names its condition `rag_sft` because it loads a local adapter. Its own output folder keeps it apart from the SFT replies.

**Compare the three conditions.** This scores the saved answers again in a few seconds, without a GPU.

```bash
python -m evaluation.bilingual_generation --application-output $RUN/full --stages llm rag rag_sft --score-only --batch-size 10 --output $RUN/generation
```

The `exact` column in the `Results` table should read 10, 245 and 254 of 282. The [evaluation guide](evaluation.md#run-each-test-set) lists the output files and explains how to read each score.

## Try the four models side by side

This terminal demo loads Qwen3.5-2B once and answers the same question with the model alone, RAG, RAG + SFT and RAG + SFT + GRPO. It needs the [index](../README.md#3-build-the-knowledge-base), both adapters trained above and an NVIDIA GPU with 11 GB of free memory.

```bash
python -m evaluation.model_demo --sft artifacts/sft/qwen35/epoch-1 --rl artifacts/grpo/qwen35/adapter
```

Type a question, or `/llm`, `/rag`, `/sft`, `/grpo` or `/all` to switch. Without the GRPO adapter, add `--mode sft`.

To run the automated tests, see [Run the tests](README.md#run-the-tests).

## Read or rerun the notebooks

The [notebooks](../evaluation/notebooks/README.md) include saved tables, charts and answers, so you can read them on GitHub. To rerun one, import it into Kaggle, enable Internet access and select **Run All**. Use a GPU for document ranking and the cited application, and a CPU for chunking and the RouterOS audit.
