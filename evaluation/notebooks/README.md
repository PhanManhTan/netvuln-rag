# Evaluation notebooks

| Evaluation | Notebook | Experiment links |
| --- | --- | --- |
| **Start here** | [Which search method finds the right evidence?](ranking-validation/ranking-validation.ipynb) | 526 fixed chunks, a reviewed answer key and four rankers |
| Chunking, hybrid retrieval and version matching | [Retrieval validation](retrieval-validation/retrieval-validation.ipynb) | 8 index variants and 7 cutoffs |
| End-to-end Qwen3.5-2B | [Generation validation](generation-validation/generation-validation.ipynb) | LLM only, RAG, SFT and GRPO on 39 questions |
| Classroom walkthrough | [From NVD to a cited answer](demo/demo.ipynb) | [Four Qwen3.5-2B conditions](../../data/nt539/end_to_end/qwen35/results/table.md) |
| OpenSSH full pipeline | [OpenSSH](openssh/openssh_local_pipeline.ipynb) | [Kaggle v7](https://www.kaggle.com/code/tnphanmnh/netvuln-local-full-pipeline?scriptVersionId=382256615) |
| Chunk retrieval and reranking | [Retrieval suite](retrieval-suite/retrieval_suite.ipynb) | [Kaggle](https://www.kaggle.com/code/sukemcute/netvuln-retrieval-benchmark-suite) |
| Generation and training methods | [Generation suite](generation-suite/generation_suite.ipynb) | [Kaggle](https://www.kaggle.com/code/sukemcute/netvuln-generation-benchmark) |
| RL on training cases with varied rewards | [RL tuning](generation-rl-tuning/generation_rl_tuning.ipynb) | [Kaggle](https://www.kaggle.com/code/sukemcute/netvuln-generation-rl-tuning) |
| Shared device/CVE scope | [Shared CVE scope](scanner-scope/shared_cve_scope.ipynb) | [Kaggle](https://www.kaggle.com/code/sukemcute/netvuln-shared-cve-scope) |
| Small models without thinking | [Model revisions and decoding modes](llm-models/models.json) · [Notebook builder](llm-models/build_notebooks.py) | One private Kaggle notebook per model |
| QA100 v3 | [QA100](qa100/qa100_full_pipeline.ipynb) | [Kaggle](https://www.kaggle.com/code/tnphanmnh/netvuln-qa100-full-pipeline) |
| Version Gold checkpoint comparison | [Train and benchmark](version-gold/compare_checkpoints.ipynb) · [Benchmark saved checkpoints](version-gold/benchmark_checkpoints.ipynb) | [Reproduction guide](../../data/nt539/end_to_end/) |

## Reading and reproducing the saved results

Open the first three notebooks directly on GitHub. They include the tables, original Kaggle plots and selected console output. The Kaggle source download omits cell outputs, so the table cells were run locally using the downloaded result files. Full logs, checkpoints and per-question files stay outside Git. Keep them in the ignored `output/<run>/` folder beside each notebook.

To rerun, start a fresh Kaggle session with Internet access. The generation and retrieval sweeps use a GPU. The optional `--depth 1` flag skips older Git history. Run `python scripts/fetch_data.py` once per fresh checkout to restore the pinned public dataset from Hugging Face. A successful `Verified` line confirms the snapshot passed its checksum check. Anonymous downloads work for this public snapshot.

| Notebook | Start with this input | Inspect this output |
| --- | --- | --- |
| Ranking | One BIND description and a DNS-over-TLS question | Two chunks from one CVE, the required passage, four top-five rankings and three remaining misses |
| Retrieval | A BIND 9.18.41 question and 13 reviewed CVEs | One row per expected CVE showing which of three methods returned it |
| Generation | An OpenSSH question with nine verified sources | Four replies, source-by-source coverage, a paraphrase and an inventory gate decision |

The generation notebook verifies the exact reconstructed prompt against each stored digest. Across 156 decisions, 120 invoked the generator and 36 stopped at the scope check. The example prints the user message and generated verdict and answer. Raw JSON remains in the per-condition files.

Use the ranking notebook for a direct comparison. Its hybrid and reranked rows use one candidate list of 20 per question and score its first five entries. The retrieval sweep calls hybrid search separately at each K. The fusion pool changes with K, so asking for five hits directly can produce a different ranking from taking the first five of 20.

## Earlier experiments

The retrieval suite crawls public NVD data and saves generated English and Vietnamese queries with chunk labels before embedding. One run compares BM25, two dense encoders, RRF, cross-encoder reranking, and routing by CVE and evidence section. Open `retrieval-benchmark/report.html` in the Kaggle output for the charts, or use `summary.csv` and `rerank-delta.csv` for the underlying numbers.

The chunking comparison in the same notebook keeps version evidence intact and compares full descriptions, sentence packing, and overlapping token windows. The split variants count the repeated CVE header against the 128-token limit. Recall counts each original evidence item once, including when multiple child chunks match it. The comparison exports `retrieval-benchmark/chunking/report.html` and the corresponding metrics and ranked chunks.

The embedding comparison adds multilingual E5-base and BGE-M3 dense embeddings. It scores all four encoders on the same full-section and overlapping-window chunks using dense retrieval, RRF, and a shared cross-encoder. Open `retrieval-benchmark/embedding-models/report.html` for the quality, latency, and English/Vietnamese topic charts. The manifest records the exact model revisions.

The expanded retrieval comparison scores English and Vietnamese paraphrases, including questions that identify a host through a synthetic collector snapshot. It compares BM25, three encoders, query rewrites, and two rerankers on the same corpus. The selected configuration is picked on development cases and checked on a separate group of advisory cases. The output is `retrieval-benchmark/extended-retrieval/report.html`.

Enable `RUN_SCOPE_BENCHMARKS` to also run the earlier routing and context comparison, which exports `retrieval-benchmark/network-scope/report.html`. The structured fleet evaluator and response checks in the notebook are benchmark prototypes. Enable `RUN_PREVIOUS_BENCHMARKS` to also rerun the earlier embedding and chunking comparisons.

The Version Gold notebook rebuilds training rows from the frozen product KB. It excludes the benchmark version branches, trains small SFT and GRPO adapters, and compares them with Qwen3-4B base in `hybrid_cpe` on the same 18 questions. The final cell displays the comparison and writes `version-gold-results/result.json`. The pilot measures the first training runs. Increase the training budget for a follow-up comparison.

For a benchmark-only run, attach a completed training notebook's output with `version-gold-adapters/sft/` and `version-gold-adapters/rl/`. The notebook defaults to the source-label response format at 1,024 output tokens for base, SFT, and GRPO. Set `COMPACT_VERSION_LIST = False` to use the full response and `MAX_NEW_TOKENS = 2048` to test a higher token limit. Each configuration writes `version-gold-benchmark/<format>-<max-new-tokens>/result.json` and one results directory per stage.

See [GPU settings for training and benchmarking](../../training/README.md) for the T4 memory fix, CLI arguments, and a larger-GPU example.

The comparison counts missing CVE predictions as zero in end-to-end macro F1 and recall. It also reports answer errors and generations that hit the token limit. The GRPO signal records how many training steps saw varied rewards and finite nonzero gradients.

## Generation and the scanner baseline

The generation pilot holds the questions, synthetic inventory and evidence fixed across the base model, LoRA and QLoRA at epochs 1, 2 and 4, and GRPO and RLOO with four and eight samples per prompt. LoRA and QLoRA use the same adapter rank and data order. LoRA includes a second learning rate. All RL runs start from the same SFT checkpoint chosen on development. The test split holds out CVE IDs used for answer labels. Reported accuracy checks the device, verdict, CVE and supporting source together. The evidence-conditioned metric also credits abstention when retrieved sources miss a gold claim. The notebook saves an HTML report, per-question predictions, checkpoint hashes and training diagnostics under `generation-benchmark/`.

The RL tuning notebook attaches the completed generation run, verifies the frozen input and SFT adapter hashes, and keeps its development and test prompts. It ranks groups from the training split by reward spread after adding and reordering distractors and raising the sampling temperature. It then compares GRPO and RLOO from the same SFT adapter, with the same group size and reward function. Its report and mining log are saved under `rl-tuning/`.

The Greenbone/OpenVAS baseline in proposal section 4 reports precision, recall and F1 for each assessed device and CVE pair. Use an existing completed, unfiltered XML export from the experimental network. Prepare a JSON gold file with `asset_by_ip` mapping scan IPs to stable collector asset IDs, `snapshot_at`, `feed_version`, and lists `assessed` and `affected`. Each list entry has `host` and `cve`. Include only independently resolved applicability pairs in `assessed`. Record affected pairs in both lists. The scanner import can also score LLM or RAG findings against the same gold. The optional findings JSON maps each system or checkpoint name to its asserted affected pairs in the same `host` and `cve` format.

```powershell
python -m evaluation.benchmarks.greenbone_report `
    --report path/to/greenbone.xml `
    --gold path/to/audited-gold.json `
    --llm-findings path/to/affected-by-system.json
```

The Kaggle pilot uses simulated assets and leaves scanner metrics empty until an actual report and its audited targets are supplied. Run the XML comparison locally when it contains real IP addresses or infrastructure details.

The [shared-scope runner](../benchmarks/scanner_scope.py) builds short Vietnamese CVE questions from reviewed applicability cases. Run it with `--frozen-cases` to create a frozen cohort, then use `--cohort` with `--mode inventory_only` or `--mode rag_frozen_evidence`. All modes use the same reviewed device/CVE pairs per question. The scanner findings are restricted to the requested devices and CVE before scoring. Unknown gold pairs are excluded from Precision, Recall, F1 and exact affected-set coverage.

For a lab comparison, the cohort needs the observed `inventory`, `snapshot_at`, `inventory_origin` set to `lab`, and the independently `reviewed` device/CVE pairs. Use `--scanner-xml` and `--scanner-gold` together. The scanner gold must contain the same `snapshot_at`, `assessed` and `affected` pairs and an `inventory_sha256` hash of the cohort inventory serialized as sorted-key UTF-8 JSON. The runner verifies these values and the device mapping before scoring the XML.

The small-model benchmark attaches the frozen shared-scope output and verifies its cohort hash. Every job loads one public checkpoint at a pinned revision and uses the same 47 Vietnamese questions, evidence, FP16 precision, greedy decoding and 512-token response limit. Its result records scores by question type, JSON validity, emitted thinking markers, GPU memory and the model configuration. Run `python evaluation/notebooks/llm-models/build_notebooks.py` to write the individual launch directories under `artifacts/kaggle/small-llm-launch/`.
