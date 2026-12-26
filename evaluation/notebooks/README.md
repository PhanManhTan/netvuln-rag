# Evaluation notebooks

Open a notebook in GitHub to read the recorded input, output and charts. Follow the eight numbered notebooks below for the bilingual index. Each clones the source and reads pinned public data. Keep Internet enabled and inspect the output of each step before continuing. See [evaluation](../../docs/evaluation.md#bilingual-embedding-and-routeros-study) for the source revisions and metrics.

| Study | What to inspect | Kaggle runtime |
| --- | --- | --- |
| [01 · Chunking](embedding/embedding-chunks.ipynb) | Source text, token counts and reconstruction across nine profiles | CPU |
| [02 · Ranking](embedding/embedding-search.ipynb) | Dev budget selection, Test scores, language breakdown and a ranked example | GPU |
| [03 · RouterOS](embedding/routeros-review.ipynb) | Six versions before and after parsing conditional rules | CPU |
| [04 · Application](embedding/embedding-application.ipynb) | Three full indexes, shortlist recall, confirmed citations and an answer with pending conditions | GPU |
| [05 · Scope and lookup](embedding/full-validation.ipynb) | Version spelling and device state, expected and actual decisions, then 698 exact ID and URL checks | GPU |
| [06 · Retrieval](embedding/e5-retrieval.ipynb) | One OpenSSH release, the ID-by-ID difference between filtering and full matching, five K values, then 282 requests | GPU |
| [07 · Ranking](embedding/e5-ranking.ipynb) | One BIND question, top five documents before and after reranking, then 120 questions × 4 layouts × 6 methods | GPU |
| [08 · Generation](embedding/e5-generation.ipynb) | Qwen inputs, replies and scope stops under four conditions, scored against the same 282 questions | GPU |

**Inputs for reruns.** Notebooks 01 through 07 can each start from a clean checkout. For the before/after tables, attach the original full-validation output at `8738fa9` to notebooks 05 through 07. For notebook 08 attach the saved output of 06 or 04. Run each Qwen condition in order in the same session and finish with the combined scoring cell. See the [batch commands and scoring rules](../../docs/evaluation.md#full-validation-in-batches).

## Earlier experiments

| Notebook | Example input | What to inspect | Kaggle runtime |
| --- | --- | --- | --- |
| [Catalog](catalog-validation/catalog-validation.ipynb) | One question per source advisory across six products | The top result, expected rank, Hit@1 by product and effect of reranking | GPU |
| [Ranking](ranking-validation/ranking-validation.ipynb) | A BIND question about DNS-over-TLS | The expected passage and the top five results before and after reranking | CPU or GPU |
| [Retrieval](retrieval-validation/retrieval-validation.ipynb) | Which CVEs affect BIND 9.18.41? | The 13 expected IDs, the four found by the shortlist and the nine recovered by version matching | GPU |
| [Generation](generation-validation/generation-validation.ipynb) | An OpenSSH question with nine verified sources | The input, verdict, citations and missing IDs for four conditions, plus examples of scope decisions | GPU |
| [Classroom demo](demo/demo.ipynb) | A fresh NVD crawl | Raw records, normalization, chunks, vectors, retrieval and the prompt | See the setup cells |

## Rerun on Kaggle

1. Download the `.ipynb` from GitHub and import it into a fresh Kaggle session. Enable Internet access and select the accelerator in the table.
2. Choose **Run All**. Each validation notebook clones the source and prints the revision. Catalog downloads its own frozen records and questions from Hugging Face. The other three experiments restore the pinned public dataset with `python scripts/fetch_data.py`. A successful `Verified` line confirms that the snapshot passed its checksum check.
3. Read the tables in the notebook or download the files under `catalog-ranking/`, `ranking/`, `retrieval/` or `generation/` in the Kaggle output. Each run uses a new directory.

The optional `--depth 1` flag skips older Git history. Kaggle CLI users can create their own local `kernel-metadata.json`. The validation folders exclude account-specific settings from Git. A manual notebook import needs only the notebook file.

## How to compare the results

- **Catalog** uses [343 distinct English questions](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539/tree/main/catalog-v1) for 349 advisory records. Six questions each have two accepted sources. Qwen drafted the questions before indexing. Each search receives only the product and question. It retrieves up to 20 chunks and keeps each document's first occurrence after ranking. Hit@1 measures whether a source document is first. Macro Hit@1 gives each product the same weight. The notebook saves the correct label, returned chunk IDs and observed rank for each question.
- **Ranking** fixes 526 description chunks and scores all 52 questions. The answer key maps each required CVE and phrase to matching chunk IDs before search. Reranking can only change the order of the same 20 candidates per method.
- **Retrieval** uses `--compare-all` to score every configuration on 52 topic questions and 36 release questions. It uses 128 tokens and K=20 for the application comparison. It makes no automatic selection. Omit the flag for the separate configuration-selection experiment.
- **Generation** uses the full 2,518-chunk index with version matching. The unaided LLM receives no evidence. The three RAG conditions share the same decisions and sources. The SFT and GRPO adapters are loaded from Hugging Face. The notebook checks each displayed input against the recorded prompt hash and distinguishes a skipped generation from a model reply.

The retrieval sweep calls hybrid search separately at each K. The fusion pool changes with K. The ranking notebook always takes the first five of an existing 20-candidate list. Directly requesting five candidates in the sweep can therefore return a different order.

Catalog covers the six products in the December 21 UTC crawl. The other three validation notebooks share the December 11 snapshot of OpenSSH, BIND and nginx. A live crawl can have different records and counts. The synthetic document task and the reviewed passage task have different targets. Keep their results separate.

## Earlier experiments

| Evaluation | Notebook | Experiment links |
| --- | --- | --- |
| OpenSSH full pipeline | [OpenSSH](openssh/openssh_local_pipeline.ipynb) | [Kaggle v7](https://www.kaggle.com/code/tnphanmnh/netvuln-local-full-pipeline?scriptVersionId=382256615) |
| Chunk retrieval and reranking | [Retrieval suite](retrieval-suite/retrieval_suite.ipynb) | [Kaggle](https://www.kaggle.com/code/sukemcute/netvuln-retrieval-benchmark-suite) |
| Generation and training methods | [Generation suite](generation-suite/generation_suite.ipynb) | [Kaggle](https://www.kaggle.com/code/sukemcute/netvuln-generation-benchmark) |
| RL on training cases with varied rewards | [RL tuning](generation-rl-tuning/generation_rl_tuning.ipynb) | [Kaggle](https://www.kaggle.com/code/sukemcute/netvuln-generation-rl-tuning) |
| Shared device/CVE scope | [Shared CVE scope](scanner-scope/shared_cve_scope.ipynb) | [Kaggle](https://www.kaggle.com/code/sukemcute/netvuln-shared-cve-scope) |
| Small models without thinking | [Model revisions and decoding modes](llm-models/models.json) · [Notebook builder](llm-models/build_notebooks.py) | One private Kaggle notebook per model |
| QA100 v3 | [QA100](qa100/qa100_full_pipeline.ipynb) | [Kaggle](https://www.kaggle.com/code/tnphanmnh/netvuln-qa100-full-pipeline) |
| Version Gold checkpoint comparison | [Train and benchmark](version-gold/compare_checkpoints.ipynb) · [Benchmark saved checkpoints](version-gold/benchmark_checkpoints.ipynb) | [Reproduction guide](../../data/nt539/end_to_end/) |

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

See the [earlier training experiments](../../data/nt539/learning.md) for the saved reward analysis and training variants.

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
