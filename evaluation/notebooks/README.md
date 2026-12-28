# Evaluation notebooks

Open a notebook in GitHub to read the recorded input, output and charts. Follow the eight numbered notebooks below for the bilingual index. Each clones the source and reads pinned public data. Keep Internet enabled and inspect the output of each step before continuing. See [evaluation](../../docs/evaluation.md#bilingual-embedding-and-routeros-study) for the metrics.

| Study | What to inspect | Kaggle runtime |
| --- | --- | --- |
| [01 · Chunking](embedding/embedding-chunks.ipynb) | Source text, token counts and reconstruction across nine profiles | CPU |
| [02 · Ranking](embedding/embedding-search.ipynb) | Dev budget selection, Test scores, language breakdown and a ranked example | GPU |
| [03 · RouterOS](embedding/routeros-review.ipynb) | Six versions before and after parsing conditional rules | CPU |
| [04 · Application](embedding/embedding-application.ipynb) | Three full indexes, shortlist recall, confirmed citations and an answer with pending conditions | GPU |
| [05 · Scope and lookup](embedding/full-validation.ipynb) | Version spelling and device state, expected and actual decisions, then 698 exact ID and URL checks | GPU |
| [06 · Retrieval](embedding/e5-retrieval.ipynb) | One OpenSSH release, the ID-by-ID difference between filtering and full matching, five K values, then 282 requests | GPU |
| [07 · Ranking](embedding/e5-ranking.ipynb) | One BIND question, top five documents before and after reranking, then 120 questions × 4 layouts × 6 methods | GPU |
| [08 · Generation](embedding/e5-generation.ipynb) | Qwen inputs, replies and scope stops for the model alone, RAG, and RAG with SFT, scored on the same 282 questions | GPU |

**Inputs for reruns.** Notebooks 01 through 07 can each start from a clean checkout. For notebook 08 attach the saved output of 06 or 04. Run each Qwen condition in order in the same session and finish with the combined scoring cell. See the [batch commands and scoring rules](../../docs/evaluation.md#full-validation-in-batches).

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
2. Choose **Run All**. Each validation notebook clones the source. Catalog downloads its own frozen records and questions from Hugging Face. The other three experiments restore the pinned public dataset with `python scripts/fetch_data.py`. A successful `Verified` line confirms that the snapshot passed its checksum check.
3. Read the tables in the notebook or download the files under `catalog-ranking/`, `ranking/`, `retrieval/` or `generation/` in the Kaggle output. Each run uses a new directory.

The optional `--depth 1` flag skips older Git history. Kaggle CLI users can create their own local `kernel-metadata.json`. The validation folders exclude account-specific settings from Git. A manual notebook import needs only the notebook file.

## How to compare the results

- **Catalog** uses [343 distinct English questions](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539/tree/main/catalog-v1) for 349 advisory records. Six questions each have two accepted sources. Qwen drafted the questions before indexing. Each search receives only the product and question. It retrieves up to 20 chunks and keeps each document's first occurrence after ranking. Hit@1 measures whether a source document is first. Macro Hit@1 gives each product the same weight. The notebook saves the correct label, returned chunk IDs and observed rank for each question.
- **Ranking** fixes 526 description chunks and scores all 52 questions. The answer key maps each required CVE and phrase to matching chunk IDs before search. Reranking can only change the order of the same 20 candidates per method.
- **Retrieval** uses `--compare-all` to score every configuration on 52 topic questions and 36 release questions. It uses 128 tokens and K=20 for the application comparison. It makes no automatic selection. Omit the flag for the separate configuration-selection experiment.
- **Generation** uses the full 1,941-chunk index with version matching. The unaided LLM receives no evidence. The two RAG conditions share the same decisions and sources. The SFT adapter is loaded from your local training folder. The [results](../../docs/results.md#language-model-alone-rag-and-fine-tuning) also reports GRPO, which gave the same answers as SFT. The notebook checks each displayed input against the recorded prompt hash and distinguishes a skipped generation from a model reply.

The retrieval sweep calls hybrid search separately at each K. The fusion pool changes with K. The ranking notebook always takes the first five of an existing 20-candidate list. Directly requesting five candidates in the sweep can therefore return a different order.

Catalog covers the six products in the December 21 UTC crawl. The other three validation notebooks share the December 11 snapshot of OpenSSH, BIND and nginx. A live crawl can have different records and counts. The synthetic document task and the reviewed passage task have different targets. Keep their results separate.

## The scanner baseline

The Greenbone/OpenVAS baseline in proposal section 4 reports precision, recall and F1 for each assessed device and CVE pair. Use an existing completed, unfiltered XML export from the experimental network. Prepare a JSON gold file with `asset_by_ip` mapping scan IPs to stable collector asset IDs, `snapshot_at`, `feed_version`, and lists `assessed` and `affected`. Each list entry has `host` and `cve`. Include only independently resolved applicability pairs in `assessed`. Record affected pairs in both lists. The scanner import can also score LLM or RAG findings against the same gold. The optional findings JSON maps each system or checkpoint name to its asserted affected pairs in the same `host` and `cve` format.

```powershell
python -m evaluation.benchmarks.greenbone_report `
    --report path/to/greenbone.xml `
    --gold path/to/audited-gold.json `
    --llm-findings path/to/affected-by-system.json
```

The Kaggle pilot uses simulated assets and leaves scanner metrics empty until an actual report and its audited targets are supplied. Run the XML comparison locally when it contains real IP addresses or infrastructure details.
