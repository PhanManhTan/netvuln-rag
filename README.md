# NetVuln RAG

[Public dataset](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539) | [Qwen3.5-2B adapters](https://huggingface.co/phanmanhtan/netvuln-nt539-qwen35-2b-lora) | [Saved validation results](#validation-notebooks-with-saved-results) | [Archived experiments](data/nt539/end_to_end/qwen35/)

Ask “Which published vulnerabilities affect OpenSSH 9.7p1?” or supply a registered device. A product name alone is outside the supported list scope. Each confirmed match has a source. A missing match leaves applicability unresolved.

NetVuln RAG answers questions about published CVEs for network software and devices. It uses NVD and vendor advisories, checks observed versions from the Collector when a question names a device, and returns supporting sources through a CLI or HTTP API.

```mermaid
flowchart LR
    Advisories["Published advisories"] --> Corpus["CVE records and vector index"]
    Corpus --> RAG["Retrieval and answer generation"]
    Inventory["Collector inventory"] --> RAG
    RAG --> Answer["Cited answer"]
```

## Run the classroom demo

Open the [demo notebook](evaluation/notebooks/demo/demo.ipynb) in a fresh Kaggle or Jupyter session with Internet access. It clones the source and uses the existing CLI to crawl NVD, process records, chunk and embed them. The [demo files](src/data_pipeline/README.md#follow-the-demo-files) start in `artifacts/demo/raw/`. Compare raw entries, normalized records and chunks by product, then follow one BIND advisory through the version rules and embedding plot. Check the Qdrant count, compare ranks before and after reranking, and locate the citation in the prompt. A separate chart compares four saved Qwen3.5-2B runs on 39 questions.

One [product catalog](src/config/products.json) drives the crawler, parser, API and demo. `--productlist` selects all six products. OpenSSH, OpenVPN Community and FortiOS use 5, 5 and 6 configured releases. BIND, nginx and RouterOS use product-wide queries. The notebook shows each crawl scope separately from the example release checked with `VersionMatcher`. Inventory supplies observed versions for device questions and does not expand the crawl.

The default version-list path uses `hybrid_structured`, `TOP_K=20` and `RAG_RERANKER=cross_encoder`. The LLM router is optional. An offline replay of the earlier 274-record demo loaded 2,425 vectors into local Qdrant. For BIND 9.18.19, reranking moved 15 of 17 results and preserved all 17 CVE and source pairs. This checks evidence preservation on one query. The [configuration guide](src/config/README.md#try-a-setting-for-one-run) shows how to compare settings without editing `.env`.

To crawl and process a [product catalog or a single release](src/data_pipeline/README.md#choose-a-product-or-a-release) after installation, run either example.

```bash
python -m data_pipeline.prepare --productlist src/config/products.json --skip-index --data-dir artifacts/catalog
python -m data_pipeline.prepare --product openssh 9.7p1 --skip-index --data-dir artifacts/release
```

## Quick setup

Install [uv](https://docs.astral.sh/uv/getting-started/installation/) and run these commands from the repository root.

```bash
uv venv --python 3.12
```

Activate with `source .venv/bin/activate` on Linux or macOS, or `.\.venv\Scripts\Activate.ps1` in PowerShell.

```bash
uv pip install -r requirements.txt -e .
python scripts/fetch_data.py
python data/nt539/end_to_end/qwen35/verify.py
python -m evaluation.retrieval_walkthrough
```

Run the data installer once after checkout. It restores the pinned [Hugging Face snapshot](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539) and refuses to overwrite changed files. See [dataset paths and offline setup](data/README.md). The verifier needs neither a GPU nor an API key.

The walkthrough uses a saved crawl and in-memory Qdrant. To run the API, copy `.env.example` to `.env` and [configure Qdrant and an LLM](src/config/README.md#set-up-the-environment).

```bash
python -m data_pipeline.prepare --product openssh
python -m api.main
```

Open `http://127.0.0.1:8000/docs` and try `POST /ask`.

## Read the code

Start with one version question and follow these entry points in order.

| Step | Code | What to look for |
| --- | --- | --- |
| 1. Ask | [RAG.ask](src/rag/generation/pipeline.py) | Load inventory when needed, route the question and choose a lookup |
| 2. Check scope | [resolve_scope](src/rag/generation/scope.py) | Resolve the target, reject missing releases and clarify ambiguous devices |
| 3. Retrieve | [Retriever.search_parsed](src/rag/retrieval/retriever.py) | Select exact CVE lookup, version matching or BM25 and dense ranking |
| 4. Cite | [build_structured_version_answer](src/rag/generation/structured_version_answer.py) and [ground_answer](src/rag/generation/answers.py) | Trace confirmed matches and validate model citations |
| 5. Audit | [Qwen3.5 verifier](data/nt539/end_to_end/qwen35/verify.py) | Compare unordered CVE sets, citations, abstentions and reward |
| 6. Train | [GRPO continuation](data/nt539/end_to_end/qwen35/adapt.py) and [reward function](training/p0_reward.py) | Follow sampling, scoring and one adapter update |

For the ingestion path, read [crawl](src/data_pipeline/crawl.py), [process](src/data_pipeline/process.py), [chunker](src/data_pipeline/chunker.py) and [index](src/data_pipeline/index.py). The main experiment uses the NT539 snapshot. The legacy snapshot has different products and chunking.

## Guides by folder

| Folder | What it covers |
| --- | --- |
| [`src/config/`](src/config/README.md) | LLM providers, Qdrant, and the product catalog |
| [`src/data_pipeline/`](src/data_pipeline/README.md) | Follow an NVD record through normalization, chunking, and embedding |
| [`src/rag/`](src/rag/README.md) | See how questions are routed and what retrieval returns |
| [`src/api/`](src/api/README.md) and [`collector/`](collector/README.md) | Run the API and supply device inventory |
| [`data/`](data/README.md) | Find raw data, processed snapshots, and reviewed datasets |
| [`evaluation/`](evaluation/README.md) and [`training/`](training/README.md) | Run benchmarks and train checkpoints |
| [`infra/aws/`](infra/aws/README.md) | Set up the lab |

[Local walkthrough](evaluation/experiment_tools/README.md#trace-one-cve) · [Project notes](docs/README.md)

## Validation notebooks with saved results

Read the tables and charts on GitHub without a GPU or a dataset download. The three experiments use the same 322 NVD records for OpenSSH, BIND and nginx from December 11, 2026.

### Which search method found the right passage?

The [ranking notebook](evaluation/notebooks/ranking-validation/ranking-validation.ipynb) builds an answer key before searching 526 description chunks. A hit needs the expected CVE and the required phrase in the same chunk. All four methods see the question and the known product. The cross-encoder reorders the same 20 hybrid candidates.

| Split | Method | Hit@1 | Hit@5 | Recall@5 | MRR@5 |
| --- | --- | ---: | ---: | ---: | ---: |
| Dev | BM25 | 0.556 | 0.889 | **0.861** | 0.694 |
| Dev | Dense | 0.611 | 0.667 | 0.611 | 0.622 |
| Dev | Hybrid | 0.611 | 0.833 | 0.806 | 0.696 |
| Dev | Hybrid + rerank | 0.556 | 0.833 | 0.833 | 0.676 |
| Test | BM25 | 0.529 | 0.853 | 0.853 | 0.654 |
| Test | Dense | 0.324 | 0.588 | 0.588 | 0.411 |
| Test | Hybrid | 0.412 | 0.824 | 0.824 | 0.577 |
| Test | Hybrid + rerank | **0.735** | **0.912** | **0.912** | **0.816** |

BM25 led on 18 development questions. The correct passage ranked first on 25 of 34 test questions with reranking and on 14 with hybrid search alone. It improved Recall@5 on three questions and reduced it on none. The 34 questions cover 17 previously examined topics, each phrased twice. All three remaining misses used device aliases.

### How much does version matching add?

The [chunking and retrieval notebook](evaluation/notebooks/retrieval-validation/retrieval-validation.ipynb) checks eight index variants and seven cutoffs. At 128 tokens, MiniLM fits all 526 description chunks or 2,518 chunks including version rules. For BIND 9.18.41, hybrid search found 4 of 13 required CVEs at K=20. Filtering that shortlist removed 16 incorrect IDs. Checking all eligible records recovered all 13. On the expanded release questions the full matcher recovered 338/338 required occurrences at K=20.

### How much evidence did Qwen3.5-2B preserve?

The [generation notebook](evaluation/notebooks/generation-validation/generation-validation.ipynb) rebuilds the full index with K=20 and cross-encoder reranking. The backend supplied all 587 required CVE and source pairs. The three RAG conditions share 12 scope decisions and generate answers for the same 27 lists.

| Condition | Exact answers | CVE recall | Citation precision | Citation coverage | IDs absent from catalog |
| --- | ---: | ---: | ---: | ---: | ---: |
| LLM only | 4/39 | 0.00% | N/A | 0.00% | N/A |
| RAG | 31/39 | 87.73% | **96.23%** | **96.42%** | 4/592 |
| RAG + SFT | **33/39** | **88.42%** | 87.68% | 90.97% | 11/610 |
| RAG + SFT + GRPO | **33/39** | **88.42%** | 87.68% | 90.97% | 11/610 |

SFT gained two exact answers while citation precision fell. GRPO tied SFT on these measures. The baseline produced no CVE IDs or citations. Catalog absence is measured against 450,599 IDs in a dated snapshot. The archived experiment below used a different ranking configuration, so the score change alone cannot isolate the effect of reranking.

For a concrete example, open section 2 of the generation notebook. One OpenSSH question produces 0/9, 8/9, 9/9 and 9/9 required IDs across the four conditions. Rephrasing the same question produces 0/9, 7/9, 7/9 and 7/9. The notebook shows the actual prompt evidence, model replies and missing source for each condition.

**Scope accuracy was 39/39** for the router and application checks together. The table in section 2 scores one decision per question, before grading any generated text. The system routed all 27 answerable questions to the generator. Six questions were outside scope and six lacked evidence of a running version. These 12 decisions skipped 36 calls across the three RAG conditions. Each skipped call returned a predefined response.

## Archived NT539 experiments

[Shared Qwen3.5-2B evaluation](data/nt539/end_to_end/qwen35/) used one base for routing and generation. On 27 answerable lists, RAG recovered 569/587 CVE occurrences. SFT and GRPO each recovered 575/587 with 25 complete lists, 575 correct citations and 37/39 exact answers including controls. Seven GRPO updates left greedy answers unchanged. Both incomplete lists involved BIND. The 27 list questions cover nine distinct reference sets. The other 12 questions test scope handling. This archived run used the original three-product snapshot and RRF without cross-encoder reranking. [Inspect the scores](data/nt539/end_to_end/qwen35/results/table.md).

[Shared Qwen2.5 follow-up](data/nt539/end_to_end/#shared-qwen25-follow-up) reran 39 application cases with one checkpoint for routing and answers. SFT and GRPO both recovered 189/587 declared CVE occurrences independent of order. Correct citations fell from 133 to 120 on a single changed response. Mean reward on the 27 lists fell from 0.0413 to 0.0095. All 39 backend decisions and 587 verified links stayed correct.

[One-notebook Kaggle evaluation](data/nt539/end_to_end/) ran 39 application questions and 96 fixed-evidence diagnostics per condition. The common backend returned 587/587 required links. All three RAG generators failed the schema on all 27 list questions. The prompt left the answer field type implicit. A separate raw-ID check found 409/587 expected mentions for base RAG and 224/587 for both adapters. On the 96 diagnostics, SFT and SFT + GRPO tied at 72/96 exact and 71/96 strict. Greenbone was deferred.

[Kaggle rank and retrieval pilot](data/nt539/rank_pilot/) compared Qwen2.5 LoRA ranks 4, 8 and 16. Rank 8 and its GRPO continuation both passed 16/48 strict development cases. Qwen3.5-2B improved JSON validity to 47/48 but abstained on all 47 valid replies. On nine release lists, increasing top-k from 5 to 20 raised reviewed candidate coverage from 3/11 to 11/11. Exhaustive version matching retained all 178 cited occurrences at every tested cutoff. Run `python data/nt539/rank_pilot/verify.py` to check the saved outputs offline.

[P0 pilot](data/nt539/p0/) tested two LoRA continuations without running the final benchmark. The varied data raised strict P0 answers from 15/48 to 17/48 against the original adapter, but missed IDs increased from 39 to 43 out of 69. Keep structured enumeration for lists. The hybrid router matched 33/36 actions with one out-of-scope acceptance.

Start with the [offline review guide](data/nt539/). The repository includes [1,200 labeled examples](data/nt539/training/), [paired model answers](data/nt539/qa/), [routing predictions](data/nt539/router/) and [scores](data/nt539/results/summary.json). Run these commands with Python 3.10+ from a checkout. No credentials, model downloads or vector database are required.

```sh
python data/nt539/verify.py
python data/nt539/show_case.py CVE-2016-10012-01
```

| Experiment | Result | Interpretation |
| --- | --- | --- |
| Groq GPT-OSS-120B on 18 version questions without CVE IDs | Structured RAG matched 18/18 draft sets and 356/356 claim links. LLM only abstained on 18/18. | No asserted IDs fell outside the 450,599-ID snapshot. The baseline returned no IDs, so the per-ID rate is undefined. |
| Qwen3.5-2B intent routing | 34/120 with instructions and 59/120 with examples | Only 6/26 device actions were correct with examples. Keep backend validation. |
| Deterministic application checks | 21/21 with no mention of CVE | Version and inventory queries, false premises, missing data and out-of-scope requests were tested with optional models disabled. |
| Kaggle Qwen2.5-1.5B with evidence supplied | Base 0/96, SFT 75/96, SFT + GRPO 75/96 under strict JSON and citation scoring | SFT scored 29/32 on false premises and 24/24 on missing evidence, but only 22/40 on supported cases. GRPO gave no net test gain. |

The English dataset includes 500 supported questions, 400 false premises and 300 insufficient-evidence cases. Each split uses separate CVE families. The [guide](data/nt539/README.md#generation-data) explains how templates and inventory affect the results.

In the [matched RL follow-up](data/nt539/learning.md), GRPO and RLOO each scored 76/96 on the reused test set. Both tied SFT at 74/96 on validation. RLOO corrected two false premises but lost one supported case. Four of 14 fully rewarded year corrections per method omitted the actual year. A separate version filter raised exact affected sets for supported SFT questions from 22/40 to 28/40. The ordered router prompt recognized all five out-of-scope cases in a 30-question check and incorrectly rejected three other requests.
