# NetVuln RAG

NetVuln answers questions about published vulnerabilities in network software. Give it a product and version, a registered device, or a CVE ID. It retrieves advisory evidence, checks version rules and links each supported claim to its source.

[Open the demo](evaluation/notebooks/demo/demo.ipynb) | [View results](#results) | [Dataset](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539) | [Qwen3.5-2B adapters](https://huggingface.co/phanmanhtan/netvuln-nt539-qwen35-2b-lora)

| Example question | What happens |
| --- | --- |
| Which published CVEs affect BIND 9.18.41? | Checks the version against the indexed records and returns matching CVEs with citations. |
| Which vulnerabilities affect NS01? | Looks up the running service and version in inventory. If either is unconfirmed, the system returns `insufficient_evidence`. |
| Which vulnerabilities affect BIND? | Returns `out_of_scope`. Specify a release or a registered device. |

A version match identifies a published advisory worth checking. Device configuration, backported fixes and installed patches can change actual exposure.

## Quick setup

**To read the experiments**, open the [notebooks with saved output](evaluation/notebooks/README.md) on GitHub. The tables, charts and example answers are embedded in the files.

**To rerun an experiment on Kaggle**, download one of the validation notebooks linked below, import it into a fresh Kaggle session and enable Internet access. For the current study, use CPU for chunking and the RouterOS audit, and a GPU for document ranking and the cited application. Select **Run All**. The notebook clones GitHub, installs dependencies and restores the public data. You do not need a Kaggle metadata file.

**For the optional CPU walkthrough**, install [uv](https://docs.astral.sh/uv/getting-started/installation/) and Git, then run the following commands. The walkthrough uses in-memory Qdrant and needs Internet access for the first download. No API keys are required.

```bash
git clone https://github.com/PhanManhTan/netvuln-rag.git
cd netvuln-rag
uv venv --python 3.12
uv pip install -e .
uv run --no-sync python scripts/fetch_data.py
uv run --no-sync python -m evaluation.retrieval_walkthrough
```

The dataset installer verifies the pinned public snapshot and restores missing files. Run it once per checkout. Open `artifacts/retrieval-walkthrough.json` to follow [one OpenSSH advisory](evaluation/experiment_tools/README.md#trace-one-cve) from its NVD record through chunking, embedding, retrieval and the version decision. The walkthrough stops before text generation.

**To ask your own questions**, [configure Qdrant and a model provider](src/config/README.md#set-up-the-environment), then build the OpenSSH index and start the API.

```bash
uv run --no-sync python -m data_pipeline.prepare --product openssh
uv run --no-sync python -m api.main
```

Open [Swagger UI](http://127.0.0.1:8000/docs), select `POST /ask` and try `{"question": "Which published CVEs affect OpenSSH 9.8p1?"}`. See the [API guide](src/api/README.md) for device queries.

## How it works

1. **Build the index.** The [data pipeline](src/data_pipeline/README.md) reads public advisories, normalizes version rules and splits text into source-linked chunks. Multilingual E5-base embeds the chunks for Qdrant.
2. **Resolve the question.** The [router and scope checks](src/rag/generation/scope.py) identify the request and verify the target against inventory when needed.
3. **Find evidence.** The [retriever](src/rag/retrieval/retriever.py) combines BM25 and dense rankings with reciprocal rank fusion. A cross-encoder reorders candidates. For release lists, the version matcher checks every eligible record so the shortlist cannot silently cap the answer.
4. **Return a cited answer.** The [application](src/rag/generation/pipeline.py) can render verified lists directly. The generation experiment separately tests how much evidence a language model preserves when writing the answer.

## Results

The [bilingual study](docs/evaluation.md#bilingual-embedding-and-routeros-study) covers all six products and 349 public NVD records. We chose **multilingual E5-base, 256 tokens, hybrid retrieval at K=20 and cross-encoder reranking**. We selected token budgets on Dev and evaluated each locked profile on the same questions.

| Encoder and tokens | First correct document | Recall@5 | CVEs in top 20 before matching | Exact answers after matching |
| --- | ---: | ---: | ---: | ---: |
| MiniLM 128 | 69/84 | 97.02% | 764/1,636 | 166/186 |
| **E5-base 256** | **73/84** | 96.43% | **810/1,636** | 166/186 |
| BGE-M3 384 | 72/84 | **98.21%** | 746/1,636 | 166/186 |

**Document search.** The 84 questions cover 42 topics in English and Vietnamese. All three profiles ranked the right document first on 40/42 English questions. E5-base led on Vietnamese with 33/42, one more than BGE-M3. With the same E5-base chunks, BM25 and hybrid each scored 62/84 before reranking. [Compare token budgets](evaluation/notebooks/embedding/embedding-chunks.ipynb) and [inspect the rankings](evaluation/notebooks/embedding/embedding-search.ipynb).

**How the comparison was run.**
1. **Freeze labels first.** The [question builder](evaluation/datasets/bilingual.py) fixes every question and expected CVE ID before any retrieval. Each product contributes ten topics, and each topic has one English and one Vietnamese question.
2. **Split by group.** Topics are split into Dev and Test by a fixed hash (seed 539). Both languages of a topic stay on the same side.
3. **Lock settings on Dev.** Dev picks each encoder's chunk size: 128, 256, 384 or 512 tokens. E5-base scored 29, **31**, 30 and 30 first-correct documents on 36 Dev questions, so 256 was locked. No model weights are trained.
4. **Score the locked profiles on Test.** Each profile then runs once on the same 84 Test questions, using hybrid search at K=20 and cross-encoder reranking. The search knows the product and ranks overview chunks.
   - First correct document (Hit@1) asks whether an expected ID is ranked first.
   - Recall@5 averages the share of each question's expected IDs found in the top five.
   - The application columns replay 186 Test questions through the full version matcher.

Method details: [evaluation guide](docs/evaluation.md#how-labels-and-scores-are-built).

**Why E5-base.** All three encoders are multilingual, so bilingual support alone does not decide the choice. The measurements do:
- E5-base ranked the right document first most often (73/84). Its lead comes from Vietnamese questions (33/42 vs 32/42 for BGE-M3). All three scored 40/42 in English.
- It placed the most expected CVEs in the top 20 before matching: 810/1,636, against 746 for BGE-M3 and 764 for MiniLM. Reranking and citation work from this pool.
- It is smaller than BGE-M3, which matters because the chunks are at most 256 tokens. Sizes come from the pinned model files:

| Encoder | Parameters | Vector size | Max input tokens |
| --- | ---: | ---: | ---: |
| MiniLM | 118M | 384 | 128 |
| E5-base | 278M | 768 | 512 |
| BGE-M3 | ≈568M | 1,024 | 8,192 |

The BGE-M3 count is estimated from its FP32 weight file. BGE-M3's long input is not used at this chunk size. Speed was not measured.

The limits are just as clear:
- E5-base leads BGE-M3 by a single question.
- BGE-M3 has the higher Recall@5.
- After version matching, all three reach **166/186** exact answers, because version lists check every eligible record instead of the top K.

The encoder therefore changes which documents are retrieved and cited, not which CVEs are confirmed.

**Version lists.** All three profiles returned the same exact-answer score after checking every eligible record. Each produced 1,550 correct links out of 1,550 confirmed citations. Another 86 of the 1,636 expected CVE occurrences required more evidence. The [application experiment](evaluation/notebooks/embedding/embedding-application.ipynb) used 138 list questions and 48 controls with a deterministic renderer.

**RouterOS.** Across six releases, 74 of 126 CVE and release pairs matched the version rules. The other 52 now appear with source links and unresolved conditions. For RouterOS 7.12, the user sees six version matches and three entries for review. [Inspect the conditions](evaluation/notebooks/embedding/routeros-review.ipynb) or read the [decision notes](docs/decisions.md).

<details>
<summary>Earlier experiments on English ranking, version matching and Qwen generation</summary>

These Kaggle runs use [source revision `186c17d`](https://github.com/PhanManhTan/netvuln-rag/commit/186c17d) and two frozen NVD datasets. The first experiment covers all six products in [products.json](src/config/products.json). The other three use the December 11 snapshot of **322 records** for OpenSSH, BIND and nginx. The questions and scoring rules differ, so compare methods within each table.

### 1. Which method ranks the source document first?

The [catalog notebook](evaluation/notebooks/catalog-validation/catalog-validation.ipynb) searches **649 description chunks** from **349 records** across OpenSSH, BIND, nginx, OpenVPN Community, FortiOS and MikroTik RouterOS. [Download the public NVD files, records, chunks and questions](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539/tree/1b21c0ac450cbc7538d40f4b6e2dabf973794c76/catalog-v1).

Qwen3.5-2B drafted one English question per record before indexing. Six pairs had identical wording, leaving **343 distinct questions**. Either source counts as a hit for those pairs. Search sees just the product and question, with no CVE ID. After ranking up to 20 chunks, each document keeps its first position among distinct documents.

| Search method | First correct | Hit@1 | Hit@5 | MRR@5 | Hit@1, equal product weights |
| --- | ---: | ---: | ---: | ---: | ---: |
| BM25 | **312/343** | **90.96%** | **99.71%** | **0.946** | **91.33%** |
| Hybrid | 285/343 | 83.09% | 97.38% | 0.888 | 84.83% |
| Hybrid + rerank | 268/343 | 78.13% | 93.88% | 0.840 | 79.66% |
| BM25 + rerank | 267/343 | 77.84% | 95.04% | 0.842 | 79.30% |
| Dense + rerank | 267/343 | 77.84% | 91.55% | 0.830 | 79.78% |
| Dense | 226/343 | 65.89% | 84.84% | 0.732 | 69.23% |

**BM25 ranked the source first most often.** Hit@1 counts correct first results. Hit@5 allows five distinct documents. MRR@5 gives more credit for earlier matches. Reranking corrected 24 hybrid misses and displaced 41 correct first results, a net loss of 17. Dense search gained 41 correct first results after reranking.

These questions can repeat terms and version strings from the original descriptions, which can favor BM25. The expected source is known, but other documents may also be relevant. The next experiment tests whether search retrieves a specific passage on independently reviewed questions.

### 2. Can search find the right passage?

The [ranking notebook](evaluation/notebooks/ranking-validation/ranking-validation.ipynb) compares six methods on the same 526 description chunks. Each of 26 topics has two phrasings, giving 52 questions. A hit requires the CVE ID and the reviewed phrase in the same chunk. Recall@5 averages the share of required evidence found per question. MRR@5 rewards earlier matches.

| Search method | First result correct | At least one hit in top 5 | Recall@5 | MRR@5 |
| --- | ---: | ---: | ---: | ---: |
| BM25 | 28/52 | 45/52 | 85.58% | 0.668 |
| BM25 + rerank | **37/52** | **47/52** | **90.38%** | **0.801** |
| Dense | 22/52 | 32/52 | 59.62% | 0.484 |
| Dense + rerank | 32/52 | 42/52 | 79.81% | 0.702 |
| Hybrid | 25/52 | 43/52 | 81.73% | 0.618 |
| Hybrid + rerank | 35/52 | 46/52 | 88.46% | 0.768 |

**BM25 + rerank ranked the right passage first most often on these questions.** Comparing first-place results, Hybrid + rerank won on one question, tied on 48 and lost on three. Its Hit@1 was 3.85 percentage points lower. The 95% interval from resampling the 26 topics ran from -11.54 to +3.85 points, so the data leave the winner on new topics uncertain.

### 3. What does version matching add?

The [retrieval notebook](evaluation/notebooks/retrieval-validation/retrieval-validation.ipynb) compares eight index variants and seven cutoffs. The table uses the full 128-token index with 2,518 chunks at K=20. The same 36 questions cover six releases and 18 reference sets.

| Method | IDs returned | Expected IDs recovered | Exact lists |
| --- | ---: | ---: | ---: |
| Hybrid | 720 | 302/694 | 0/36 |
| Hybrid + filter the shortlist | 302 | 302/694 | 0/36 |
| Hybrid + check all eligible records | 694 | **694/694** | **36/36** |
| Full matching + reranking | 694 | **694/694** | **36/36** |

Counts include each CVE once per question. Filtering removed 418 incorrect candidates. Checking the remaining records recovered 392 missing matches with their sources. For BIND 9.18.41, the shortlist contained four of 13 required CVEs. The full matcher found all 13.

### 4. How much verified evidence reaches the answer?

[Generation notebook](evaluation/notebooks/generation-validation/generation-validation.ipynb) uses Qwen3.5-2B for 27 list questions and 12 scope controls. The three RAG conditions share the same decisions and evidence. SFT uses a LoRA adapter trained on examples. GRPO continues updating that adapter using rewards. This evaluation loads the saved weights.

| Condition | Exact answers | CVE recall | Citation precision | Citation coverage | IDs absent from catalog |
| --- | ---: | ---: | ---: | ---: | ---: |
| LLM only | 4/39 | 0.00% | N/A | 0.00% | N/A |
| RAG | 31/39 | 87.73% | **96.23%** | **96.42%** | 4/592 (0.68%) |
| RAG + SFT | **33/39** | **88.42%** | 87.68% | 90.97% | 11/610 (1.80%) |
| RAG + SFT + GRPO | **33/39** | **88.42%** | 87.68% | 90.97% | 11/610 (1.80%) |

The router and application checks made **39/39 correct scope decisions**. They passed all 27 lists to the generator, rejected six requests outside scope and stopped six with insufficient evidence. All 587 required CVE and source pairs were available. SFT generated 21 complete lists compared with 19 for base RAG. Its citation precision fell by 8.55 percentage points. GRPO tied SFT on the reported metrics.

Citation precision counts correct references among references emitted. Coverage counts required claims with a correct citation. Catalog absence counts generated IDs missing from the frozen list of 450,599 CVEs. An absent ID needs review because the catalog has a cutoff date. N/A means the model emitted no IDs or references to score.

</details>

## Project guides

- [Notebook guide](evaluation/notebooks/README.md) and [the complete pipeline demo](evaluation/notebooks/demo/demo.ipynb)
- [Prepare one release or the full catalog](src/data_pipeline/README.md#choose-a-product-or-a-release) and [change settings for a single run](src/config/README.md#try-a-setting-for-one-run).
- See [evaluation](evaluation/README.md), [training](training/README.md), [earlier experiments](docs/experiment-results.md), [inventory](collector/README.md) and [deployment](infra/aws/README.md).
