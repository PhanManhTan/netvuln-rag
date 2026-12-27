# NetVuln RAG

NetVuln answers questions about published vulnerabilities in network software. Give it a product and version, a registered device, or a CVE ID. It retrieves advisory evidence, checks version rules and links each supported claim to its source.

[Dataset](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539) | [Qwen3.5-2B adapters](https://huggingface.co/phanmanhtan/netvuln-nt539-qwen35-2b-lora)

## Scope

**What it covers.** Six network products, 349 public CVE records from the [National Vulnerability Database (NVD)](https://nvd.nist.gov/) and questions in English or Vietnamese.

| Product | Releases in the index | Records | Releases used in the tests |
| --- | --- | ---: | --- |
| OpenSSH | 9.5p1 to 9.9p1 | 35 | 9.5p1, 9.6p1, 9.7p1, 9.8p1, 9.9p1 |
| OpenVPN Community | 2.6.8 to 2.6.12 | 17 | 2.6.8, 2.6.9, 2.6.10, 2.6.11, 2.6.12 |
| Fortinet FortiOS | 7.2.7 to 7.2.9, 7.4.3 to 7.4.5 | 83 | the same six |
| BIND | all releases with NVD version data | 47 | 9.18.19, 9.18.26, 9.18.33, 9.18.41, 9.20.4, 9.20.11 |
| nginx | all releases with NVD version data | 80 | 1.22.1, 1.24.0, 1.26.2, 1.26.3, 1.27.2, 1.28.0 |
| MikroTik RouterOS | all releases with NVD version data | 87 | 6.42.1, 6.46.3, 6.49.6, 7.1, 7.12, 7.15.2 |

Record counts are from the index built on 27 December 2026. [products.json](src/config/products.json) holds the product list. Add a product or release there, then rebuild the index.

**What you can ask.**

| Question | Result |
| --- | --- |
| Which published CVEs affect BIND 9.18.41? | 13 CVEs, each with a severity, date and NVD link |
| Which published CVEs affect WEB? | Reads the version running on device `WEB` from the inventory, then checks it |
| What is CVE-2023-51384? | A language model explains the CVE from the indexed text |
| Which published CVEs affect OpenSSH 8.0p1? | `insufficient_evidence`, because that release is not indexed |
| Which published CVEs affect OpenSSH 9.8p1 and nginx 1.24.0? | `clarification_needed`. Ask about one target at a time |
| Which vulnerabilities affect Redis? | `out_of_scope`. The product is not indexed and no version is given |

You can also filter by publication year or severity.

**What it does not do.** NetVuln does not scan networks, test exploits or find undisclosed flaws. A match means that a published advisory covers the version. Configuration, disabled features and patches backported by a Linux distribution can change whether a machine is really exposed.

## Run the project

Run every command from the repository root. The examples use Bash. On Windows, use Git Bash.

| Step | You need |
| --- | --- |
| 1. Build the knowledge base | Internet access and a Qdrant server or Qdrant Cloud cluster |
| 2. Retrieve evidence | The index from step 1. A CPU is enough |
| 3. Generate an answer | An API key from Groq, Gemini or OpenAI, or a local Ollama server |
| 4. Run the evaluation | A CPU for the `extra` and `lookup` test sets. An NVIDIA GPU with 16 GB of memory for generation |

### Install

Install [Git](https://git-scm.com/) and [uv](https://docs.astral.sh/uv/getting-started/installation/), then run:

```bash
git clone https://github.com/PhanManhTan/netvuln-rag.git
cd netvuln-rag
uv venv --python 3.12
source .venv/bin/activate       # Git Bash on Windows: source .venv/Scripts/activate
uv pip install -e .
cp .env.example .env
```

**To check the installation without any account**, run the walkthrough below. It follows one OpenSSH advisory from the raw NVD record to the version decision, with Qdrant running in memory.

```bash
python scripts/fetch_data.py
python -m evaluation.retrieval_walkthrough
```

### 1. Build the knowledge base

This step downloads NVD records, extracts the version rules, splits the text into chunks of at most 256 tokens, embeds them with multilingual E5-base and uploads the vectors to Qdrant.

**Choose where to store the vectors.** Edit these lines in `.env`:

```dotenv
# Local server. For Qdrant Cloud, use the cluster HTTPS URL and its API key.
QDRANT_URL=http://127.0.0.1:6333
QDRANT_API_KEY=
QDRANT_COLLECTION=netvuln_e5_base_256_v1
```

For a local server, start Qdrant with Docker:

```bash
docker run -d --name netvuln-qdrant -p 127.0.0.1:6333:6333 -v netvuln-qdrant:/qdrant/storage qdrant/qdrant
```

**Build all six products:**

```bash
python -m data_pipeline.prepare --productlist src/config/products.json
```

To try one product first, use `--product openssh`. The build on 27 December 2026 produced 349 records and 1,940 chunks. Your counts can differ because NVD changes over time.

| Output | Location |
| --- | --- |
| Raw NVD pages | `data/raw/` |
| Records with version rules, and text chunks | `data/processed/` |
| Vectors | The Qdrant collection named in `.env` |

Keep `data/processed/` together with its collection, because retrieval reads both. The command stops if the collection already exists. To rebuild, choose a new `QDRANT_COLLECTION` name. The `--recreate-index` option deletes the old collection first.

More options are in the [data pipeline guide](src/data_pipeline/README.md).

### 2. Retrieve evidence

Retrieval works without a language model. This example prints what the next step receives:

```bash
python - <<'PY'
from rag.retrieval.retriever import Retriever

result = Retriever().search("Which published CVEs affect BIND 9.18.41?")
print(result.query.product_id, result.query.version)
print("Confirmed CVEs:", len(result.version_matches))
for item in result.results[:3]:
    print(item.vulnerability_id, item.source_url)
PY
```

Output on the index above:

```text
bind 9.18.41
Confirmed CVEs: 13
CVE-2026-10723 https://nvd.nist.gov/vuln/detail/CVE-2026-10723
CVE-2026-13204 https://nvd.nist.gov/vuln/detail/CVE-2026-13204
CVE-2026-3592 https://nvd.nist.gov/vuln/detail/CVE-2026-3592
```

What happens inside the [retriever](src/rag/retrieval/retriever.py):

1. **Read the question.** The parser extracts the product, version, year and severity.
2. **Search in two ways.** BM25 matches words and E5-base matches meaning. Reciprocal rank fusion merges both rankings into 20 candidates.
3. **Check every version rule.** For a release question, the matcher tests all indexed records of that product, not only the 20 candidates. This is why the list is not cut off at 20.
4. **Order the result.** A cross-encoder puts the most relevant confirmed records first.

To compare settings, add `--top-k`, `--retrieval-mode` or `--reranker` to the command in step 3.

### 3. Generate an answer with a language model

**Choose a provider** in `.env`:

| Provider | Settings |
| --- | --- |
| Groq (default) | `LLM_PROVIDER=groq` and `GROQ_API_KEY` |
| Gemini | `LLM_PROVIDER=gemini` and `GEMINI_API_KEY` |
| OpenAI | `LLM_PROVIDER=openai` and `OPENAI_API_KEY` |
| Ollama, on your machine | `LLM_PROVIDER=ollama`, `OLLAMA_URL` and `OLLAMA_MODEL` |

**Check the setup.** This lists the index, embedding and provider settings, and names anything missing. It does not contact the services.

```bash
python -m config.check --stage chat
```

**Ask one question, or leave out `--text` to chat:**

```bash
python -m rag.generation.pipeline --text "Which published CVEs affect BIND 9.18.41?"
```

Output without the optional model summary:

```text
RAG [answered]:
The indexed version rules match 13 CVEs for bind 9.18.41. Device configuration and package patches still require verification.
[S1] CVE-2026-10723 | MEDIUM | 2026-07-22 | https://nvd.nist.gov/vuln/detail/CVE-2026-10723
[S2] CVE-2026-13204 | HIGH | 2026-07-22 | https://nvd.nist.gov/vuln/detail/CVE-2026-13204
...
```

What the model does depends on the question:

- **For a CVE list**, code writes the list and the links. The model only adds a one-sentence summary, so the list still appears if the model is unavailable.
- **For a question about one CVE**, the model writes the answer from the retrieved text. Code then checks every CVE ID and source label, and withholds an answer that fails.

**Ask about a device.** Add an inventory snapshot to `.env`. This one was collected from our network system and contains the devices `WEB`, `DNS` and `VPN`.

```dotenv
COLLECTOR_SNAPSHOT_FILE=evaluation/datasets/inventory/network-system-20261227.json
# Accept a saved snapshot. Keep the default of 300 seconds for a live network.
COLLECTOR_MAX_AGE_SECONDS=315360000
```

```bash
python -m rag.generation.pipeline --text "Which published CVEs affect WEB?"
```

**Use the HTTP API:**

```bash
python -m api.main
```

Open [Swagger UI](http://127.0.0.1:8000/docs), select `POST /ask` and send `{"question": "Which published CVEs affect BIND 9.18.41?"}`. See the [API guide](src/api/README.md).

### 4. Run the evaluation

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
uv pip install "transformers==5.5.3" "peft==0.19.1" accelerate pandas matplotlib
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

Each epoch took about 80 minutes. We stopped after two of the three planned epochs. Both gave the same score on the 96 questions reserved for choosing a checkpoint, so we kept the earlier one, as decided in advance. These weights are not published yet. Without `--adapter`, `rag_sft` loads an older adapter from Hugging Face. The [training guide](training/README.md) covers the settings.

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

The `exact` column in the `Results` table should read 10, 245 and 254 of 282. The [evaluation guide](docs/evaluation.md#run-each-test-set) lists the output files and explains how to read each score.

### Try the four models side by side

This terminal demo loads Qwen3.5-2B once and answers the same question with the model alone, RAG, RAG + SFT and RAG + SFT + GRPO. It needs the index from step 1, both adapters trained in step 4 and an NVIDIA GPU with 11 GB of free memory.

```bash
python -m evaluation.model_demo --sft artifacts/sft/qwen35/epoch-1 --rl artifacts/grpo/qwen35/adapter
```

Type a question, or `/llm`, `/rag`, `/sft`, `/grpo` or `/all` to switch. Without the GRPO adapter, add `--mode sft`.

To run the automated tests, see [Run the tests](docs/README.md#run-the-tests).

### Read or rerun the notebooks

The [notebooks](evaluation/notebooks/README.md) include saved tables, charts and answers, so you can read them on GitHub. To rerun one, import it into Kaggle, enable Internet access and select **Run All**. Use a GPU for document ranking and the cited application, and a CPU for chunking and the RouterOS audit.

## Results

### Language model alone, RAG and fine-tuning

All conditions use Qwen3.5-2B and the same 282 questions, half English and half Vietnamese. An answer is exact when its verdict and its full list of CVEs are both correct.

| Condition | Exact answers | Expected CVEs found | CVE IDs that do not exist |
| --- | ---: | ---: | ---: |
| LLM | 10/282 (3.5%) | 0.0% | 838 |
| RAG | 245/282 (86.9%) | 84.0% | 0 |
| **RAG + SFT** | **254/282 (90.1%)** | **94.5%** | **0** |
| RAG + SFT + GRPO | 254/282 (90.1%) | 94.5% | 0 |

- **RAG makes the largest difference.** Without evidence, the model answers almost nothing correctly and invents CVE IDs.
- **SFT fixes how the model writes the answer.** It fixed all nine RAG errors caused by the model: skipped CVEs, invalid JSON and one cut-off list. No correct answer was lost.
- **GRPO adds nothing after SFT.** It gave the same 282 answers, word for word. In training, 954 of 960 sampled answers already earned the full reward, so there was almost nothing left to learn. We recommend RAG + SFT.
- **The remaining 28 errors are all RouterOS.** NVD attaches conditions such as `software_edition=ltr` to some rules. The question does not state the edition, so the application lists those CVEs for review and leaves them out of the confirmed answer. More training cannot fix this.

The nine fixed questions come from four releases and include English and Vietnamese versions of the same question. They show an improvement on this test set, not on every product. "Do not exist" means that an ID is missing from a frozen list of 450,599 CVEs.

The three RAG conditions ran on an RTX 4060 Ti on 27 December 2026.

### Comparison with Greenbone

[Greenbone](https://greenbone.github.io/docs/latest/) is a network scanner. We set up a network system of three machines, scanned it once and compared both systems with advisories from each vendor. The reference has 207 machine and CVE pairs: 94 affected and 113 not affected.

| Machine | Affected CVEs | RAG found | RAG false alarms | Greenbone found | Greenbone false alarms |
| --- | ---: | ---: | ---: | ---: | ---: |
| nginx 1.24.0 | 36 | **29** | 0 | 3 | 0 |
| BIND 9.18.19 | 42 | **17** | 0 | 14 | 1 |
| OpenVPN 2.6.8 | 16 | **12** | 5 | 0 | 0 |
| **Total** | **94** | **58 (61.7%)** | **5** | **17 (18.1%)** | **1** |

The Greenbone column includes its low-confidence results. At its default confidence filter (70%), it reported none of the 94.

| Question type | Questions | RAG F1 | Greenbone F1 |
| --- | ---: | ---: | ---: |
| List the CVEs for a release or device | 12 | **0.739** | 0.304 |
| Filter by publication year | 18 | **0.744** | 0.306 |
| Filter by severity | 16 | **0.579** | 0.306 |
| Correct a wrong version in the question | 12 | **0.756** | 0.185 |
| List the CVEs for the whole network | 2 | **0.739** | 0.304 |
| Does CVE X affect device Y? | 120 | 0.033 | **0.229** |
| Which devices have CVE X? | 60 | 0.000 | **0.400** |

F1 combines the share of reported CVEs that are correct with the share of expected CVEs that are found.

- **RAG finds more CVEs for a known version.** It still misses 36 of 94, mostly BIND CVEs that are not in the index.
- **RAG is weaker on questions about one CVE.** It often withholds an answer because the model left out a source label, and it does not yet search the inventory by CVE.
- **This is a small test.** It covers one scan of three machines with software built from source and the free Greenbone feed. Greenbone may do better on software installed from Linux packages. The two systems also work differently: Greenbone probes machines, while NetVuln reads the version from an inventory.

## Retrieval experiments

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
<summary>Earlier experiments on English ranking and version matching</summary>

These experiments use two frozen NVD datasets. The first experiment covers all six products in [products.json](src/config/products.json). The other two use the December 11 snapshot of **322 records** for OpenSSH, BIND and nginx. The questions and scoring rules differ, so compare methods within each table.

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

</details>

## Project guides

- [Notebook guide](evaluation/notebooks/README.md) and [the complete pipeline demo](evaluation/notebooks/demo/demo.ipynb)
- [Prepare one release or the full catalog](src/data_pipeline/README.md#choose-a-product-or-a-release) and [change settings for a single run](src/config/README.md#try-a-setting-for-one-run).
- See [evaluation](evaluation/README.md), [training](training/README.md), [inventory](collector/README.md) and [deployment](infra/aws/README.md).
