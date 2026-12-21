# NetVuln RAG

[Public dataset](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539) | [Qwen3.5-2B adapters](https://huggingface.co/phanmanhtan/netvuln-nt539-qwen35-2b-lora) | [Experiment results](data/nt539/end_to_end/qwen35/)

After installing the dependencies, run `python scripts/fetch_data.py` once to restore the pinned snapshot. Run `python data/nt539/end_to_end/qwen35/verify.py` to check the saved experiment without a GPU. See [dataset paths and offline setup](data/README.md).

## NT539 experiments

[Shared Qwen3.5-2B evaluation](data/nt539/end_to_end/qwen35/) used one base for routing and generation. On 27 answerable lists, RAG recovered 569/587 CVE occurrences. SFT and GRPO each recovered 575/587 with 25 complete lists, 575 correct citations and 37/39 exact answers including controls. Seven GRPO updates left greedy answers unchanged. Both incomplete lists involved BIND. The 27 questions cover nine distinct reference sets. [Inspect the scores](data/nt539/end_to_end/qwen35/results/table.md).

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

NetVuln RAG answers questions about CVEs for a software version or a device in the inventory. It looks up NVD records and returns answers with citations through a CLI or an HTTP API.

## 1. Configure the project

Install Git and uv, then clone the repository. [Install uv](https://docs.astral.sh/uv/getting-started/installation/)

```sh
git clone https://github.com/PhanManhTan/netvuln-rag.git
cd netvuln-rag
```

Run the setup block for your OS once in a fresh checkout. It creates a Python 3.12 environment, installs the dependencies, and copies the example configuration.

**Windows PowerShell**

```powershell
uv venv --python 3.12
.\.venv\Scripts\Activate.ps1
uv pip install -r requirements.txt -e .
Copy-Item .env.example .env
```

**Linux or macOS**

```bash
uv venv --python 3.12
source .venv/bin/activate
uv pip install -r requirements.txt -e .
cp .env.example .env
```

For a quick demo, set `GROQ_API_KEY` in `.env`. The example uses Groq online, MiniLM embeddings on your machine, and Qdrant at `http://127.0.0.1:6333`. Start a local Qdrant server with Docker.

```sh
docker run -d --name netvuln-qdrant -p 127.0.0.1:6333:6333 -v netvuln-qdrant:/qdrant/storage qdrant/qdrant
```

Use `docker start netvuln-qdrant` to restart the container. Set `DATA_DIR` and `ARTIFACTS_DIR` in `.env` to choose where data and results are saved. [Configuration guide](src/config/README.md)

## 2. Prepare the data

With `.venv` active, run this from the repository root. It fetches OpenSSH records from NVD, splits them into evidence chunks, and indexes them in Qdrant.

```bash
python src/knowledge/prepare.py --product openssh
```

[Run each stage separately and check its output](src/knowledge/README.md#openssh-example)

## 3. Ask a question

Ask from the terminal.

```bash
python src/rag/generation/chatbot.py --provider groq --text "Is OpenSSH 9.5p1 affected by CVE-2023-51384?"
```

Or start the API.

```bash
python src/api/main.py
```

Open `http://127.0.0.1:8000/docs` to try `POST /chat`. Use `GET /health` to check whether the corpus and Qdrant are ready. [Example request body](src/api/README.md#ask-a-question)

## Guides

| Task | Guide |
| --- | --- |
| Choose models, Qdrant, and storage paths | [Configuration](src/config/README.md) |
| Crawl, chunk, index, and audit the data | [Knowledge base](src/knowledge/README.md) |
| Understand retrieval, generation, and citations | [RAG](src/rag/README.md), [Pipeline](docs/pipeline.md) |
| Benchmark base, SFT, and RL checkpoints locally | [Evaluation](evaluation/README.md#local-llm-for-benchmarks) |
| Set up the AWS lab and collect device inventory | [Infrastructure](infra/aws/README.md), [Collector](collector/README.md) |
| View experiment results and run tests | [Project notes](docs/README.md) |
