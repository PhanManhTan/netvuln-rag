# NetVuln RAG

NetVuln answers questions about published vulnerabilities in network software. Give it a product and version, a registered device, or a CVE ID. It retrieves advisory evidence, checks version rules and links each supported claim to its source.

[Dataset](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539) | [Qwen3.5-2B adapters](https://huggingface.co/phanmanhtan/netvuln-nt539-qwen35-2b-lora)

## Results

All conditions use Qwen3.5-2B and the same 282 questions, half English and half Vietnamese. An answer is exact when its verdict and its full list of CVEs are both correct.

| Condition | Exact answers | Expected CVEs found | CVE IDs that do not exist |
| --- | ---: | ---: | ---: |
| LLM | 10/282 (3.5%) | 0.0% | 838 |
| LLM + RAG | 245/282 (86.9%) | 84.0% | 0 |
| **LLM + RAG + SFT** | **254/282 (90.1%)** | **94.5%** | **0** |

The same question under each condition, counted in correct CVEs:

| Question | Expected | LLM | LLM + RAG | LLM + RAG + SFT |
| --- | ---: | ---: | ---: | ---: |
| Which published vulnerabilities affect BIND 9.18.19? | 17 | 0 | 14 | **17** |
| Which published vulnerabilities affect nginx 1.28.0? | 30 | 0 | 30 | **30** |

Adding GRPO after SFT gave the same 254 answers. Read [every question and reply](evaluation/results/model-comparison.csv), or the [full results](docs/results.md) with the Greenbone comparison and the retrieval experiments.

## Architecture

```mermaid
flowchart TB
    subgraph build["Build once"]
        NVD[NVD records] --> REC[CVE records with version rules]
        REC --> CH[Text chunks]
        CH --> EMB[E5-base embedding]
        EMB --> QD[(Qdrant)]
    end

    subgraph ask["Every question"]
        Q[Question] --> SC{Scope check}
        INV[Device inventory, optional] --> SC
        SC -->|unclear or out of scope| STOP[Ask again or decline]
        SC -->|software version or device| VM[Version matcher]
        SC -->|one CVE ID| ID[Exact CVE lookup]
        SC -->|software version or device| HY[Hybrid search: BM25 + vectors]
        VM -->|confirmed CVEs| RR[Cross-encoder reranker]
        HY -->|ranking| RR
        RR --> LIST[Code writes the full CVE list]
        LIST -.->|optional one-line summary| LLM[LLM]
        ID --> LLM
        LLM --> CK[Check CVE IDs and source labels]
        LIST --> ANS[Answer with NVD links]
        CK --> ANS
    end

    REC --> VM
    CH --> ID
    CH --> HY
    QD --> HY
```

- **The version matcher decides which CVEs apply.** It checks every indexed record of the product, so the list is not limited to the search results.
- **Search and the reranker decide the order.** They cannot add a CVE to the list.
- **The LLM explains.** It answers questions about one CVE and can summarize a list.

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

### What you need

| Part | Needed? | How it runs |
| --- | --- | --- |
| [Git](https://git-scm.com/) and [uv](https://docs.astral.sh/uv/getting-started/installation/) | Yes | uv installs Python 3.12 and the packages |
| Vector database, [Qdrant](https://qdrant.tech/) | Yes | You start it, locally or on Qdrant Cloud |
| Embedding model and reranker | Yes | Nothing to start. They download on first use (about 1.7 GB) and run inside the application |
| LLM | Only to explain a CVE | An API key from Groq, Gemini or OpenAI, or a local Ollama server |
| Device inventory | No | Describe a device with `--device` |
| GPU | No | Only for training and for the generation test set |

Run every command from the repository root. The examples use Bash. On Windows, use Git Bash.

### 1. Install

```bash
git clone https://github.com/PhanManhTan/netvuln-rag.git
cd netvuln-rag
uv venv --python 3.12
source .venv/bin/activate       # Git Bash on Windows: source .venv/Scripts/activate
uv pip install -e .
cp .env.example .env
```

### 2. Start the vector database

Choose one. The rest of the guide is the same for all three.

**Docker:**

```bash
docker run -d --name netvuln-qdrant -p 127.0.0.1:6333:6333 -v netvuln-qdrant:/qdrant/storage qdrant/qdrant
```

**Without Docker.** Download the file for your system from the [Qdrant releases](https://github.com/qdrant/qdrant/releases), unpack it and run it in a second terminal:

```bash
QDRANT__SERVICE__HOST=127.0.0.1 ./qdrant
```

**Qdrant Cloud.** Create a cluster and put its address and key in `.env`:

```dotenv
QDRANT_URL=https://YOUR-CLUSTER-URL:6333
QDRANT_API_KEY=your-key
```

A local server needs no change in `.env`.

### 3. Build the knowledge base

This downloads the CVE records from NVD, splits them into chunks, embeds them and fills Qdrant. It took 9 minutes on a 16-thread CPU without a GPU.

```bash
python -m data_pipeline.prepare --productlist src/config/products.json
```

It ends with `Indexed 1940 chunks into netvuln_e5_base_256_v1`. Your count can differ because NVD changes over time. To try one product first, replace `--productlist src/config/products.json` with `--product openssh`.

The command stops if the collection already exists. To build again, set a new `QDRANT_COLLECTION` in `.env`, or add `--recreate-index` to delete the old one.

### 4. Ask a question

**By software version.** This works without an API key:

```bash
python -m rag.generation.pipeline --text "Which published CVEs affect BIND 9.18.41?"
```

```text
RAG [answered]:
The indexed version rules match 13 CVEs for bind 9.18.41. Device configuration and package patches still require verification.
[S1] CVE-2026-10723 | MEDIUM | 2026-07-22 | https://nvd.nist.gov/vuln/detail/CVE-2026-10723
[S2] CVE-2026-13204 | HIGH | 2026-07-22 | https://nvd.nist.gov/vuln/detail/CVE-2026-13204
...
```

Leave out `--text` to chat.

**By device, without a real inventory.** Describe each device as `NAME=PRODUCT:VERSION`. Repeat `--device` to add more:

```bash
python -m rag.generation.pipeline \
  --device WEB=nginx:1.24.0 --device DNS=bind:9.18.19 \
  --text "Which published CVEs affect WEB?"
```

Product names are `openssh`, `bind`, `nginx`, `openvpn`, `fortios` and `routeros`. A device name uses only letters and digits, such as `WEB` or `DNS01`. You can also ask about "all my devices".

**From a file.** Use `--inventory` with a [device list you write](collector/mock_inventory.example.json) or a saved snapshot, such as this one from our network system:

```bash
python -m rag.generation.pipeline \
  --inventory evaluation/datasets/inventory/network-system-20261227.json \
  --text "Which published CVEs affect all my devices?"
```

To read a live network, see the [inventory guide](collector/README.md).

### 5. Add a language model

Set one provider in `.env`:

| Provider | Settings |
| --- | --- |
| Groq (default) | `LLM_PROVIDER=groq` and `GROQ_API_KEY` |
| Gemini | `LLM_PROVIDER=gemini` and `GEMINI_API_KEY` |
| OpenAI | `LLM_PROVIDER=openai` and `OPENAI_API_KEY` |
| Ollama, on your machine | `LLM_PROVIDER=ollama`, then run `ollama pull qwen2.5:3b` |

Check the settings, then ask about one CVE:

```bash
python -m config.check --stage chat
python -m rag.generation.pipeline --text "What is CVE-2023-51384?"
```

The check reads your settings only. It does not contact Qdrant or the provider.

### Change the embedding model or the reranker

| Goal | What to do |
| --- | --- |
| Choose the device | `EMBEDDING_DEVICE=cpu` or `cuda:0` in `.env`. It applies to both models |
| Turn the reranker off, for faster answers | Add `--reranker none`. The CVE list stays the same, only its order changes |
| Use another embedding model | Set `EMBEDDING_MODEL` and a new `QDRANT_COLLECTION`, then repeat step 3 |

All settings are in the [configuration guide](src/config/README.md).

### Use the HTTP API

```bash
python -m api.main
```

Open [Swagger UI](http://127.0.0.1:8000/docs), select `POST /ask` and send `{"question": "Which published CVEs affect BIND 9.18.41?"}`. To ask about devices, set `COLLECTOR_SNAPSHOT_FILE` in `.env` to your device list. See the [API guide](src/api/README.md).

### Check the results or run the tests

```bash
uv pip install -e ".[test]"
python scripts/fetch_data.py
pytest -q
```

To repeat the scores above, train the SFT adapter or compare the models side by side, follow [Run the evaluation](docs/run-evaluation.md).

## Guides

| Topic | Guide |
| --- | --- |
| Settings | [Configuration](src/config/README.md) |
| Crawling, chunking and indexing | [Data pipeline](src/data_pipeline/README.md) |
| How retrieval and answers work | [Retrieval and generation](src/rag/README.md) |
| Scores and test sets | [Results](docs/results.md), [Run the evaluation](docs/run-evaluation.md) and [metrics](docs/evaluation.md) |
| Notebooks with saved output | [Notebooks](evaluation/notebooks/README.md) |
| SFT and GRPO | [Training](training/README.md) |
| Devices and deployment | [Inventory](collector/README.md) and [AWS network system](infra/aws/README.md) |
