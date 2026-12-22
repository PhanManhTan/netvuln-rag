# NetVuln RAG

Updated 22 December 2026. Ask about published CVEs for a specific software release or a service observed on a registered device. A product name alone is too broad for a CVE list. The system can describe a named CVE in the knowledge base. A missing source or an unresolved version can lead to abstention.

| Document | What it covers |
| --- | --- |
| [NT539 experiment pack](../data/nt539/) | Offline verification, paired responses, routing predictions and 1,200 training and evaluation examples |
| [Pipeline](pipeline.md) | NVD fields, splitting, E5-base, router instructions, retrieval and citations |
| [System and inventory](system-and-inventory.md) | Device selection, mock Collector, AWS and the limits of version evidence |
| [Current decisions](decisions.md) | Token budget, bilingual document ranking and RouterOS review conditions |
| [Evaluation guide](evaluation.md) | Frozen labels, metrics, reproduction commands and the no-RAG baseline |
| [Experiment results](experiment-results.md) | Cloud retrieval, BM25, dense retrieval, fusion, reranking and the RL audit |

## What was verified

The [current study](evaluation.md#bilingual-embedding-and-routeros-study) compares three embedding models on six products. The earlier 128-token snapshot reconstructs all 322 descriptions and keeps 1,992 version rules. All 2,518 chunk IDs and hashes were checked against Qdrant Cloud. Default retrieval found a labeled chunk in the top five for 17 of 18 English questions. Run the data installer below to restore the questions in data/benchmarks/retrieval-en/ and the saved ranks in evaluation/results/retrieval-en/ from the [public dataset](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539).

The earlier local Version Gold check verified 356/356 links on 18 questions with routing and summary models disabled. The [QA100 v3 Kaggle run](https://www.kaggle.com/code/phanmnhtn/netvuln-qa100-v3-full-20261212) covered 258 questions and 23 cases with mock inventory. Six of 16 NVD-only cases passed every paraphrase. All seven cases requiring vendor evidence failed that criterion.

## Run the tests

Activate the project environment from the repository root and follow the [setup guide](../src/config/README.md#set-up-the-environment).

```sh
uv pip install -e ".[test]"
python scripts/fetch_data.py
pytest -q
```

## Project history

The Version Gold pilot separated product-based collection from version-specific answer labels. The benchmark then moved to `RAG.ask()` and added structured CVE lists with deterministic source links. QA100 v2 and v3 expanded coverage to publication filters, missing CPEs, source conflicts, absent IDs and per-host findings. Historical runs retain their original language mix. The latest retrieval and release-list evaluations use paired English and Vietnamese questions.

Local models, intermediate files and detailed run logs normally live in the ignored `artifacts/` directory. The small benchmark files linked above are sufficient to inspect scores without credentials.
