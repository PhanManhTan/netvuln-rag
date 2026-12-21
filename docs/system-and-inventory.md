# System and inventory

The benchmark and demo use [RAG.ask()](../src/rag/generation/pipeline.py). The benchmark calls Python directly. FastAPI exposes [POST /ask](../src/api/README.md) for interactive requests.

```mermaid
flowchart LR
    Q[Question and optional device ID] --> A[RAG.ask]
    I[Collector inventory] --> A
    A --> P[Question parser and device scope]
    N[Frozen NVD product crawl] --> K[Normalized records, chunks and Qdrant]
    P --> R[Retriever]
    K --> R
    R --> G[Answer, verdict and citations]
    G --> E[Benchmark rubric]
    T[Gold answers] --> E
```

## Retrieval modes

The [NVD product crawl](../data/reference/nvd/product-kb/2026-12-11/manifest.json) covers OpenSSH, BIND and nginx. The [KB builder](../src/data_pipeline/product_kb.py) produced 322 product records and 2,314 chunks for the original Kaggle run. [Token-aware splitting](pipeline.md) now produces 2,518 chunks from the same records.

| Mode | How the [retriever](../src/rag/retrieval/retriever.py) handles a release list |
| --- | --- |
| `vector_only` | Search Qdrant for distinct CVEs. |
| `hybrid_cpe` | Select CPE matches, rank with BM25 and dense retrieval, then ask the LLM to answer from evidence. |
| `hybrid_structured` | Construct the complete CPE match list and NVD links in code. Qwen can summarize it. Semantic questions can still use hybrid retrieval. |

The [QA100 runner](../evaluation/benchmarks/qa100_benchmark.py) ran BM25 in Python, Qdrant in memory, MiniLM on CPU and Qwen3 on a T4. In the [structured answer](../src/rag/generation/structured_version_answer.py), context limits apply to the summary. The complete list can exceed `top_k`. Eligible records missing CPE data are ranked separately in `unverified_cve_candidates`.

The [parser](../src/rag/retrieval/parser.py) reads the product, release, publication year, severity and requested CVSS version. Missing filter values trigger clarification. Month-specific requests such as B07 exceed year-level filtering. See [filter tests](../tests/retrieval/test_filter_paraphrases.py).

## Mock Collector on Kaggle

For inventory questions the runner refreshed the collection time in a [fixture](../data/curated/qa100-v2/fixtures) and wrote a temporary [inventory](../collector/mock_inventory.py). The `endpoint_error` fixture simulated an unreadable Collector endpoint. The 134 fixture questions produced these routes.

| Historical route | Questions |
| --- | ---: |
| One running service selected | 79 |
| Ambiguous target | 12 |
| Inventory unavailable | 2 |
| Device intent missed, direct retrieval | 41 |

B04 and B05 used the same NS1 question with BIND 9.18.41 and 9.18.19 respectively. The correct observed version appeared in `response.device` for all 12 questions in each case and entered retrieval before generation. [Saved results](../.kaggle-outputs/qa100-v3-full-20261212/qa100-v3-results/results.jsonl)

[ObservedService](../src/rag/inventory.py) carries the device, product, component, running version and timestamp. Ordinary generation receives host and component information. Structured summaries receive the question and CVE table, with device details returned separately. The historical run did not propagate all module settings. For example, [WEB01](../data/curated/qa100-v2/fixtures/default.json) had the mail SMTP module disabled, but B09 relied mainly on the nginx version. Fleet questions lacked per-host results. The current [scope router](pipeline.md) requests one target for multiple devices.

## AWS and Greenbone

The [deployment](../infra/aws/README.md) uses six EC2 machines, Collector and Ansible. See the [OpenSSH pilot](../infra/aws/audit/PILOT.md). The application benchmark with fixtures measures a different path from FastAPI transport, Collector HTTPS and live AWS inventory. A valid scanner comparison requires a Greenbone XML report for the same hosts and software state. The saved demo XML exercises conversion only. See the [comparison protocol](../data/benchmarks/rag-greenbone/README.md).
