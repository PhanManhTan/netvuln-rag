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

| Mode | How the [retriever](../src/rag/retrieval/retriever.py) handles a release list |
| --- | --- |
| `vector_only` | Search Qdrant for distinct CVEs. |
| `hybrid_cpe` | Select CPE matches, rank with BM25 and dense retrieval, then ask the LLM to answer from evidence. |
| `hybrid_structured` | Construct the complete CPE match list and NVD links in code. Qwen can summarize it. Semantic questions can still use hybrid retrieval. |

In the [structured answer](../src/rag/generation/structured_version_answer.py), context limits apply to the summary. The complete list can exceed `top_k`. Eligible records missing CPE data are ranked separately in `unverified_cve_candidates`.

The [parser](../src/rag/retrieval/parser.py) reads the product, release, publication year, severity and requested CVSS version. Missing filter values trigger clarification. Month-specific requests such as B07 exceed year-level filtering. See [filter tests](../tests/retrieval/test_filter_paraphrases.py).

## What the model receives from the inventory

[ObservedService](../src/rag/inventory.py) carries the device, product, component, running version and timestamp. Ordinary generation receives host and component information. Structured summaries receive the question and CVE table, with device details returned separately. See [From a host to the model prompt](../collector/README.md#from-a-host-to-the-model-prompt).

## AWS and Greenbone

The [deployment](../infra/aws/README.md) uses six EC2 machines, Collector and Ansible. See the [OpenSSH pilot](../infra/aws/audit/PILOT.md). The application benchmark with fixtures measures a different path from FastAPI transport, Collector HTTPS and live AWS inventory. A valid scanner comparison requires a Greenbone XML report for the same hosts and software state. The saved demo XML exercises conversion only. See the [comparison protocol](../data/benchmarks/rag-greenbone/README.md).
