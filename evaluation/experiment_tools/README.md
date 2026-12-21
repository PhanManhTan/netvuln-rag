# Experiment tools

| Task | Tool |
| --- | --- |
| Inspect the entire path for one CVE | [Retrieval walkthrough](retrieval_walkthrough.py) |
| Browse a saved run | [Manual check](manual_check.py) |
| Review gold labels or rescore answers | [Review CLI](review.py) |
| Prepare a runnable Kaggle smoke test | [Kaggle smoke test](kaggle_rag_smoke.py) |

## Trace one CVE

Run the walkthrough from the repository root with the [Python environment active](../../src/config/README.md#set-up-the-environment).

```bash
python -m evaluation.retrieval_walkthrough
```

The script processes a saved NVD snapshot, embeds the OpenSSH chunks with MiniLM on CPU, and searches an in-memory Qdrant collection. The first run may download the model. Pass `--embedding-model <local-model-directory>` to reuse a local copy.

Open `artifacts/retrieval-walkthrough.json` and read the fields in order.

| Field | What to inspect |
| --- | --- |
| `raw_record` | The CVE entry straight from the saved NVD page |
| `normalized_record`, `chunks` | The affected version rule and the source-linked text |
| `overview_point` | The Qdrant point ID and all 384 vector values |
| `semantic_search` | Parsed question, query vector, ranked chunks, and sources |
| `version_lookup` | The version decision and its supporting chunks |

For example, print the vector size and the first three retrieved chunks in PowerShell.

```powershell
$trace = Get-Content artifacts/retrieval-walkthrough.json -Raw | ConvertFrom-Json
$trace.overview_point.vector_dimensions
$trace.semantic_search.results | Select-Object -First 3 -Property vulnerability_id, section
```

```text
384

vulnerability_id section
---------------- -------
CVE-2023-51384   overview
CVE-2023-38408   overview
CVE-2016-10009   overview
```

The walkthrough ends before answer generation. See the [data pipeline examples](../../src/data_pipeline/README.md#example-data-from-openssh) and [retrieval results](../../src/rag/README.md#inspect-actual-retrieval-results) for excerpts.
