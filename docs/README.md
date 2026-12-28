# NetVuln RAG

Ask about published CVEs for a specific software release or a service observed on a registered device. A product name alone is too broad for a CVE list. The system can describe a named CVE in the knowledge base. A missing source or an unresolved version can lead to abstention.

| Document | What it covers |
| --- | --- |
| [Pipeline](pipeline.md) | NVD fields, splitting, E5-base, router instructions, retrieval and citations |
| [System and inventory](system-and-inventory.md) | Device selection, mock Collector, AWS and the limits of version evidence |
| [Current decisions](decisions.md) | Token budget, bilingual document ranking and RouterOS review conditions |
| [Results](results.md) | LLM, RAG and SFT scores, the Greenbone comparison and the retrieval experiments |
| [Run the evaluation](run-evaluation.md) | Commands for the test sets, SFT and GRPO |
| [Evaluation guide](evaluation.md) | Frozen labels, metrics, reproduction commands and the no-RAG baseline |

## Run the tests

Activate the project environment from the repository root and follow the [setup guide](../src/config/README.md#set-up-the-environment).

```sh
uv pip install -e ".[test]"
python scripts/fetch_data.py
pytest -q
```

Local models, intermediate files and detailed run logs live in the ignored `artifacts/` directory.
