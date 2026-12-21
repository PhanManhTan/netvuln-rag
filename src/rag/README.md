# Retrieval and answer generation

`RAG.ask` first checks scope. Product-only lists are rejected. The optional Ollama router classifies intent from the question and a reduced device inventory. The parser and Collector supply the facts. The semantic examples below use the lower-level retriever for ranking experiments. The public API requires a version or a device for applicability, or a specific CVE for a description.

For generated claims, missing source labels, mismatched CVE labels and unsupported links trigger abstention. The structured list uses the source of the matched rule. NVD outbound links are kept separately for human review.

The retriever parses the product, version, and CVE ID from a question. Exact CVE and version questions use the processed records and version rules. Semantic questions combine BM25 with Qdrant results. The RAG sends the evidence to the configured LLM and returns an answer with source URLs.

Read the request path in this order.

1. [`RAG.ask`](generation/pipeline.py) loads inventory as needed. [`resolve_scope`](generation/scope.py) checks the intent and target before any search. The [terminal interface](generation/cli.py) is separate from this decision.
2. [`Retriever.search_parsed`](retrieval/retriever.py) selects version evidence, exact CVE evidence, or ranked text.
3. [`RAG.answer_search`](generation/pipeline.py) builds the answer from that evidence. [`ground_answer`](generation/answers.py) checks the identifiers and citations in a model response.

| Example question | How retrieval selects evidence |
| --- | --- |
| “What is CVE-2023-51384?” | Look up evidence by CVE ID |
| “Does CVE-2023-51384 affect OpenSSH 9.5p1?” | Evaluate the saved version rule and return its supporting chunks |
| “Which published CVEs affect OpenSSH 9.5p1?” | List matching version rules. `hybrid_structured` can return the full confirmed list |
| “Which advisory covers incomplete destination constraints in OpenSSH?” | Rank chunks with BM25 and vector search, then combine the ranks with RRF |
| “Is our SSH server affected by CVE-2023-51384?” | Read its observed software version from the Collector before checking the advisory |

The default `hybrid_structured` path uses `TOP_K=20` for the BM25 and dense shortlist. RRF prioritizes candidates independently of the router. Version rules select all confirmed records, including matches outside the shortlist. The cross-encoder scores only those verified records. `--reranker none` keeps the order before that step. The RAG builds the complete cited list in code and can ask the LLM for a short summary. The original question is preserved when a prompt is built.

The router receives device names, aliases, groups and which products have known running versions when a Collector inventory is available. The application resolves the actual release from the selected service. A request such as "Which CVEs affect OpenSSH 9.8p1 and nginx 1.24.0?" needs two evidence sets. The current lookup accepts one target, so it returns `clarification_needed` before searching. Two distinct releases of one product behave the same way.

For generated prose, attach each citation after its CVE on the same line, before the next CVE. For example, `CVE-2024-0002 [S2], CVE-2024-0001 [S1]` is valid when each label points to the corresponding ID. Exchanging the labels invalidates both claims. The validator checks IDs, labels and supplied URLs. It does not establish the accuracy of every sentence in a summary.

Generation requests a JSON envelope with a separate `verdict`, `answer`, and `asserted_cves`. The API and CLI display the explanation as text; evaluation uses the explicit verdict rather than scanning recommendations for phrases such as “not affected.” Saved responses retain the raw model output and identify structured versus legacy text. Malformed JSON is an output error. Filtered CVEs/citations and conclusions that contradict a structured version decision remain available in the audit fields and do not count as correct abstentions.

`asserted_cves` contains CVEs identified or adjudicated in the answer, including explicit `not_affected` decisions. It excludes identifiers merely repeated as unconfirmed questions. A partial answer can retain assertions while its overall verdict is `insufficient_evidence`. For inventory and description tasks, the current evaluation convention uses `affected` to mean the requested CVE information was supplied; deployment applicability must be checked separately.

NVD exact-CPE query membership describes the saved NVD snapshot. It does not establish that every deployment of that version meets the CVE's platform or configuration conditions. When normalizing broad CPE records, unsupported logical or platform conditions are retained as limitations and do not become unconditional version rules. Existing processed snapshots need to be normalized and chunked again to include these safeguards; rebuild their matching vector index before serving the new snapshot.

## Inspect actual retrieval results

> Which OpenSSH advisory covers incomplete destination constraints for PKCS#11 keys in ssh-agent?

The parser identifies OpenSSH. With `top_k=5`, each search branch can supply up to 15 candidates. RRF keeps the five highest-ranked chunks after combining the two lists. [Retriever](retrieval/retriever.py)

```mermaid
flowchart LR
    Q["OpenSSH question"] --> B["BM25 on local chunks"]
    Q --> E["MiniLM query vector"] --> D["Qdrant cosine search"]
    B -->|Up to 15| R["RRF"]
    D -->|Up to 15| R
    R --> T["Top 5 chunks"]
```

| Rank | CVE | Section | RRF score |
| ---: | --- | --- | ---: |
| 1 | **CVE-2023-51384** | `overview` | 0.032787 |
| 2 | CVE-2023-38408 | `overview` | 0.032002 |
| 3 | CVE-2016-10009 | `overview` | 0.031498 |
| 4 | CVE-2023-28531 | `overview` | 0.030214 |
| 5 | CVE-2021-28041 | `overview` | 0.028439 |

### Try a version lookup from Python

With the [OpenSSH corpus prepared](../data_pipeline/README.md#openssh-example), inspect the route, the version decision, and the evidence sections directly.

```python
from rag.retrieval.retriever import Retriever

result = Retriever().search("Does CVE-2023-51384 affect OpenSSH 9.5p1?")
print(result.query.intent.value)
print([(match.version, match.status.value) for match in result.version_matches])
print([chunk.section for chunk in result.results])
```

Output on the frozen OpenSSH snapshot.

```text
vulnerability_check
[('9.5p1', 'affected')]
['overview', 'applicability']
```

## From evidence to an answer

For the version lookup above, the applicability chunk starts with a source label that the model can cite in its answer.

```text
[S2] CVE-2023-51384
Source: https://nvd.nist.gov/vuln/detail/CVE-2023-51384
```

NetVuln RAG checks citation labels before returning source URLs. [Example API response](../api/README.md#ask-a-question) · [Answer generation](generation/pipeline.py)

Run the [local walkthrough](../../evaluation/experiment_tools/README.md#trace-one-cve) to inspect the full parsed query, version decision, ranked chunks, and formatted evidence.

## Ask an OpenSSH question

Prepare the [OpenSSH corpus](../data_pipeline/README.md#openssh-example) and select an LLM in the [runtime configuration](../config/README.md). Run the following from the repository root.

```bash
python -m rag.generation.pipeline --provider groq --text "Is OpenSSH 9.5p1 affected by CVE-2023-51384?"
```

The CLI prints the answer and its sources.

Add `--stream` to display the model's raw draft as it arrives, then the final checked answer and sources. It works with each supported provider. The draft may include the structured JSON envelope; the final answer still undergoes CVE, citation and verdict checks.

```bash
python -m rag.generation.pipeline --provider groq --stream --text "Is OpenSSH 9.5p1 affected by CVE-2023-51384?"
```
