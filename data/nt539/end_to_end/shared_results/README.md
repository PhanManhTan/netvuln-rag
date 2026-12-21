## Recorded Kaggle results

This summary was regenerated offline from the downloaded predictions. The model columns precede backend fallback.

### Application including scope controls

| Condition | Exact | Accuracy | Strict | Citation precision | Citation coverage | Catalog misses / IDs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| LLM only | 1/39 | 2.56% | 1/39 | 0.00% | 0.00% | 32/410 |
| RAG + LLM | 12/39 | 30.77% | 12/39 | 100.00% | 4.26% | 0/25 |
| RAG + SFT | 15/39 | 38.46% | 15/39 | 67.17% | 22.66% | 0/204 |
| RAG + SFT + GRPO | 15/39 | 38.46% | 15/39 | 60.91% | 20.44% | 0/203 |

### Answerable application lists

| Condition | Exact | Accuracy | Strict | Citation precision | Citation coverage | Catalog misses / IDs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| LLM only | 0/27 | 0.00% | 0/27 | 0.00% | 0.00% | 21/157 |
| RAG + LLM | 0/27 | 0.00% | 0/27 | 100.00% | 4.26% | 0/25 |
| RAG + SFT | 3/27 | 11.11% | 3/27 | 67.17% | 22.66% | 0/204 |
| RAG + SFT + GRPO | 3/27 | 11.11% | 3/27 | 60.91% | 20.44% | 0/203 |

The common backend got 39/39 statuses and confirmed sets right. It returned 587/587 required cited occurrences, with 257 candidate occurrences kept separate. The generator can omit a match even after retrieval found it.

Greenbone is deferred. No scanner score is included.

### Format-independent check after the run

Count raw ID mentions regardless of JSON validity, including identifiers in URLs. A mention alone does not prove an assertion or a correct citation.

| Arm | Valid envelopes / 27 | Exact ID sets / 27 | Matching IDs / 587 | Extra IDs | Recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| LLM only | 8 | 0 | 0 | 157 | 0.00% |
| RAG + LLM | 4 | 1 | 25 | 0 | 4.26% |
| RAG + SFT | 24 | 3 | 204 | 0 | 34.75% |
| RAG + SFT + GRPO | 24 | 3 | 203 | 0 | 34.58% |

### Order-independent affected CVEs

Only the unique IDs in affected_cves count here. A missing or unreadable array recovers no IDs. Source labels and the answer text are scored separately.

| Arm | Exact sets / 27 | Correct IDs / 587 | Missed IDs | Extra IDs | Recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| LLM only | 0 | 0 | 587 | 16 | 0.00% |
| RAG + LLM | 0 | 6 | 581 | 0 | 1.02% |
| RAG + SFT | 3 | 189 | 398 | 0 | 32.20% |
| RAG + SFT + GRPO | 3 | 189 | 398 | 0 | 32.20% |
