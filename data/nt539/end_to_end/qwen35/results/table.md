## Order-independent CVE recovery

The 27 answerable questions require 587 ID occurrences across lists. Each list is a set. Order and duplicates have no effect here. Unreadable affected_cves arrays earn zero hits. Raw mentions include IDs anywhere in a reply and carry no implication of a correct claim.

| Condition | Exact sets | Declared hits | Recall | Extra IDs | Raw hits | Correctly cited claims |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| LLM only | 0/27 | 0/587 | 0.00% | 0 | 0/587 | 0/587 |
| RAG + LLM | 23/27 | 569/587 | 96.93% | 0 | 569/587 | 569/587 |
| RAG + SFT | 25/27 | 575/587 | 97.96% | 0 | 575/587 | 575/587 |
| RAG + SFT + GRPO | 25/27 | 575/587 | 97.96% | 0 | 575/587 | 575/587 |

## Recorded Kaggle results

This summary was regenerated offline from the downloaded predictions. The model columns precede backend fallback.

### Application including scope controls

| Condition | Exact | Accuracy | Strict | Citation precision | Citation coverage | Catalog misses / IDs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| LLM only | 4/39 | 10.26% | 4/39 | undefined | 0.00% | 0/0 |
| RAG + LLM | 35/39 | 89.74% | 35/39 | 100.00% | 96.93% | 0/569 |
| RAG + SFT | 37/39 | 94.87% | 37/39 | 100.00% | 97.96% | 0/575 |
| RAG + SFT + GRPO | 37/39 | 94.87% | 37/39 | 100.00% | 97.96% | 0/575 |

### Answerable application lists

| Condition | Exact | Accuracy | Strict | Citation precision | Citation coverage | Catalog misses / IDs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| LLM only | 0/27 | 0.00% | 0/27 | undefined | 0.00% | 0/0 |
| RAG + LLM | 23/27 | 85.19% | 23/27 | 100.00% | 96.93% | 0/569 |
| RAG + SFT | 25/27 | 92.59% | 25/27 | 100.00% | 97.96% | 0/575 |
| RAG + SFT + GRPO | 25/27 | 92.59% | 25/27 | 100.00% | 97.96% | 0/575 |

The common backend got 39/39 statuses and confirmed sets right. It returned 587/587 required cited occurrences, with 257 candidate occurrences kept separate. The generator can omit a match even after retrieval found it.

Greenbone is deferred. No scanner score is included.

Exact answer accuracy requires the verdict and ID sets to agree with the gold claims and prose. Strict accuracy adds correct citations and an unclipped answer. The 12 controls can pass via a backend gate. Catalog misses count raw IDs absent from the frozen 450,599-ID catalog. The catalog includes rejected records. Zero misses do not guarantee factual answers.

Across 16 groups of four samples, 7 produced an update, 2 included a truncated sample and 7 remaining groups had constant rewards. On 27 greedy list replies, mean P0 reward went from 0.9617 to 0.9617. It improved on 0, tied on 27 and declined on 0. These reused development questions do not measure generalization.
