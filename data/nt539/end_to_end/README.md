# NT539 | One end-to-end evaluation

Run `python scripts/fetch_data.py` from the project root once to restore the [pinned dataset](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539). Paths to data files below refer to the restored checkout.

[Shared Qwen3.5-2B evaluation](qwen35/) used one base for routing and generation. On 27 answerable lists, RAG recovered 569/587 CVE occurrences. SFT and GRPO each recovered 575/587 with 25 complete lists, 575 correct citations and 37/39 exact answers including controls. Seven GRPO updates left greedy answers unchanged. Both incomplete lists involved BIND. The 27 questions cover nine distinct reference sets. [Inspect the scores](qwen35/results/table.md).

[Open the notebook](nt539_evaluation.ipynb) | [Private Kaggle run](https://www.kaggle.com/code/sukemcute/netvuln-nt539-end-to-end-20261221) | [Shared-model results](shared_results/summary.json) | [Original results](results/summary.json) | [Per-answer scores](results/graded.jsonl) | [Retrieval trace](results/retrieval.jsonl)

## Shared Qwen2.5 follow-up

[Version 2 tables](shared_results/) | [Predictions](shared_results/rag_sft.jsonl) | [Reward replay](shared_results/reward_audit.json) | [Changes in routing](shared_results/route_changes.json)

The second Kaggle run used a single Qwen2.5-1.5B-Instruct instance for both routing and generation. The base checkpoint routed all 39 cases once. The answer conditions shared those decisions and used the appropriate adapters only after the two base runs. The new prompt states that answer is a plain string and both CVE fields are arrays of unique strings. It includes a positive JSON example with placeholders. The original prompt already specified the four keys, verdicts, evidence and citation format, but left the type of answer implicit. See [the prompt in generate.py](generate.py).

We reused the application questions for diagnosis. The optional 96-question diagnostic was not rerun. Fifteen raw routing actions changed. All final statuses, versions, ordered citations and pending candidates remained identical. This rules out different retrieved lists as the reason for the observed changes. The application questions and templates are familiar to the experimenters, so this comparison cannot establish generalization.

### Which CVEs did the model declare?

The primary ID-only measure uses the **set** of unique IDs in the parseable affected_cves field. It ignores ordering, duplicate IDs, the prose and citation sequence. An unreadable field yields zero recovered IDs. Exact sets have neither extras nor omissions. The stricter answer contract is scored separately and can reject duplicates. A raw mention can occur in a URL or a correction without declaring that a release is affected.

| Version 2, 27 answerable lists | Exact declared sets | Declared IDs recovered | IDs found anywhere in output | Correctly cited claims |
| --- | ---: | ---: | ---: | ---: |
| LLM only | 0/27 | 0/587 | 0/587 | 0/587 |
| RAG + LLM | 0/27 | 6/587 | 25/587 | 25/587 |
| RAG + SFT | 3/27 | 189/587 | 204/587 | 133/587 |
| RAG + SFT + GRPO | 3/27 | 189/587 | 203/587 | 120/587 |

Ordering a list differently costs nothing. A source label is a pointer into the supplied evidence. On openssh-release both adapters declared the same 12 of 30 required IDs. SFT cited CVE-2026-106552 as [S7]. GRPO used [S12], which identifies CVE-2026-106584. The ID still earns credit in the set metric. The wrong source loses citation credit. This was the only changed generated list among the 27. SFT had 13 correct links on this question and GRPO had zero. Changing the order of the *input evidence* might affect generation and was not tested here.

### Why did raw recall fall after tuning?

In version 1, the 69.68% and 38.16% results counted any ID in the text. In the declared field, the base RAG condition recovered 81/587 and the tuned arms recovered 20/587. The original 1,008 training targets contained at most three affected IDs. Only 18 of the 144 continuation targets had more than three, and the largest contained 12. In this application run 23/27 answerable questions required more than 12. Training also mixed positive and negative evidence while the application supplies already verified lists. These differences are plausible contributors. The experiment does not isolate their causal effects.

The new prompt improved valid full envelopes from 0 to 24 out of 27 for both adapters. Each recovered 189 declared IDs. The base RAG arm instead returned out_of_scope in 22 parseable JSON objects, often with an empty answer. Its 100% link precision covers only 25 of 587 required claims. Use the complete backend list and links for release inventories.

### What reward did GRPO optimize?

The environment here is a single question with fixed inventory, evidence, expected IDs and any required correction. [The reward](../../../training/p0_reward.py) adds 0.20 for the verdict, 0.20 for exact sets, up to 0.20 for overlap, up to 0.25 for correct citation coverage and 0.15 for required correction checks. It subtracts up to 0.35 for omissions, with separate penalties for wrong selections, bad references, unsupported IDs and wrong corrections. Malformed JSON receives -1. The score is clipped to [-1, 1]. This environment does not call a live scanner or retriever during training.

Each of 16 prompts generated four completions. Within-group standardized rewards supplied the advantage. Thirteen groups yielded updates. The pilot used no separate reference-policy KL term. Two groups trained the long-list family. On the 12-ID prompt, no rollout recovered more than three matches. A relatively better partial answer can receive positive advantage even when every sample is incomplete.

[Offline replay](reward_audit.py) verified all 64 logged training rewards. The following results rescore greedy outputs with the same function. They are separate from sampled training rewards. The application comparison uses the verified-list scenario and the original per-question labels.

| Paired evaluation | Mean SFT reward | Mean GRPO reward | Better / tied / worse |
| --- | ---: | ---: | ---: |
| 48 development prompts | 0.321677 | 0.315369 | 0 / 47 / 1 |
| 96 fixed-evidence diagnostics from version 1 | 0.776042 | 0.776042 | 0 / 96 / 0 |
| 27 answerable lists from version 2 | 0.041305 | 0.009515 | 0 / 26 / 1 |

Both tuned arms had the same affected-ID recall in version 2. GRPO had lower citation coverage and mean reward. The one changed answer is too little evidence to conclude that GRPO generally harms performance. Keep SFT for this comparison.

## Version 1 results with the earlier prompt

This summary was regenerated offline from the downloaded predictions. The model columns precede backend fallback.

### Application including scope controls

| Condition | Exact | Accuracy | Strict | Citation precision | Citation coverage | Catalog misses / IDs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| LLM only | 3/39 | 7.69% | 3/39 | 0.00% | 0.00% | 10/46 |
| RAG + LLM | 12/39 | 30.77% | 12/39 | 0.00% | 0.00% | 0/409 |
| RAG + SFT | 12/39 | 30.77% | 12/39 | 7.89% | 1.02% | 0/224 |
| RAG + SFT + GRPO | 12/39 | 30.77% | 12/39 | 7.89% | 1.02% | 0/224 |

### Answerable application lists

| Condition | Exact | Accuracy | Strict | Citation precision | Citation coverage | Catalog misses / IDs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| LLM only | 0/27 | 0.00% | 0/27 | 0.00% | 0.00% | 7/31 |
| RAG + LLM | 0/27 | 0.00% | 0/27 | 0.00% | 0.00% | 0/409 |
| RAG + SFT | 0/27 | 0.00% | 0/27 | 7.89% | 1.02% | 0/224 |
| RAG + SFT + GRPO | 0/27 | 0.00% | 0/27 | 7.89% | 1.02% | 0/224 |

The common backend got 39/39 statuses and confirmed sets right. It returned 587/587 required cited occurrences, with 257 candidate occurrences kept separate. The generator can omit a match even after retrieval found it.

### Fixed-evidence generation diagnostic

| Condition | Exact | Accuracy | Strict | Citation precision | Citation coverage | Catalog misses / IDs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| LLM only | 0/96 | 0.00% | 0/96 | 0.00% | 0.00% | 2/91 |
| RAG + LLM | 11/96 | 11.46% | 0/96 | 0.00% | 0.00% | 0/139 |
| RAG + SFT | 72/96 | 75.00% | 71/96 | 89.74% | 93.33% | 0/78 |
| RAG + SFT + GRPO | 72/96 | 75.00% | 71/96 | 89.74% | 93.33% | 0/78 |

Greenbone is deferred. No scanner score is included.

### Format-independent check after the run

The application prompt specified arrays for the two ID fields but left the type of answer implicit. The original scorer expects a nonempty string. All 27 list replies from each RAG condition failed the envelope check. Several use arrays of objects. The original scores above are unchanged.

The table counts raw ID mentions regardless of JSON validity. It includes identifiers in URLs and does not establish whether the model actually asserted a claim or linked it correctly.

| Arm | Valid envelopes / 27 | Exact ID sets / 27 | Matching IDs / 587 | Extra IDs | Recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| LLM only | 7 | 0 | 0 | 31 | 0.00% |
| RAG + LLM | 0 | 12 | 409 | 0 | 69.68% |
| RAG + SFT | 0 | 1 | 224 | 0 | 38.16% |
| RAG + SFT + GRPO | 0 | 1 | 224 | 0 | 38.16% |

## What is compared?

All four conditions use Qwen2.5-1.5B-Instruct and the same case IDs. This notebook evaluates existing weights. No training, checkpoint selection or reward tuning takes place during evaluation.

| Arm | Evidence and decision process | Generator |
| --- | --- | --- |
| LLM | Question and synthetic observation when present. No advisory excerpts or scope gate. | Base |
| RAG + LLM | Router, scope checks, hybrid ranking, version rules and verified links | Base |
| RAG + SFT | Same RAG inputs | Prior 1,008-example SFT merged into the base, then the rank-8 SFT delta from 144 examples |
| RAG + SFT + GRPO | Same RAG inputs | Same rank-8 delta after 13 GRPO updates |
| Greenbone | Deferred by request. A real matched export is unavailable. | No score |

The notebook starts with the frozen index and synthetic questions. Version 2 uses the same Qwen2.5 checkpoint for both tasks. Version 1 used Qwen3.5-2B routing with constrained JSON and a reduced inventory. It rebuilds Qdrant in memory, executes the application parser and scope checks, and fuses BM25 and MiniLM results using reciprocal rank. MiniLM document and query embeddings are precomputed. Each question uses top-k 20. The backend examines all eligible version rules, keeps the source URLs of matching records and separates unverified candidates. The generator receives the complete confirmed list, with no candidates mixed in. Raw predictions and the common backend output are recorded separately.

Generation uses greedy decoding with seed 539. The maximum output is 1,600 tokens for application questions and 320 for shorter diagnostics. Both tuned checkpoints use the prior SFT parent. The base comparisons finish before any adapter is loaded. See [model and adapter identifiers](results/run.json).

## Two separate denominators

**Application.** There are [18 release questions](../qa/questions.jsonl) covering nine release and filter combinations, plus [21 scope controls](../qa/controls.jsonl). The three products are OpenSSH, BIND and nginx. Nine controls are answerable. Six should be rejected and six lack a running version. Across the 27 answerable questions the gold contains 587 CVE occurrences, counting a CVE again on another question. The RAG gate can handle refusals without calling the generator. The lists-only slice isolates performance on answerable requests.

**Generation diagnostic.** The [96 test questions](../training/test.jsonl) span eight CVE families. The three evidence-conditioned arms receive the same prewritten snippets. The baseline receives the question and any synthetic observation, with the excerpts removed. This comparison does not exercise search or routing. The split was examined in previous experiments. Related wording and repeated releases limit generalization. No final score combines the 39 and 96 cases.

## Metric definitions

- **Answer accuracy** requires a valid verdict, exact affected and asserted sets, and exactly the required CVE IDs in the prose and raw response. A correctly gated refusal is scored by status. This metric checks the structured claim and ID fields. It does not independently assess every prose correction.
- **Strict pass** also checks all source bindings and requires an unclipped answer. An exact, properly empty refusal needs no link.
- **Citation precision** counts correct links divided by all attempted links. A valid pair uses the right local source label or a direct NVD detail URL for that ID. **Citation coverage** counts distinct required IDs with a correct citation per question, divided by required claims. A response with no citations cannot gain coverage on a positive case.
- **Catalog miss rate** counts distinct raw IDs absent from the frozen 20 December 2026 CVE List per answer, divided by all raw ID occurrences deduplicated per answer. Even malformed JSON is scanned. The catalog includes rejected records. An ID in the catalog can still be incorrect for the requested release. A null denominator means undefined.
- **Verified backend** checks the common status, complete confirmed set and canonical NVD URLs. The pending candidates are reported separately. The generator receives the verified set, so the backend number cannot be attributed to any adapter.

## Reproducibility

Run from the project root with Python 3.10 or later for offline scoring.

```sh
python data/nt539/end_to_end/test_scoring.py
python data/nt539/end_to_end/score.py
python data/nt539/end_to_end/import_run.py
python data/nt539/end_to_end/reward_audit.py
```

The [input archive](frozen-input.zip) contains selected application modules, the snapshot manifest, 322 NVD records, 2,518 chunks and vectors, cached query embeddings, the frozen catalog, synthetic inputs and the grading labels. It contains no model weights, credentials or real network inventory. Only the scoring stage reads application gold. The historical demo fixture is unused. The files under results retain model outputs for offline review.

For a GPU rerun, `prepare.py` restores the archived package under artifacts/nt539-public/end-input. Upload that folder as a private dataset. The `--rebuild` option instead regenerates the input from local model caches and the processed snapshot. Run `build.py` after rebuilding to pin the new archive digest. Attach the two datasets and the parent SFT kernel identified in [kernel-metadata.json](kernel-metadata.json). Authorized access to those private weights is required. The notebook needs internet access for model downloads and package installation. Run all cells in order. Version 2 runs both tasks in a single Python process. Set APPLICATION_ONLY to False to include the 96 diagnostic cases.

The final two cells are an offline follow-up added after downloading the Kaggle outputs. They preserve the original scores and measure raw ID coverage. Run import_run.py with a shared-model Kaggle output directory to verify a new run and refresh shared_results. The original results directory remains frozen. Run reward_audit.py --write to refresh the paired reward comparison after an import.

The real scanner comparison remains separate. The [local input check](aws_check.json) found no matching Greenbone XML. Source files for the notebook are [retrieve.py](retrieve.py), [generate.py](generate.py) and [score.py](score.py).
