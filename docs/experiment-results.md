# Experiment results

## P0 development pilot

The [pilot report](../data/nt539/p0/) separates training-data changes from offline reward changes. An additional 18 updates on 144 varied examples improved P0 exact from 15/48 to 17/48 relative to the parent checkpoint, but recovered only 26/69 required IDs against the parent's 30/69. All models failed the six longest lists. Keep the parent adapter and enumerate matches with structured version rules. The full test split was held back.

## NT539 paired evaluation and routing

The [offline experiment pack](../data/nt539/) records 18/18 exact structured answers and 356/356 supported claim links against the draft Version Gold labels. The same unaided model abstained on all 18 questions. Neither branch asserted an ID absent from the global snapshot. The baseline has no ID-level denominator. The optional few-shot router matched 59/120 actions, up from 34/120 without examples, with only 6/26 device actions identified correctly.

## English retrieval on 21 December 2026

[Protocol and commands](evaluation.md) · [Questions and evidence labels](../data/benchmarks/retrieval-en/) · [Summaries and per-query ranks](../evaluation/results/retrieval-en/)

### Qdrant Cloud and the default retriever

The dedicated collection `nt539_minilm_128_20261221` contains 2,518 public NVD points encoded locally with MiniLM. The exact point count, canonical UUIDs, chunk IDs and content hashes matched the local index. This run used all 526 overview and 1,992 applicability chunks. The default application collection was left unchanged.

| Retrieval path | Hit@1 | Hit@5 | Chunk Recall@5 | MRR@10 |
| --- | ---: | ---: | ---: | ---: |
| MiniLM dense | 2/18 | 3/18 | 13.9% | 0.138 |
| BM25 | 5/18 | 13/18 | 60.2% | 0.444 |
| BM25 + MiniLM RRF | 6/18 | 12/18 | 55.6% | 0.473 |
| Default retriever | 9/18 | 17/18 | 91.7% | 0.699 |

The default path found all six detail and all six affected-range targets in the top five. All six range questions had an overview ahead of the rule. A top-one context would lose the expected rule in every case. Keep the exact-ID route and prioritize applicability for range questions. Among six topic questions, BM25 hit four, dense hit three and RRF hit five.

The only default miss was “Which bind advisories concern CPU utilization?” The gold terms matched CVE-2023-50387 and CVE-2023-50868. Rank one, CVE-2026-11605, explicitly discusses excessive CPU time during DNSSEC validation. That wording fell outside the label generator. The score above preserves the original labels. A human-reviewed paraphrase set would give a stronger relevance test. The default path uses local exact matching for CVE details, so 17/18 measures the combined retriever.

### English semantic ranking

The offline run used 526 overviews, known product filters and the unchanged query. The 34 test questions cover 17 topics with two phrasings per topic. RRF combines BM25 and the named dense encoder. The mMiniLM cross-encoder reranks ten candidates. These are evidence metrics, separate from answer accuracy.

| Method | Dev Recall@5 (18) | Test Recall@5 (34) | Test Recall@10 | Test MRR@10 |
| --- | ---: | ---: | ---: | ---: |
| BM25 | 80.6% | 82.4% | 91.2% | 0.630 |
| MiniLM dense | 61.1% | 58.8% | 67.6% | 0.422 |
| MiniLM RRF | 80.6% | 82.4% | 91.2% | 0.603 |
| MiniLM RRF + mMiniLM | 83.3% | 91.2% | 91.2% | 0.838 |
| BGE-M3 dense | **91.7%** | 85.3% | 88.2% | 0.745 |
| BGE-M3 RRF | 86.1% | 94.1% | 100% | 0.793 |
| BGE-M3 RRF + mMiniLM | 88.9% | **97.1%** | 100% | **0.880** |

**Where fusion helps.** BGE-M3 RRF gained four test questions over BM25 and three over BGE-M3 dense, with zero losses against either on Recall@5. For the SSH01 keepalive question, neither branch placed the relevant passage in its first ten. Both contributed through the 30-candidate lists, bringing it to fifth after fusion. The cross-encoder moved it back to sixth while rescuing two other questions. For the NS01 question about expired DNS answers, BM25 missed the first ten, BGE-M3 dense placed CVE-2023-5679 first, RRF fourth and reranking second.

**Decision.** Keep exact and structured lookup. BGE-M3 dense led on development, while fusion with reranking led on the inspected test subset. Validate the latter on fresh topic families, measure latency and build a separate BGE-M3 index before considering a serving change. MiniLM RRF tied BM25 on semantic Recall@5 and lost to BM25 on the mixed cloud benchmark. Hybrid gains depend on the encoder and task.

### Earlier bilingual comparison

The archive used 36 development and 68 test questions across the same 26 topic families. On the same 68 test questions, splitting the 322 original descriptions into 526 token-safe overviews moved Recall@5 from 66.2% to 72.1% for BM25, 58.1% to 51.5% for MiniLM dense and 75.0% to 72.1% for MiniLM RRF. The older BGE-M3 dense run scored 85.3%. A 17-question subset moved from 70.6% to 82.4% after cross-encoding. Language mix and sample size changed in the new English experiment. Compare methods within each table.

## Generation data and RL v3

The [automated audit](../evaluation/results/retrieval-en/generation_audit.json) inspected the original frozen pool of 183 cases, including 129 training candidates, 14 development cases and 40 test cases. The SFT notebook separately samples up to 96 training rows. The historical English subset has 87/7/20 cases. It was extracted for analysis after training.

* All 183 IDs are unique. The audit found no invalid host, source-label, prompt or abstention links. No exact prompts, families or gold CVE IDs crossed splits. These checks cannot establish that the underlying verdict is factually correct.
* Eight evidence CVEs recur between training and test, with zero test gold IDs in training evidence. Development evidence contains three test targets, CVE-2023-50868, CVE-2023-51384 and CVE-2024-6387. The next generator removes such distractors before training and selection.
* 74/129 training candidates include mock evidence. 138/160 training evidence items and 53/89 test items lack chunk IDs, including manually constructed rules. Keep synthetic IDs out of production and global hallucination scoring. Preserve the original URL and add a stable record or rule ID for generated evidence.
* Mining tested 23 candidates and kept eight with varied rewards, six in English. All eight resolve to training parents after citation remapping. Three cited NVD excerpts were shortened from 580 to 330 characters. The revised notebooks keep cited text, trim distractors first and fail if required evidence cannot fit.
* Eight of eight GRPO groups and seven of eight RLOO groups had varied rewards during training. No completion was clipped. SFT, GRPO and RLOO each achieved 27/40 exact matches and 14/20 on the English subset. Development selected the SFT parent. These scores predate the data fixes.

The [English Kaggle pilot](../data/nt539/README.md#kaggle-generation-pilot) uses a separate 1,200-row suite with false premises, boundary pairs and insufficient evidence. Both adapters reached 75/96 strict test matches. The SFT adapter won validation by one question. Independent review of the synthetic labels remains valuable.

## Historical QA100 v3 on Kaggle, 12 December 2026

[Notebook](https://www.kaggle.com/code/phanmnhtn/netvuln-qa100-v3-full-20261212) · [Run manifest](../.kaggle-outputs/qa100-v3-full-20261212/qa100-v3-results/manifest.json) · [Per-question outputs](../.kaggle-outputs/qa100-v3-full-20261212/qa100-v3-results/results.jsonl) · [Report](../.kaggle-outputs/qa100-v3-full-20261212/qa100-v3-results/report.json)

Qwen3-4B-Instruct-2507, MiniLM and `hybrid_structured` completed 258/258 attempts on a T4 with mock inventory and the independent NVD corpus. The NVD-only group passed 104/177 questions and 6/16 complete cases (A06, A11, B04, B05, B07 and B08). The vendor-dependent group passed 0/81 questions and 0/7 cases. NVD-only version checks passed 360/360 and missing-CPE candidate checks passed 162/210, with 48 missing fields. Eight comparable cases were consistent across paraphrases.

There were 158 answered, 80 insufficient-evidence and 20 error responses. All 20 errors came from asserted IDs missing from answer prose. The 181 model calls used 181,753 input and 29,010 output tokens. Mean latency was 12.79 s, p95 was 40.19 s, and total model time was 38 min 36 s. All calls reported stop. Time to first token was unmeasured.

| Failure | Observed behavior |
| --- | --- |
| B01–B03 | 29/33 fleet requests skipped device resolution, four were ambiguous. |
| A01-G03, A03-G02 | Release phrasing bypassed version parsing, reducing each case to 11/12. |
| A02, A04, A10 | All 36 responses abstained where gold expected an unaffected verdict. |
| B06, B09 | Component or module settings were decisive. Version matching alone missed these distinctions. |
| A05 | The expected source conflict required evidence beyond NVD and a distinct conflict status. |
| C02-G01 | A rubric regex misread uncertainty as a patch claim. The published score retains this error. |

The [preflight](../artifacts/evaluation/qa100-v3-full-preflight-20261212/report.json) exercised all questions with a generation probe. Quality scores come from the full model run.

## Version Gold pilot, 11 December 2026

[Notebook](https://www.kaggle.com/code/phanmnhtn/netvuln-independent-kb-20261211) · [Pilot report](../.kaggle-outputs/independent-kb-20261211/independent-kb-results/report.json)

All modes used Qwen3 and the same NVD KB on 18 questions covering nine version, year or severity cases.

| Mode | Recall@30 | Macro-F1 | Required CVEs asserted with correct links | Mean LLM time |
| --- | ---: | ---: | ---: | ---: |
| `vector_only` | 27.3% | 5.6% | 2/356 | 37.38 s |
| `hybrid_cpe` | 100% | 39.2% | 21/356 | 67.12 s |
| `hybrid_structured` | 100% | 100% | 356/356 | 3.04 s |

The denominator includes required CVE occurrences even when generation failed. Structured mode builds the complete list and citations in code. These runs all use retrieval. The later [paired comparison](../data/nt539/README.md#paired-answer-benchmark) adds the unaided model and dated global catalog.
