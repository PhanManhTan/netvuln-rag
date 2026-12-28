# Results

## Language model alone, RAG and fine-tuning

All conditions use Qwen3.5-2B and the same 282 questions, half English and half Vietnamese. An answer is exact when its verdict and its full list of CVEs are both correct.

| Condition | Exact answers | Expected CVEs found | CVE IDs that do not exist |
| --- | ---: | ---: | ---: |
| LLM | 10/282 (3.5%) | 0.0% | 838 |
| RAG | 245/282 (86.9%) | 84.0% | 0 |
| **RAG + SFT** | **254/282 (90.1%)** | **94.5%** | **0** |
| RAG + SFT + GRPO | 254/282 (90.1%) | 94.5% | 0 |

- **RAG makes the largest difference.** Without evidence, the model answers almost nothing correctly and invents CVE IDs.
- **SFT fixes how the model writes the answer.** It fixed all nine RAG errors caused by the model: skipped CVEs, invalid JSON and one cut-off list. No correct answer was lost.
- **GRPO adds nothing after SFT.** It gave the same 282 answers, word for word. In training, 954 of 960 sampled answers already earned the full reward, so there was almost nothing left to learn. We recommend RAG + SFT.
- **The remaining 28 errors are all RouterOS.** NVD attaches conditions such as `software_edition=ltr` to some rules. The question does not state the edition, so the application lists those CVEs for review and leaves them out of the confirmed answer. More training cannot fix this.

The nine fixed questions come from four releases and include English and Vietnamese versions of the same question. They show an improvement on this test set, not on every product. "Do not exist" means that an ID is missing from a frozen list of 450,599 CVEs.

The three RAG conditions ran on an RTX 4060 Ti on 27 December 2026.

## Comparison with Greenbone

[Greenbone](https://greenbone.github.io/docs/latest/) is a network scanner. We set up a network system of three machines, scanned it once and compared both systems with advisories from each vendor. The reference has 207 machine and CVE pairs: 94 affected and 113 not affected.

| Machine | Affected CVEs | RAG found | RAG false alarms | Greenbone found | Greenbone false alarms |
| --- | ---: | ---: | ---: | ---: | ---: |
| nginx 1.24.0 | 36 | **29** | 0 | 3 | 0 |
| BIND 9.18.19 | 42 | **17** | 0 | 14 | 1 |
| OpenVPN 2.6.8 | 16 | **12** | 5 | 0 | 0 |
| **Total** | **94** | **58 (61.7%)** | **5** | **17 (18.1%)** | **1** |

The Greenbone column includes its low-confidence results. At its default confidence filter (70%), it reported none of the 94.

| Question type | Questions | RAG F1 | Greenbone F1 |
| --- | ---: | ---: | ---: |
| List the CVEs for a release or device | 12 | **0.739** | 0.304 |
| Filter by publication year | 18 | **0.744** | 0.306 |
| Filter by severity | 16 | **0.579** | 0.306 |
| Correct a wrong version in the question | 12 | **0.756** | 0.185 |
| List the CVEs for the whole network | 2 | **0.739** | 0.304 |
| Does CVE X affect device Y? | 120 | 0.033 | **0.229** |
| Which devices have CVE X? | 60 | 0.000 | **0.400** |

F1 combines the share of reported CVEs that are correct with the share of expected CVEs that are found.

- **RAG finds more CVEs for a known version.** It still misses 36 of 94, mostly BIND CVEs that are not in the index.
- **RAG is weaker on questions about one CVE.** It often withholds an answer because the model left out a source label, and it does not yet search the inventory by CVE.
- **This is a small test.** It covers one scan of three machines with software built from source and the free Greenbone feed. Greenbone may do better on software installed from Linux packages. The two systems also work differently: Greenbone probes machines, while NetVuln reads the version from an inventory.

## Retrieval experiments

The [bilingual study](evaluation.md#bilingual-embedding-and-routeros-study) covers all six products and 349 public NVD records. We chose **multilingual E5-base, 256 tokens, hybrid retrieval at K=20 and cross-encoder reranking**. We selected token budgets on Dev and evaluated each locked profile on the same questions.

| Encoder and tokens | First correct document | Recall@5 | CVEs in top 20 before matching | Exact answers after matching |
| --- | ---: | ---: | ---: | ---: |
| MiniLM 128 | 69/84 | 97.02% | 764/1,636 | 166/186 |
| **E5-base 256** | **73/84** | 96.43% | **810/1,636** | 166/186 |
| BGE-M3 384 | 72/84 | **98.21%** | 746/1,636 | 166/186 |

**Document search.** The 84 questions cover 42 topics in English and Vietnamese. All three profiles ranked the right document first on 40/42 English questions. E5-base led on Vietnamese with 33/42, one more than BGE-M3. With the same E5-base chunks, BM25 and hybrid each scored 62/84 before reranking. [Compare token budgets](../evaluation/notebooks/embedding/embedding-chunks.ipynb) and [inspect the rankings](../evaluation/notebooks/embedding/embedding-search.ipynb).

**How the comparison was run.**
1. **Freeze labels first.** The [question builder](../evaluation/datasets/bilingual.py) fixes every question and expected CVE ID before any retrieval. Each product contributes ten topics, and each topic has one English and one Vietnamese question.
2. **Split by group.** Topics are split into Dev and Test by a fixed hash (seed 539). Both languages of a topic stay on the same side.
3. **Lock settings on Dev.** Dev picks each encoder's chunk size: 128, 256, 384 or 512 tokens. E5-base scored 29, **31**, 30 and 30 first-correct documents on 36 Dev questions, so 256 was locked. No model weights are trained.
4. **Score the locked profiles on Test.** Each profile then runs once on the same 84 Test questions, using hybrid search at K=20 and cross-encoder reranking. The search knows the product and ranks overview chunks.
   - First correct document (Hit@1) asks whether an expected ID is ranked first.
   - Recall@5 averages the share of each question's expected IDs found in the top five.
   - The application columns replay 186 Test questions through the full version matcher.

Method details: [evaluation guide](evaluation.md#how-labels-and-scores-are-built).

**Why E5-base.** All three encoders are multilingual, so bilingual support alone does not decide the choice. The measurements do:
- E5-base ranked the right document first most often (73/84). Its lead comes from Vietnamese questions (33/42 vs 32/42 for BGE-M3). All three scored 40/42 in English.
- It placed the most expected CVEs in the top 20 before matching: 810/1,636, against 746 for BGE-M3 and 764 for MiniLM. Reranking and citation work from this pool.
- It is smaller than BGE-M3, which matters because the chunks are at most 256 tokens. Sizes come from the pinned model files:

| Encoder | Parameters | Vector size | Max input tokens |
| --- | ---: | ---: | ---: |
| MiniLM | 118M | 384 | 128 |
| E5-base | 278M | 768 | 512 |
| BGE-M3 | ≈568M | 1,024 | 8,192 |

The BGE-M3 count is estimated from its FP32 weight file. BGE-M3's long input is not used at this chunk size. Speed was not measured.

The limits are just as clear:
- E5-base leads BGE-M3 by a single question.
- BGE-M3 has the higher Recall@5.
- After version matching, all three reach **166/186** exact answers, because version lists check every eligible record instead of the top K.

The encoder therefore changes which documents are retrieved and cited, not which CVEs are confirmed.

**Version lists.** All three profiles returned the same exact-answer score after checking every eligible record. Each produced 1,550 correct links out of 1,550 confirmed citations. Another 86 of the 1,636 expected CVE occurrences required more evidence. The [application experiment](../evaluation/notebooks/embedding/embedding-application.ipynb) used 138 list questions and 48 controls with a deterministic renderer.

**RouterOS.** Across six releases, 74 of 126 CVE and release pairs matched the version rules. The other 52 now appear with source links and unresolved conditions. For RouterOS 7.12, the user sees six version matches and three entries for review. [Inspect the conditions](../evaluation/notebooks/embedding/routeros-review.ipynb) or read the [decision notes](decisions.md).

<details>
<summary>Earlier experiments on English ranking and version matching</summary>

These experiments use two frozen NVD datasets. The first experiment covers all six products in [products.json](../src/config/products.json). The other two use the December 11 snapshot of **322 records** for OpenSSH, BIND and nginx. The questions and scoring rules differ, so compare methods within each table.

### 1. Which method ranks the source document first?

The [catalog notebook](../evaluation/notebooks/catalog-validation/catalog-validation.ipynb) searches **649 description chunks** from **349 records** across OpenSSH, BIND, nginx, OpenVPN Community, FortiOS and MikroTik RouterOS. [Download the public NVD files, records, chunks and questions](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539/tree/1b21c0ac450cbc7538d40f4b6e2dabf973794c76/catalog-v1).

Qwen3.5-2B drafted one English question per record before indexing. Six pairs had identical wording, leaving **343 distinct questions**. Either source counts as a hit for those pairs. Search sees just the product and question, with no CVE ID. After ranking up to 20 chunks, each document keeps its first position among distinct documents.

| Search method | First correct | Hit@1 | Hit@5 | MRR@5 | Hit@1, equal product weights |
| --- | ---: | ---: | ---: | ---: | ---: |
| BM25 | **312/343** | **90.96%** | **99.71%** | **0.946** | **91.33%** |
| Hybrid | 285/343 | 83.09% | 97.38% | 0.888 | 84.83% |
| Hybrid + rerank | 268/343 | 78.13% | 93.88% | 0.840 | 79.66% |
| BM25 + rerank | 267/343 | 77.84% | 95.04% | 0.842 | 79.30% |
| Dense + rerank | 267/343 | 77.84% | 91.55% | 0.830 | 79.78% |
| Dense | 226/343 | 65.89% | 84.84% | 0.732 | 69.23% |

**BM25 ranked the source first most often.** Hit@1 counts correct first results. Hit@5 allows five distinct documents. MRR@5 gives more credit for earlier matches. Reranking corrected 24 hybrid misses and displaced 41 correct first results, a net loss of 17. Dense search gained 41 correct first results after reranking.

These questions can repeat terms and version strings from the original descriptions, which can favor BM25. The expected source is known, but other documents may also be relevant. The next experiment tests whether search retrieves a specific passage on independently reviewed questions.

### 2. Can search find the right passage?

The [ranking notebook](../evaluation/notebooks/ranking-validation/ranking-validation.ipynb) compares six methods on the same 526 description chunks. Each of 26 topics has two phrasings, giving 52 questions. A hit requires the CVE ID and the reviewed phrase in the same chunk. Recall@5 averages the share of required evidence found per question. MRR@5 rewards earlier matches.

| Search method | First result correct | At least one hit in top 5 | Recall@5 | MRR@5 |
| --- | ---: | ---: | ---: | ---: |
| BM25 | 28/52 | 45/52 | 85.58% | 0.668 |
| BM25 + rerank | **37/52** | **47/52** | **90.38%** | **0.801** |
| Dense | 22/52 | 32/52 | 59.62% | 0.484 |
| Dense + rerank | 32/52 | 42/52 | 79.81% | 0.702 |
| Hybrid | 25/52 | 43/52 | 81.73% | 0.618 |
| Hybrid + rerank | 35/52 | 46/52 | 88.46% | 0.768 |

**BM25 + rerank ranked the right passage first most often on these questions.** Comparing first-place results, Hybrid + rerank won on one question, tied on 48 and lost on three. Its Hit@1 was 3.85 percentage points lower. The 95% interval from resampling the 26 topics ran from -11.54 to +3.85 points, so the data leave the winner on new topics uncertain.

### 3. What does version matching add?

The [retrieval notebook](../evaluation/notebooks/retrieval-validation/retrieval-validation.ipynb) compares eight index variants and seven cutoffs. The table uses the full 128-token index with 2,518 chunks at K=20. The same 36 questions cover six releases and 18 reference sets.

| Method | IDs returned | Expected IDs recovered | Exact lists |
| --- | ---: | ---: | ---: |
| Hybrid | 720 | 302/694 | 0/36 |
| Hybrid + filter the shortlist | 302 | 302/694 | 0/36 |
| Hybrid + check all eligible records | 694 | **694/694** | **36/36** |
| Full matching + reranking | 694 | **694/694** | **36/36** |

Counts include each CVE once per question. Filtering removed 418 incorrect candidates. Checking the remaining records recovered 392 missing matches with their sources. For BIND 9.18.41, the shortlist contained four of 13 required CVEs. The full matcher found all 13.

</details>
