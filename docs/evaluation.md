# Evaluation guide

Use separate measurements for scope decisions, evidence retrieval, claim generation and the final answer.

## Bilingual embedding and RouterOS study

Notebooks 01 through 04 run independently. Start a clean Kaggle session with Internet access. Read the output of each stage before moving to the next. Notebooks 05 through 08 extend the comparison in [separate batches](#full-validation-in-batches). The pinned [public dataset](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539/tree/26682f167fc2e364790b5f97557b277f846fc375) supplies the archived records, raw pages and bilingual labels. Model revisions and prefixes live in [ENCODERS](../evaluation/benchmarks/retrieval_ranking_comparison.py). No private service keys or live devices are required.

| Notebook | Input and output | Device |
| --- | --- | --- |
| [01 · Chunking](../evaluation/notebooks/embedding/embedding-chunks.ipynb) | Archived records to token counts and source-preservation checks | CPU |
| [02 · Document ranking](../evaluation/notebooks/embedding/embedding-search.ipynb) | 36 Dev and 84 Test questions to ranked advisory IDs | GPU |
| [03 · RouterOS audit](../evaluation/notebooks/embedding/routeros-review.ipynb) | 87 records and six independent NVD queries to confirmed, conditional and missing sets | CPU |
| [04 · Cited application](../evaluation/notebooks/embedding/embedding-application.ipynb) | Reprocessed raw data and 282 questions per model to structured answers and linked evidence | GPU |

### How labels and scores are built

[Question preparation](../evaluation/datasets/bilingual.py) freezes the question families and expected IDs before retrieval. Within each product, it orders groups by a deterministic hash using seed 539 and assigns about 30% to Dev. Both languages and all variations of one release stay together. Dev chooses settings without training model weights. The same Test topics have appeared in earlier project experiments. These scores describe a repeat comparison and cannot establish performance on a fresh external sample.

**Document ranking.** Each product contributes ten topics from `bilingual-v1/topics.jsonl`. Each topic has a reference set and one question per language. Labels must exist in the catalog and cannot appear in the question. Ranking receives the known product and the question. It searches overview chunks, combines lexical and dense ranks using RRF for hybrid search, and optionally rescores the top 20 candidates with a cross-encoder. Deduplication keeps the earliest occurrence of each CVE. Hit@1 and Hit@5 ask whether any expected ID appears by that rank. Recall@5 averages the fraction of each question's expected IDs found. MRR@5 averages reciprocal first-hit rank, with zero beyond five. The two languages have equal weight.

**Application.** Labels come either from a separately archived NVD release query or the release query used at ingestion. The latter measures replay consistency. Filters use archived publication and severity fields. Synthetic device observations, unsupported questions and unknown targets exercise routing. On Test, E5-base matched 50/70 separate-query answers, 68/68 replay answers and 48/48 controls. The first two groups contain 640 and 996 required CVE occurrences respectively. The same CVE can count again in another question.

The application uses the rules router and deterministic structured output. Exactness requires the status and unordered set of confirmed IDs to match. Shortlist recall measures required IDs in the initial candidates. Citation precision divides correctly linked expected IDs by emitted confirmed citations. Coverage divides the same numerator by required IDs. Pending entries have their own links and count in neither numerator. All 20 incomplete Test answers involved conditional RouterOS evidence. The six-release audit counts each CVE once per release, so its 52 pending pairs differ from the 86 occurrences across repeated Test questions.

### Reproduce the measurements

Run the setup cells first. The notebooks use these commands and render selected outputs from the resulting files.

```bash
python -m evaluation.embedding_chunks --output /kaggle/working/chunks
python -m evaluation.embedding_search --output /kaggle/working/search --device cuda:0
python -m evaluation.routeros_review --output /kaggle/working/conditions
python -m evaluation.embedding_application --output /kaggle/working/application --device cuda:0
```

The final command optionally accepts `--export E5-base` to save the public processed snapshot and portable Qdrant points. Notebook 04 freezes the three profiles selected in notebook 02. If labels or budgets change, update `FINALISTS` from the new Dev selection before repeating the application comparison. Keep exported vectors, per-question logs and generated files outside Git.

### Run each test set

The commands are in the [README](../README.md#4-run-the-evaluation). Every command reads the same frozen NVD records and builds a temporary index in memory, so it does not touch your Qdrant collection. This table shows what each test set writes in the output folder and which number to read.

| Test set | Files to open | Number to read | Our result |
| --- | --- | --- | --- |
| `extra` | `extra-results.jsonl` for each question, `extra.json` for totals | `sum` out of `size`, by question type and language | 680/680 |
| `lookup` | `lookup-results.jsonl`, `lookup.json` | `sum` out of `size`, by product and language | 698/698 |
| `ranking` | `ranks.jsonl`, `ranking-all.json` | `hit1` for layout `chunks`, method `Hybrid + rerank` | 0.867, or 104/120 |
| `application` | `application-results.jsonl`, `app-*.json`, `retrieval.json` | `exact` out of `n`, summed over the rows of `app-split.json` | 254/282 |
| Generation | `llm.jsonl`, `rag.jsonl`, `rag_sft.jsonl`, `score-all.json` | `exact` out of `n` for each `stage` | 10, 245 and 254 of 282 |

**Batches.** `--batch-size` sets how many questions are checked together. It does not change the retrieval scores. With 20 questions per batch, `extra` has 34 batches, `lookup` 35 and `application` 15. `ranking` has 6 batches for each of its four document layouts. Every batch is saved as `batches/<test set>-<first question>.jsonl`, for example `batches/extra-0020.jsonl` for questions 21 to 40. For `ranking`, the file name starts with the layout. For generation, `--batch-size` is the number of prompts that the GPU answers together, and padding can change a few replies. Use 8 to follow our run.

**If a run stops.** The program checks every batch for missing or duplicate answers and stops when it finds one. Finished batch files remain readable, but the next run starts from the first batch. Other test sets are not affected.

**Run order.** Generation needs `application-results.jsonl`, so run `application` first. The other test sets are independent.

**Greenbone comparison.** This one cannot be rerun from the public repository. It needs a live network system, a Greenbone scan and the exported report, which stay on our machine. The [README](../README.md#comparison-with-greenbone) reports the result.

### Full validation in batches

Notebooks 05 to 08 show saved results and can be read without running them. Each suite reads the same six-product snapshot and checks batches of up to 20 questions. The search corpus stays intact. Batches save to `full/batches/` after checking for missing and duplicate predictions. Stop after a failed cell and check the final count before starting another section. The overall numbers include Dev and Test and describe this corpus. Use the split tables for held-out comparisons. The same question can occur across experiments, so keep the following denominators separate.

| Suite | Size | Score |
| --- | ---: | --- |
| [Release retrieval](../evaluation/notebooks/embedding/e5-retrieval.ipynb) | 282 | Exact status and confirmed CVE set, plus separate citation counts |
| [Topic ranking](../evaluation/notebooks/embedding/e5-ranking.ipynb) | 120 | Hit@1, Hit@5, Recall@5 and MRR@5 by representation, method and language |
| [Exact lookup](../evaluation/notebooks/embedding/full-validation.ipynb) | 698 | First returned CVE, product and NVD URL for every record in both languages |
| Additional cases | 680 | Correct routing status and, for positive cases, correct resolved product and release |

The [additional cases](../evaluation/benchmarks/full_validation.py) use ten templates per release and language. They check slash and underscore notation, alternate version wording, multiple products or versions, relative dates, an unrelated request, stale or stopped services and an old user note that conflicts with inventory. They are synthetic and correlated. They do not add 680 independent observations or change the original benchmark.

**Release retrieval.** Each of 212 positive requests goes through hybrid search separately at K = 1, 5, 10, 20 and 50. A deeper pool changes the RRF input. Filtering intersects the shortlist with verified IDs. The full matcher checks all eligible records once at the production setting. Compare its set with the final cited IDs after reranking. Precision and recall pool counts across requests. The 70 controls enter the separate 282-row status and set comparison.

**Topic ranking.** Document ranking uses a single raw NVD object per product and CVE, a description alone, an unsplit overview, or token-limited overview chunks. The first three layouts use one text per record. All four layouts run each of BM25, dense and hybrid search with and without reranking, for 2,880 results. A change in first place is measured on the same question before and after reranking. Dense encoding can truncate long unsplit texts at the model's native limit. Comparing the two overview layouts best isolates the effect of splitting. Comparing raw JSON and descriptions also changes the fields available to search.

[Qwen generation](../evaluation/notebooks/embedding/e5-generation.ipynb) takes the output of the `application` test set. It checks every question and its inventory against the E5-base trace. Qwen3.5-2B runs with no evidence, with evidence, and with evidence and the SFT adapter. The baseline always generates. The RAG conditions share the same prompts for answerable questions and preserve the application's stops. They receive confirmed links only. Each evidence line carries the label, ID and URL. `--evidence dated` adds the severity and publication date that the application displayed. On the 96 Dev questions that addition lowered the base model from 88 to 82, because Qwen skipped IDs in lists of 30 to 52, so it stays off by default. Replies may use up to 6,144 new tokens. The longest list has 80 IDs, and the four-key JSON format spends about 54 tokens per ID. The scorer retains the original NVD reference sets, including pending IDs, so a model can faithfully reproduce the supplied evidence and still miss an expected ID.

The generation scorer checks the verdict, the unordered CVE sets and IDs in text. Citation precision checks recognized references to expected IDs. The catalog-absence rate counts distinct generated IDs per question missing from the frozen 450,599-ID catalog, divided by all distinct IDs emitted per question. This metric cannot prove that a CVE never existed. Exact lookup and extra cases measure retrieval and routing only. No answer model runs on those two suites.

The strict columns stay unchanged. A second set of columns explains each miss and isolates the generator. Each inexact answer receives one cause, checked in this order:

| Cause | Meaning |
| --- | --- |
| `upstream` | The application status or confirmed set already differed from the reference |
| `clipped` | The reply reached the token limit |
| `format` | The reply was not valid four-key JSON |
| `model` | Valid JSON with the right evidence, but a wrong verdict or set |

A reply that keeps repeating its list until the limit also counts as clipped. The knowledge-only baseline receives no evidence, so `upstream`, `faithful` and `copy_recall` apply to the RAG conditions only. `faithful` counts generated replies whose declared set equals the supplied set. `copy_recall` divides copied IDs by supplied IDs. Both compare the reply with its input, not with the reference. `citation_coverage` also counts citations in the text of invalid or clipped replies, while `affected_recall` gives those replies zero. `valid_citation_coverage` counts valid replies only. `lenient_exact` accepts stray quotes or spaces after one complete JSON object. It is a diagnostic and never replaces the strict score.

**SFT versus GRPO.** [The paired check](../evaluation/benchmarks/adapter_comparison.py) excludes shared stops and checks the prompt digest against the original question and ordered evidence. Per question it compares raw text, the unordered declared set, recovered IDs and correctly cited IDs. A swap in ID order alone cannot change recall. The example selection prioritizes a change in recovered count, then a changed set, citation count or wording. If neither reply changes, it prefers an example that missed an available ID. It breaks ties by reference length and question ID.

Weights are compared element by element across matching LoRA tensors. The diagnostic uses teacher forcing with the recorded SFT prefix for both adapters. It selects the largest absolute change in probability for an observed SFT token among the first 128 response positions. This selected position illustrates a local change and cannot establish an overall improvement. Greedy outputs can stay identical if both adapters still select the same top token.

The commands are in the [README](../README.md#4-run-the-evaluation). `adapter_comparison` takes the same `--application-output` and `--output` folders.

To compare two runs question by question, add `--before <earlier output folder>` to a validation command. Both runs must use the same questions.

To verify saved model outputs after a retrieval change, copy the prediction files into the generation directory and run the `--score-only` command. Predictions made with dated evidence need `--evidence dated`. The same flag applies to `adapter_comparison`. The 22 December predictions used the default evidence format and a 1,600-token limit. Run `adapter_comparison` on a GPU for the weight and token diagnostics. The scorer rebuilds each prompt and verifies its hash, input ID and scope status. A changed prompt requires a new model prediction. The standard scoring pass uses up to ten questions per batch, including controls, and preserves the final short batch.

**Choosing the system prompt.** Each file in [prompts/generation](../evaluation/prompts/generation) holds one RAG system prompt and a sentence on what it changes. `base` is the built-in prompt, so its hashes match the main run. A variant may add `system_vi` for Vietnamese questions only. Variants never change the evidence, the user message or the four output keys. [The sweep](../evaluation/benchmarks/prompt_comparison.py) loads Qwen once and runs every variant on the 96 Dev questions, first with the base model and then with the SFT adapter. A question whose full chat equals the base chat reuses the base reply, so the English questions of a Vietnamese-only variant cannot differ by chance.

The rule is fixed in the code before any run. Only the base model with evidence decides. A question counts when the strict score holds. A variant replaces `base` only if it wins at least three more paired questions than it loses. English and Vietnamese copies share evidence, so the pairs are not independent. Ties prefer more strict answers, then more faithful copies, then fewer clipped replies. The SFT rows only show whether a prompt rescues the adapter's format. Each batch may use 512 plus 100 tokens per supplied ID, up to 6,144. This stops a repeating reply early without clipping a faithful one. Confirm a selected variant once on Test with `bilingual_generation --prompt <id>`. The run prints a fingerprint of all base prompts, so two runs can be checked for identical evidence.

The first sweep used dated evidence and kept `base`. Every other variant lost on paired questions: `legend` by 5, `once` by 9, `vi_system` by 15 and `vi_example` by 1. With the SFT adapter, all 25 format errors of `base` were a stray quote after the JSON object. A control then repeated `base` without dates and changed nothing else. It reached 88 of 96, the ceiling left by eight upstream misses. Dated evidence reached 82 and lost six lists of 30 to 52 IDs. It won no question.

```bash
python -m evaluation.prompt_comparison --application-output /kaggle/working/full \
    --output /kaggle/working/prompts --split dev --evidence dated --batch-size 4
python -m evaluation.prompt_comparison --application-output /kaggle/working/full \
    --output /kaggle/working/plain --prompts base --stages rag --split dev --batch-size 4
```

