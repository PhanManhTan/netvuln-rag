# Evaluation guide

Use separate measurements for scope decisions, evidence retrieval, claim generation and the final answer. [Results and failure analysis](experiment-results.md) include the English experiments from 21 December 2026.

## Bilingual embedding and RouterOS study

Notebooks 01 through 04 run independently. Start a clean Kaggle session with Internet access. Read the output of each stage before moving to the next. Notebooks 05 through 08 extend the comparison in [separate batches](#full-validation-in-batches). The checkout cell follows the default branch and prints the revision. To reproduce a saved run exactly, remove `--depth 1` and add `!git checkout <revision>` after the clone and directory change, before installation. The pinned [public dataset](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539/tree/26682f167fc2e364790b5f97557b277f846fc375) supplies the archived records, raw pages and bilingual labels. Model revisions and prefixes live in [ENCODERS](../evaluation/benchmarks/retrieval_ranking_comparison.py). No private service keys or live devices are required.

| Saved Kaggle v1 run | Git revision | Input and output | Device |
| --- | --- | --- | --- |
| [01 · Chunking](../evaluation/notebooks/embedding/embedding-chunks.ipynb) | `cceb0b1` | Archived records to token counts and source-preservation checks | CPU |
| [02 · Document ranking](../evaluation/notebooks/embedding/embedding-search.ipynb) | `6dbd099` | 36 Dev and 84 Test questions to ranked advisory IDs | GPU |
| [03 · RouterOS audit](../evaluation/notebooks/embedding/routeros-review.ipynb) | `9648144` | 87 records and six independent NVD queries to confirmed, conditional and missing sets | CPU |
| [04 · Cited application](../evaluation/notebooks/embedding/embedding-application.ipynb) | `3c90fc6` | Reprocessed raw data and 282 questions per model to structured answers and linked evidence | GPU |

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

### Full validation in batches

Use notebooks 05 to 07 in order. Each suite reads the same six-product snapshot and checks batches of up to 20 questions. The search corpus stays intact. Batches save to `full/batches/` after checking for missing and duplicate predictions. Stop after a failed cell and check the final count before starting another section. The overall numbers include Dev and Test and describe this corpus. Use the split tables for held-out comparisons. The same question can occur across experiments, so keep the following denominators separate.

| Suite | Size | Score |
| --- | ---: | --- |
| [Release retrieval](../evaluation/notebooks/embedding/e5-retrieval.ipynb) | 282 | Exact status and confirmed CVE set, plus separate citation counts |
| [Topic ranking](../evaluation/notebooks/embedding/e5-ranking.ipynb) | 120 | Hit@1, Hit@5, Recall@5 and MRR@5 by representation, method and language |
| [Exact lookup](../evaluation/notebooks/embedding/full-validation.ipynb) | 698 | First returned CVE, product and NVD URL for every record in both languages |
| Additional cases | 680 | Correct routing status and, for positive cases, correct resolved product and release |

The [additional cases](../evaluation/benchmarks/full_validation.py) use ten templates per release and language. They check slash and underscore notation, alternate version wording, multiple products or versions, relative dates, an unrelated request, stale or stopped services and an old user note that conflicts with inventory. They are synthetic and correlated. They do not add 680 independent observations or change the original benchmark.

**Release retrieval.** Each of 212 positive requests goes through hybrid search separately at K = 1, 5, 10, 20 and 50. A deeper pool changes the RRF input. Filtering intersects the shortlist with verified IDs. The full matcher checks all eligible records once at the production setting. Compare its set with the final cited IDs after reranking. Precision and recall pool counts across requests. The 70 controls enter the separate 282-row status and set comparison.

**Topic ranking.** Document ranking uses a single raw NVD object per product and CVE, a description alone, an unsplit overview, or token-limited overview chunks. The first three layouts use one text per record. All four layouts run each of BM25, dense and hybrid search with and without reranking, for 2,880 results. A change in first place is measured on the same question before and after reranking. Dense encoding can truncate long unsplit texts at the model's native limit. Comparing the two overview layouts best isolates the effect of splitting. Comparing raw JSON and descriptions also changes the fields available to search.

[Qwen generation](../evaluation/notebooks/embedding/e5-generation.ipynb) takes the output directory of notebook 06 or 04 as a Kaggle input. It checks every question and its inventory against the E5-base trace. Qwen3.5-2B runs with no evidence, with evidence, with the saved SFT adapter and with the GRPO continuation. The baseline always generates. The three RAG conditions share the same prompts for answerable questions and preserve the application's stops. They receive confirmed links only. Each evidence line carries the label, ID and URL. `--evidence dated` adds the severity and publication date that the application displayed. On the 96 Dev questions that addition lowered the base model from 88 to 82, because Qwen skipped IDs in lists of 30 to 52, so it stays off by default. Replies may use up to 6,144 new tokens. The longest list has 80 IDs, and the four-key JSON format spends about 54 tokens per ID. The scorer retains the original NVD reference sets, including pending IDs, so a model can faithfully reproduce the supplied evidence and still miss an expected ID.

The generation scorer checks the verdict, the unordered CVE sets and IDs in text. Citation precision checks recognized references to expected IDs. The catalog-absence rate counts distinct generated IDs per question missing from the frozen 450,599-ID catalog, divided by all distinct IDs emitted per question. This metric cannot prove that a CVE never existed. Exact lookup and extra cases measure retrieval and routing only. No answer model runs on those two suites.

The strict columns stay unchanged. A second set of columns explains each miss and isolates the generator. Each inexact answer receives one cause, checked in this order:

| Cause | Meaning |
| --- | --- |
| `upstream` | The application status or confirmed set already differed from the reference |
| `clipped` | The reply reached the token limit |
| `format` | The reply was not valid four-key JSON |
| `model` | Valid JSON with the right evidence, but a wrong verdict or set |

A reply that keeps repeating its list until the limit also counts as clipped. The knowledge-only baseline receives no evidence, so `upstream`, `faithful` and `copy_recall` apply to the three RAG conditions only. `faithful` counts generated replies whose declared set equals the supplied set. `copy_recall` divides copied IDs by supplied IDs. Both compare the reply with its input, not with the reference. `citation_coverage` also counts citations in the text of invalid or clipped replies, while `affected_recall` gives those replies zero. `valid_citation_coverage` counts valid replies only. `lenient_exact` accepts stray quotes or spaces after one complete JSON object. It is a diagnostic and never replaces the strict score.

**SFT versus GRPO.** [The paired check](../evaluation/benchmarks/adapter_comparison.py) excludes shared stops and checks the prompt digest against the original question and ordered evidence. Per question it compares raw text, the unordered declared set, recovered IDs and correctly cited IDs. A swap in ID order alone cannot change recall. The example selection prioritizes a change in recovered count, then a changed set, citation count or wording. If neither reply changes, it prefers an example that missed an available ID. It breaks ties by reference length and question ID.

Weights are compared element by element across matching LoRA tensors. The diagnostic uses teacher forcing with the recorded SFT prefix for both adapters. It selects the largest absolute change in probability for an observed SFT token among the first 128 response positions. This selected position illustrates a local change and cannot establish an overall improvement. Greedy outputs can stay identical if both adapters still select the same top token.

```bash
python -m evaluation.full_validation --suite extra --batch-size 20 --output /kaggle/working/full
python -m evaluation.full_validation --suite lookup --batch-size 20 --output /kaggle/working/full
python -m evaluation.full_validation --suite application --batch-size 20 --output /kaggle/working/full
python -m evaluation.full_validation --suite ranking --batch-size 20 --output /kaggle/working/full
python scripts/fetch_data.py
python -m evaluation.bilingual_generation --application-output /kaggle/working/full \
    --stages llm --batch-size 4 --max-new-tokens 6144 --output /kaggle/working/generation
# Repeat the preceding command once each for rag, rag_sft and rag_sft_grpo.
python -m evaluation.bilingual_generation --application-output /kaggle/working/full \
    --score-only --batch-size 10 --output /kaggle/working/generation
python -m evaluation.adapter_comparison --application-output /kaggle/working/full \
    --output /kaggle/working/generation
```


For the paired comparison, add `--before /path/to/previous/full` to each validation command. Reproduce the original run at `8738fa9` with `python -m evaluation.full_validation --output /kaggle/working/full`. The new code checks that input files match byte for byte. Ranking compares the shared layout and method combinations only. The additional nine reranking combinations have no earlier baseline.

To verify saved model outputs after a retrieval change, copy the four prediction files into the generation directory and run the `--score-only` command. Predictions made with dated evidence need `--evidence dated`. The same flag applies to `adapter_comparison`. The 22 December predictions used the default evidence format and a 1,600-token limit. Run `adapter_comparison` on a GPU for the weight and token diagnostics. The scorer rebuilds each prompt and verifies its hash, input ID and scope status. A changed prompt requires a new model prediction. The standard scoring pass uses up to ten questions per batch, including controls, and preserves the final short batch.

**Choosing the system prompt.** Each file in [prompts/generation](../evaluation/prompts/generation) holds one RAG system prompt and a sentence on what it changes. `base` is the built-in prompt, so its hashes match the main run. A variant may add `system_vi` for Vietnamese questions only. Variants never change the evidence, the user message or the four output keys. [The sweep](../evaluation/benchmarks/prompt_comparison.py) loads Qwen once and runs every variant on the 96 Dev questions, first with the base model and then with the SFT adapter. A question whose full chat equals the base chat reuses the base reply, so the English questions of a Vietnamese-only variant cannot differ by chance.

The rule is fixed in the code before any run. Only the base model with evidence decides. A question counts when the strict score holds. A variant replaces `base` only if it wins at least three more paired questions than it loses. English and Vietnamese copies share evidence, so the pairs are not independent. Ties prefer more strict answers, then more faithful copies, then fewer clipped replies. The SFT rows only show whether a prompt rescues the adapter's format. Each batch may use 512 plus 100 tokens per supplied ID, up to 6,144. This stops a repeating reply early without clipping a faithful one. Confirm a selected variant once on Test with `bilingual_generation --prompt <id>`. The run prints a fingerprint of all base prompts, so two runs can be checked for identical evidence.

The first sweep used dated evidence and kept `base`. Every other variant lost on paired questions: `legend` by 5, `once` by 9, `vi_system` by 15 and `vi_example` by 1. With the SFT adapter, all 25 format errors of `base` were a stray quote after the JSON object. A control then repeated `base` without dates and changed nothing else. It reached 88 of 96, the ceiling left by eight upstream misses. Dated evidence reached 82 and lost six lists of 30 to 52 IDs. It won no question.

```bash
python -m evaluation.prompt_comparison --application-output /kaggle/working/full \
    --output /kaggle/working/prompts --split dev --evidence dated --batch-size 4
python -m evaluation.prompt_comparison --application-output /kaggle/working/full \
    --output /kaggle/working/plain --prompts base --stages rag --split dev --batch-size 4
```

## English retrieval benchmarks

The [frozen inputs](../data/benchmarks/retrieval-en/) were saved before the cloud run. Every method sees the same questions and gold evidence for its experiment. Neither benchmark runs the answer LLM. Some questions deliberately probe the retrieval layer directly, including topics that would require more detail at the public chat endpoint.

### Cloud chunk lookup

[make_questions](../evaluation/benchmarks/retrieval_benchmark.py) groups the active snapshot by product, sorts eligible CVEs, and samples with seed 539. For each of OpenSSH, BIND and nginx it selects two CVE descriptions, two affected-range questions and two topics. Keep only the English wording, giving 18 questions. Each expected item includes the exact chunk ID, CVE, section and source URL.

* CVE detail accepts any overview part for that ID. It tests navigation to the correct record.
* Version evidence accepts affected applicability rules for that ID. Eligible records have one to five such chunks.
* Topic labels use fixed phrases in overview text for that product. Only topics with one to ten matches qualify. These are weak labels and miss synonyms. Inspect the [original BIND miss](experiment-results.md) before interpreting them.

The online runner validates the local labels and the collection count, hashes, chunk IDs and model. Dense, BM25 and RRF use the known product filter for a controlled comparison. The default route parses the question itself. CVE detail uses the local exact index. Topic queries combine local BM25 with Qdrant vectors. It would be incorrect to attribute all default-route hits to the vector database.

Hit@k counts questions with at least one labeled chunk in the first k results. Recall@k averages the fraction of required chunks recovered per question. MRR@10 averages the reciprocal rank of the first relevant result, using zero for a miss. CVE Hit@k ignores whether the chunk section was right.

### Semantic evidence ranking

The historical archive has 26 topic families. Each has English and Vietnamese wording for software and device scopes. Nine families formed development (36 questions) and 17 formed test (68 questions). The new [English subset](../data/benchmarks/retrieval-en/semantic_cases.jsonl) keeps both scopes, yielding 18 development questions and 34 test questions with disjoint families. This is a subset of previously examined data. The two phrasings in a family are correlated.

Each question maps to one or more evidence keys, each pairing a CVE with a required phrase from an advisory. Check the CVE and a case-folded, whitespace-normalized substring in the same overview. Count each key once per ranked list. For example, the NS01 cached DNS answers question requires CVE-2023-5679 and the term `dns64`. Two of the 34 test questions require two keys. A single correct result may therefore give only partial recall. The runner fails if a required key disappears.

Rank 526 unique overviews within the supplied product. Do not include applicability records, query rewriting or routing. Rank BM25 and cosine similarity on normalized vectors separately. RRF pools the top 30 of each with offset 60. The multilingual mMiniLM cross-encoder scores the top ten fused candidates and leaves the tail unchanged. The run used 703 distinct question-passage pairs across both split and model combinations. Hyperparameters and model revisions are in [the comparison implementation](../evaluation/benchmarks/retrieval_ranking_comparison.py).

### Reproduce the measurements

Activate the project environment and install the local embedding dependencies. Use the [configuration guide](../src/config/README.md#set-up-the-environment). The example assumes the model caches used for this run. Supply Hugging Face cache roots with the pinned MiniLM, BGE-M3 and mMiniLM revisions via repeated `--cache` arguments. The semantic run works offline. The online run only reads the named collection and requires its URL and API key in the environment.

```powershell
$env:PROCESSED_DATA_DIR = 'artifacts/nt539/data/processed'
$env:PRODUCT_CONFIG_FILE = 'src/config/products.json'
$env:EMBEDDING_PROVIDER = 'local'
$env:EMBEDDING_CACHE_DIR = 'artifacts/index/version-gold-embedding-cache'
$env:EMBEDDING_MODEL = (Resolve-Path "$env:EMBEDDING_CACHE_DIR/models--sentence-transformers--paraphrase-multilingual-MiniLM-L12-v2/snapshots/e8f8c211226b894fcb81acc59f3b34ba3efd5f42").Path
$env:CHUNK_MAX_TOKENS = '128'
python -m data_pipeline.process --product-snapshot data/reference/nvd/product-kb/2026-12-11
$flags = @('--processed','artifacts/nt539/data/processed','--cache','artifacts/index/version-gold-embedding-cache','--cache','artifacts/index/retrieval-comparison-models','--out','artifacts/nt539/retrieval-en/results')
python -m evaluation.benchmarks.retrieval_english semantic @flags
python -m evaluation.benchmarks.retrieval_english online @flags --collection nt539_minilm_128_20261221
```

Use a fresh shell for each experiment. Unset character limits, section filters, overlaps and embedding prefixes for this snapshot. The local path above selects the pinned tokenizer for processing. The online evaluator uses the canonical MiniLM model name stored in Qdrant. Keep `online_hits.jsonl` and `semantic_hits.jsonl` for per-question inspection. [Compact results](../evaluation/results/retrieval-en/) include the relevant ranks, summaries and generation audit.

## Required NT539 comparison

The [21 December paired run](../data/nt539/README.md#paired-answer-benchmark) used Groq with the same model in both branches. Run `python data/nt539/verify.py` from a checkout to rescore the saved responses against the frozen rules and global ID list. The commands below describe an optional new run with Ollama. Results can change with model and prompt selection.

Run the same model on the same 18 Version Gold questions in `llm_only` and `rag` modes. The converter verifies input hashes and separates questions from labels. It keeps draft status pending review. These list questions measure version retrieval. Evaluate refusals separately with missing evidence and out-of-scope requests. Use a fresh collection for indexing, an available Ollama model and an isolated output directory.

```powershell
$env:DATA_DIR = 'artifacts/nt539/data'
$env:PRODUCT_CONFIG_FILE = 'src/config/products.json'
$env:EMBEDDING_PROVIDER = 'local'
$env:EMBEDDING_MODEL = 'sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2'
$env:CHUNK_MAX_TOKENS = '128'
$env:QDRANT_COLLECTION = 'nt539_minilm_128_v1'
$env:RAG_RETRIEVAL_MODE = 'hybrid_structured'
python -m data_pipeline.process --product-snapshot data/reference/nvd/product-kb/2026-12-11
python -m data_pipeline.index
python -m evaluation.version_gold_pairs --out artifacts/nt539/pairs.jsonl
python -m evaluation.run --dataset artifacts/nt539/pairs.jsonl --provider ollama --modes llm_only rag --output-dir artifacts/nt539/runs
```

Read `summary.json` and `metrics.csv`. The baseline and RAG groups use successful pairs. Check `all_attempted_pairs`, `failed_responses`, `paired_questions`, `target_questions` and `completed` for missing attempts.

| Requirement | Measure |
| --- | --- |
| Answer accuracy | `cve_and_status_accuracy` requires the correct CVE set and verdict. Review free-text explanations separately. |
| Citation correctness | `citation_url_precision` checks listed URLs, `citation_set_accuracy` checks source completeness, and `citation_url_coverage` requires at least one correct URL. Use `manual_citation_support` to assess whether the source supports the claim. |
| Nonexistent CVEs | `nonexistent_cve_level_rate` measures asserted IDs missing from the global catalog, deduplicated per question. `nonexistent_answer_level_rate` counts affected answers. Compare `raw_model_nonexistent_answer_rate` before filtering. |

Missing catalog data yields null metrics. Run `python -m data_pipeline.cve_catalog --refresh` or supply a dated, verified global catalog with `--all-cve-ids`. Absence from the three-product KB alone cannot establish fabrication. Check publication dates and catalog completeness before adjudicating an absent ID.

## Router and generation data

Compare instruction-only and seven-example prompts on the same 120 English questions with `python -m evaluation.scope_model_comparison --intent-only --prompt-model qwen3.5:2b --out artifacts/nt539/intent.json`. Four release-less product requests now map to `out_of_scope`. Group and multi-device requests map to `multiple`. Check false admissions and invalid JSON before considering SFT. Older full-schema checkpoints target a different contract.

Audit the saved generation suite and RL tuning outputs without retraining.

```powershell
python evaluation/benchmarks/audit_generation.py artifacts/kaggle/sukemcute-generation-suite/v3/generation-benchmark artifacts/kaggle/sukemcute-generation-rl/v3/rl-tuning artifacts/nt539/generation_audit.json
```

The audit checks host and source references, abstention labels, prompt and family overlap, CVE exposure, parent cases after label permutation, clipping and reward variation. It checks internal consistency. A human must still verify actual conditions and the correctness of the labeled verdict. Regenerate the English [generation suite](../evaluation/notebooks/generation-suite/) and its matching SFT adapter before rerunning [RL tuning](../evaluation/notebooks/generation-rl-tuning/).

## Historical datasets and gold labels

| Dataset | Size | Purpose |
| --- | --- | --- |
| [QA100 v3](../data/curated/qa100-v3/questions.jsonl) | 258 questions, 23 cases, 46 Vietnamese questions | [Answers](../data/curated/qa100-v3/answers.jsonl) cover boundaries, devices, fleets, Collector faults, missing evidence and source disagreement. |
| [Version Gold pilot](../data/reference/nvd/version-gold/2026-12-11/answers.csv) | 18 questions, 9 cases | Release, publication year and severity filters. |
| [Expanded Version Gold](../data/reference/nvd/version-gold/2026-12-11-expanded/answers.csv) | 18 questions, 9 cases | Other releases including BIND 9.18.41. |
| [OpenSSH System100](../evaluation/datasets/system_cases.py) | 100 questions, 50 cases | Running services, applicability and upgrade assessment. |
| [QA100 Revised](../.kaggle-outputs/qa100-revised/qa-system-results/summary.json) | 100 questions, 22 cases | Historical FastAPI and mock Collector run. |

The [QA100 builder](../evaluation/datasets/qa100_gold.py) joins [version facts](../data/curated/qa100-v3/version_facts.json) to reviewed fixtures. B04 uses NS1 at 9.18.41 with 13 matches and two candidates. B05 uses 9.18.19 with 17 matches and four candidates. Fleet labels reuse the same facts. Citation requirements come from the system, so the questions need no citation hints. The local [review export](../artifacts/evaluation/qa-22-revised/qa100-review-v3.csv) groups paraphrases by `case_id` with origin and language fields.

The [rubric](../evaluation/scoring/qa100_rubric.py) requires a reported match for `expected_version_matches`, an affected verdict for `affected`, and a cited claim for `asserted`. Keep `unverified_missing_cpe` separate from confirmed results. `must_not_assert_affected` permits explanation without an affected verdict. `minimum_supported_findings` requires reviewed findings and leaves additional findings for review. Missing required fields are unobserved. A case passes when every paraphrase passes. A05 records a conflict at Portable OpenSSH 9.8p1. The [source review](../evaluation/scoring/version_gold_source_review.json) retains it for snapshot recall and excludes it from updated applicability F1.

## Reproduce QA100 and rescore saved runs

From the repository root, prepare a local embedding model, then run the retrieval probe. It exercises routing, inventory and retrieval without grading an LLM.

```powershell
python -c "from huggingface_hub import snapshot_download; snapshot_download('sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2', local_dir='artifacts/index/qa100-minilm', allow_patterns=['*.json','*.txt','*.safetensors','*.model'])"
```

```powershell
$embedding = 'artifacts/index/qa100-minilm'
python evaluation/benchmarks/qa100_benchmark.py --embedding-path $embedding --embedding-device cpu --out artifacts/evaluation/qa100-v3-preflight --probe-only
```

Start Ollama with a local model for the full run. Use separate output directories per model.

```powershell
$env:LLM_PROVIDER = 'ollama'
$env:OLLAMA_URL = 'http://localhost:11434'
$env:OLLAMA_MODEL = 'qwen2.5:3b'
python evaluation/benchmarks/qa100_benchmark.py --embedding-path $embedding --embedding-device cpu --out artifacts/evaluation/qa100-v3-ollama --show-answers
```

The [historical Kaggle run](https://www.kaggle.com/code/phanmnhtn/netvuln-qa100-v3-full-20261212) used Qwen3-4B-Instruct-2507 on GPU. Download the original results or use the workspace copies below.

```powershell
kaggle kernels status phanmnhtn/netvuln-qa100-v3-full-20261212
kaggle kernels output phanmnhtn/netvuln-qa100-v3-full-20261212/1 -p artifacts/evaluation/qa100-v3-kaggle-copy
```

```powershell
New-Item -ItemType Directory -Force artifacts/audit | Out-Null
python evaluation/scoring/qa100_rubric.py --answers data/curated/qa100-v3/answers.jsonl --questions data/curated/qa100-v3/questions.jsonl --results .kaggle-outputs/qa100-v3-full-20261212/qa100-v3-results/results.jsonl --output artifacts/audit/qa100-v3-rescore.json
```

For Version Gold, rescore the archived predictions against the matching CSV and record index.

```sh
python evaluation/scoring/qa_rubric.py --answers data/reference/nvd/version-gold/2026-12-11/answers.csv --nvd data/reference/nvd/version-gold/2026-12-11/nvd-record-index.jsonl --results .kaggle-outputs/version-gold-benchmark/kaggle-v1/version-gold-results/hybrid_cpe.jsonl --output artifacts/audit/version-gold-rescore.json
```

Compare input and output tokens, LLM and pipeline latency, and finish reasons across matching question IDs and models. Keep unmeasured values blank. The [metrics exporter](../evaluation/scoring/llm_metrics.py) includes requests answered without an LLM.
