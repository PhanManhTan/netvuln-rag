# Evaluation

Run `python scripts/fetch_data.py` from the project root once to restore the [pinned dataset](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539). Paths to data files below refer to the restored checkout.

For the paired NT539 comparison, follow the [Version Gold export and evaluation commands](../docs/evaluation.md). The `llm_only` baseline receives the question without retrieved evidence. The runner extracts URLs from its answer, measures exact citation sets, and reports scores on all attempted pairs alongside the successful subset. Missing global CVE catalogs leave nonexistent-ID metrics undefined.

The benchmark uses the same model and questions across the selected modes. With `--from-processed`, the builder uses pinned raw runs. Exact queries supply draft release labels. Product-wide queries supply description and weakness questions. NVD queries for multiple CPE families of the same release contribute to one deduplicated reference set.

## Find the code

| Folder | Purpose | Main command examples |
| --- | --- | --- |
| [`datasets/`](datasets/) | Build questions, gold answers, and fixtures | `python evaluation/datasets/build.py`, `python evaluation/datasets/qa100_gold.py` |
| [`benchmarks/`](benchmarks/) | Run models and retrieval modes against a question set | `python evaluation/benchmarks/run.py`, `python evaluation/benchmarks/qa100_benchmark.py` |
| [`scoring/`](scoring/) | Score answers and summarize model usage | `python evaluation/scoring/qa100_rubric.py`, `python evaluation/scoring/llm_metrics.py` |
| [`experiment_tools/`](experiment_tools/) | Review saved runs, browse results, and prepare Kaggle inputs | `python evaluation/experiment_tools/review.py`, `python evaluation/experiment_tools/manual_check.py` |

Run the example scripts from the repository root with the [uv environment](../src/config/README.md#set-up-the-environment) active. Python imports use the `evaluation.<module>` package names.

Start with the [retrieval walkthrough](experiment_tools/README.md#trace-one-cve) to inspect one CVE from raw JSON through retrieval. Use the chunk benchmark below to measure ranking across many questions. Use [QA100](../docs/evaluation.md) to measure cited answers against reviewed scenarios.

## Benchmark chunk retrieval after a crawl

After processing a crawl, pass its published processed directory and a local embedding model snapshot. The benchmark generates English and Vietnamese queries from the processed crawl and saves their expected `chunk_id` values before embedding. Use `--catalog` if the crawl used a product catalog override. To normalize a frozen product-wide crawl as part of the benchmark, replace `--processed` with `--kb` and pass the frozen crawl directory.

```powershell
$embeddingPath = 'path/to/local/embedding-model-snapshot'
python -m evaluation.retrieval_benchmark --processed data/processed --embedding-path $embeddingPath --out artifacts/evaluation/chunk-retrieval-run
```

The runner uses an in-memory Qdrant collection. Dense, BM25, and RRF use the same product scope and rank chunks without CPE filtering. The report includes chunk hit rate, recall and MRR, CVE hit rate, and counts of text inputs above the embedding token limit. `questions.jsonl` contains the source-backed labels and `results.jsonl` records the ranked chunks. Topic lookups use keyword-derived labels that may miss passages which describe the same topic in other words.

## Local LLM for benchmarks

The [evaluation notebooks](notebooks/README.md) group OpenSSH, QA100 and Version Gold with their outputs. The OpenSSH notebook runs the repository commands from a fresh NVD crawl through local generation and scores the resulting draft questions.

Use a local LLM for benchmark runs. The main README's Groq profile is for a quick interactive demo. Start Ollama and download `qwen2.5:3b` to check the local setup. [Ollama model page](https://ollama.com/library/qwen2.5:3b)

```bash
ollama pull qwen2.5:3b
```

The starter `.env` includes these values. `--provider ollama` selects the local backend for the standard and Version Gold runners even when `LLM_PROVIDER=groq` in `.env`. In the standard runner, `--model` selects a registered model for that run. For QA100, set `LLM_PROVIDER=ollama` in the benchmark terminal because that runner reads the generation provider from settings.

```dotenv
OLLAMA_URL=http://localhost:11434
OLLAMA_MODEL=qwen2.5:3b
```

### Compare base, SFT and RL checkpoints

Serve the base checkpoint, its SFT checkpoint, and its RL checkpoint under separate model names in the local runtime. For Ollama, set `OLLAMA_MODEL` to the registered model name for each run and write each run to a separate output directory. Version Gold accepts `--model-stage base`, `--model-stage sft`, or `--model-stage rl` to label the report. `OLLAMA_MODEL` selects the weights. [Importing a compatible checkpoint into Ollama](https://docs.ollama.com/import)

Use the same frozen questions and gold, KB, retrieval mode, model template, decoding settings and hardware across runs. For a comparison on a Kaggle GPU, the archived QA100 v3 notebook runs `Qwen/Qwen3-4B-Instruct-2507` directly in the notebook. Use the same runtime for the SFT and RL checkpoints. [Notebook and saved base run](../docs/evaluation.md#chạy-lại-và-xem-log)

## Run the OpenSSH system benchmark in development

Generate the fixed set of 100 requests from 50 simulated inventory scenarios, then run it directly against `RAG.ask`.

```bash
python evaluation/datasets/system_cases.py --output artifacts/evaluation/openssh-system100/cases.jsonl
python evaluation/benchmarks/system_benchmark.py --cases artifacts/evaluation/openssh-system100/cases.jsonl --output artifacts/evaluation/openssh-system100/dev-preflight
```

This preflight checks inventory lookup and retrieval with a generation probe. To generate with Ollama, set `LLM_PROVIDER=ollama` for the benchmark process, add `--run-model`, and choose a fresh `--output` directory. The benchmark writes a mock collector snapshot for each request and saves results by case. The production [FastAPI adapter](../src/api/README.md) exposes the same RAG application over HTTP and can read a real collector.

## Rescore QA100 against the frozen NVD records

Run the rubric on saved output. It joins each result to its answer key by case ID and checks each required CVE individually. A citation earns credit when its URL is the NVD detail page for the matching CVE and that CVE applies to the question scope. The report records extra IDs and links for review.

Use the same gold, questions, and result set when reproducing a score. [Offline audit commands for QA100 v3 and Version Gold](../docs/evaluation.md#chạy-lại-và-xem-log)

Keep citation requests out of QA question text. The RAG system prompt requires citations and the rubric checks them by default. Use the cleaned QA100 questions for new runs. The archived QA100 report reflects the original wording.

## Build and score QA100 v3

[QA100 v3](../data/curated/qa100-v3/answers.jsonl) has 23 cases and [258 questions](../data/curated/qa100-v3/questions.jsonl), including two Vietnamese paraphrases for every case. The generator reads the frozen [Version Gold facts](../data/curated/qa100-v3/version_facts.json) and reuses the v2 inventory fixtures. It derives the expected devices and findings by running release, component, and reviewed settings. `expected_version_matches` measures CPE-backed version evidence. A match alone leaves deployment applicability unresolved. The `expected_cves` labels capture reviewed component or configuration conclusions and missing-CPE candidates. `minimum_supported_findings` permits additional supported results outside the scored minimum. `must_not_assert_affected` forbids positive applicability claims for the listed CVEs and permits references to explain exclusions or boundaries.

B04 and B05 consume the same questions with different NS1 running releases and expect 13 and 17 reviewed version matches respectively. B07 scores the minimum October 2025 findings while the production parser lacks publication-month support. C02 expects an upstream affected finding for the observed `sshd` 9.8p1 and checks for an affirmative fully-patched claim in English or Vietnamese. A11 uses the [pinned empty NVD response](../data/curated/qa100-v3/unknown_cve_check.json) as its abstention reference.

```bash
python evaluation/datasets/qa100_gold.py --out <new-output-dir> --review-csv <review.csv>
LLM_PROVIDER=ollama python evaluation/benchmarks/qa100_benchmark.py \
  --embedding-path <local-model-snapshot> --out <new-run-dir> --show-answers
python evaluation/scoring/qa100_rubric.py \
  --answers data/curated/qa100-v3/answers.jsonl \
  --questions data/curated/qa100-v3/questions.jsonl \
  --results <saved-qa100-v3-responses.jsonl> --output <qa100-v3-report.json>
```

In PowerShell, set `$env:LLM_PROVIDER = "ollama"` in a benchmark terminal before running QA100. `--embedding-path` selects the local embedding checkpoint. `OLLAMA_MODEL` selects the generation checkpoint. [PowerShell example with MiniLM and Ollama](../docs/evaluation.md#chạy-lại-và-xem-log)

The QA100 runner builds the frozen product KB with the production chunker and a local in-memory Qdrant collection. BM25 runs in the same Python process on retrieval paths that use it. The runner calls `RAG.ask()` directly, refreshes the simulated inventory for every device request, and records response and generation telemetry per question. Collector failure is represented by an unreadable snapshot. Use `--probe-only` to check all requests without model inference.

`asserted` requires the CVE to be discussed and properly cited. It does not label the CVE as affected. The scorer accepts SSH client synonyms such as `client`, `ssh client`, and `ssh(1)` for `ssh`. Version evidence may come from `version_matches` or `affected_cves`. An affirmative `matches` entry counts when the response also asserts that CVE. Use device-level fields for fleet responses. Missing fields remain visible as unobserved checks.

## Score the reviewed QA100 v2 cohort

The [reviewed cases](../data/curated/qa100-v2/answers.jsonl) and [questions](../data/curated/qa100-v2/questions.jsonl) contain 22 cases and 230 requests. The set includes 100 questions from the original cohort, 110 English drafts, and 20 Vietnamese paraphrases. The two NS1 cases use the same questions against different inventory fixtures. B05 expects the observed process to still report 9.18.19 and leaves the reason unresolved.

Each gold case declares CVE labels, device observations and verdicts, or required source evidence where applicable. `affected` uses `affected_cves`, `asserted` uses `asserted_cves`, and `unverified_missing_cpe` uses `unverified_cve_candidates` with the same status. A candidate promoted to an assertion fails that check. `not_affected` on a device uses its `not_affected_cves` list. The B06 component check uses the observed client and the advisory's server scope. A10 uses the real BIND CVE-2023-3341 as an nginx product mismatch.

The scorer reads one JSONL record per request with `id`, `question`, and the raw `response` from `RAG.ask()`. Multi-device results use `device_results` keyed by device ID, with fields such as `version`, `component`, and `verdict`. The scorer also reads the RAG's single `device` observation and `inventory_status`. Case-specific fields such as `fixed_version` stay unobserved until the response exports them. C02 checks for an affirmative fully-patched claim. C03 accepts an inventory clarification or separately identified observations for all three DNS hosts.

```bash
python evaluation/scoring/qa100_rubric.py \
  --answers data/curated/qa100-v2/answers.jsonl \
  --questions data/curated/qa100-v2/questions.jsonl \
  --results <saved-qa100-v2-responses.jsonl> --output <qa100-v2-report.json>
```

Reports split `nvd_only` from `requires_vendor_advisory`, and break each scope down by question origin and language. A case passes when all its questions pass their structured checks. Missing fields and missing responses remain visible as unobserved cases. Compare paraphrase consistency among cases with complete structured observations. The scorer checks structured fields and explicit claims. Free-text quality remains a separate review.

~~~bash
python evaluation/scoring/qa_rubric.py --answers artifacts/evaluation/qa-22-revised/answers.jsonl \
  --nvd artifacts/evaluation/qa-22-revised/nvd-evidence.jsonl \
  --results .kaggle-outputs/qa100-revised/qa-system-results/results.jsonl \
  --output .kaggle-outputs/qa100-revised/nvd-rubric.json
~~~

Save `asserted_cves`, `affected_cves`, `verdict`, `citations`, and `ranked_retrieved_cves` from each chat response. The version lists use `affected_cves` for macro-F1, while CVE lookups use `asserted_cves`. A missing or null array leaves the corresponding measure unscored. Cases with an empty required set use `expected_verdict`. Retrieval recall counts distinct CVEs before the cutoff. Citation recall requires both a correct prediction and its NVD link, and citation precision counts distinct CVE–URL pairs. The report includes metrics per question type and hashes the inputs for run comparisons.

For the version-list pilot, pass `data/reference/nvd/version-gold/2026-12-11/answers.csv` as `--answers` and `nvd-record-index.jsonl` from the same directory as `--nvd`. The reviewed gold and both recorded CPE lookup families for nginx are in that snapshot.

Run the version-list pilot with separate frozen KB and answer snapshots.

```bash
python evaluation/benchmarks/version_benchmark.py \
  --provider ollama --interval 0 \
  --kb data/reference/nvd/product-kb/2026-12-11 \
  --snapshot data/reference/nvd/version-gold/2026-12-11 \
  --embedding-path <local-model-snapshot> --out <run-dir> --show-answers
```

The KB uses complete product-wide NVD CPE crawls and supplemental NVD records whose CPE configurations are missing. The runner checks the KB manifests and builds the production chunks and Qdrant index from that input. The answer snapshot supplies questions and rubric data. `src/config/products.json` supplies both nginx CPE families to normalization and parsing. Use the `2026-12-11-expanded` answer snapshot as a separate cohort. Use `--questions` to run held-out wording against the same answer cases.

The applicability matcher retains unconditional wildcard CPEs with no version bounds. Two of the 30 OpenSSH 9.8p1 matches in this KB came from such rules. Applicability that depends on an unmodeled environment or deployment condition requires review. In the expanded gold, nginx 1.26.3 has 29 confirmed CVEs after resolving both CPE families.

The [source review](scoring/version_gold_source_review.json) marks CVE-2024-6387 as a conflict for Portable OpenSSH 9.8p1. The benchmark keeps its frozen NVD CPE membership for retrieval metrics and omits it from both sides of the applicability F1 calculation. QA100 v2 checks the source conflict separately in A05.

The benchmark and FastAPI `/ask` use `RAG.ask()`. The query CLI, demo and structured QA benchmarks use the same retriever. The default shortlist is 20 and the default reranker is `cross_encoder`. Run the structured condition twice with the same inputs, different output folders and `--reranker none` versus `--reranker cross_encoder` to isolate its effect. Version and QA100 manifests record the ranking settings. Frozen experiments keep their recorded inputs and original scores.

The default run compares dense retrieval, CPE-filtered BM25 and dense retrieval, and the structured inventory. The structured answer shows the full list of confirmed matches and canonical NVD citations. The evidence budget applies to the model summary. Select `--modes hybrid_structured --skip-summary` to verify the structured inventory independently of generation. Both CPE modes rank records with missing configurations separately and report their review coverage. The report includes retrieved and prompted CVE IDs, answer quality by question type, and paraphrase consistency by case.

The missing-CPE search checks the CNA version ranges exported by NVD before ranking. It retains candidates when the requested release or the reported scope cannot be compared safely. The report records the mean number of candidates per question and coverage of the reviewed CVEs. The [held-out parser tests](../tests/retrieval/test_filter_paraphrases.py) cover Vietnamese and English wording independently of the benchmark questions.

The 2026-12-11 Qwen3 pilot is archived with per-question responses and telemetry. [Kaggle notebook](https://www.kaggle.com/code/phanmnhtn/netvuln-independent-kb-20261211) · [Run report](../.kaggle-outputs/independent-kb-20261211/independent-kb-results/report.json)

### Compare LLM telemetry across systems

Each version benchmark saves per-question `llm_requests` and aggregates them under `llm_usage` in `report.json`. Label checkpoints with `--model-stage base`, `--model-stage sft`, or `--model-stage rl` when comparing training stages.

`python evaluation/scoring/llm_metrics.py --help` shows the options for exporting one system or run. Pass native benchmark JSONL or an external JSONL file with one record per question. A single external request can use `id`, `input_tokens`, `output_tokens`, `latency_seconds`, and `succeeded`. Optional fields include `cached_input_tokens`, `ttft_seconds`, `prefill_seconds`, `decode_seconds`, and `finish_reason`. Use `llm_requests` for multiple attempts. The exporter writes one CSV row per question plus a JSON summary.

Compare the same question IDs, suite, tokenizer revision, model settings, hardware and latency scope. Put capture boundaries such as `generation_call_wall` or `kaggle_question_log_wall` in `--latency-scope`. Blank CSV fields mark missing measurements. Aggregate throughput uses output tokens and wall time from the same successful requests.

## Build lab answers before generating questions

Use a run's complete observed collector snapshot from the Ansible `summary.json`.
The answer builder pins the snapshot hashes and checks the software and version
from the running binary. The [advisory rule file](datasets/lab_advisories.jsonl) has initial
version checks for nginx, Apache, BIND and FRRouting. Extend it with the exact versions and
evidence from the corresponding vendor advisories.

~~~bash
python evaluation/datasets/lab_dataset.py answers --snapshot before/summary.json --snapshot after/summary.json --output artifacts/evaluation/lab-answers.jsonl
python evaluation/datasets/lab_dataset.py questions --answers artifacts/evaluation/lab-answers.jsonl --variants 3 --output artifacts/evaluation/lab-questions.jsonl
~~~

The first command works offline. It builds CVE version checks. The second
command uses the configured LLM or an explicit `--provider`. It sends the CVE,
the device's network name (such as web server, DNS server, router, or switch),
the software name, and optional topic hints. It drafts short, conversational
English questions from these hints. The reference version, verdict, and sources
stay in the answer bank. The question can use a device name or a software name
that identifies one device in the snapshot. Start with
`--limit 2` to inspect a short run. Each question points to
its answer by `case_id` and the case hash. Review that paraphrases preserve the
intended scope.

CVE labels in this file cover the version range only. Advisory conditions are
kept with the answer, and unmatched versions are omitted. Keep question
variants grouped by `case_id` when reporting coverage. These lab drafts use a
separate format from the product-level NVD benchmark below.

## Generate English SFT data

Start with cited examples in [the English pilot](../data/sft/english-pilot).
Each seed uses a question, device inventory, evidence labeled `[S1]`, and a
structured assistant answer. Add more cited cases to the seed files using
the same format. Keep each CVE in one split.

```bash
python evaluation/datasets/sft_dataset.py --seed-dir data/sft/english-pilot --records data/processed/structured/openssh/vulnerabilities.jsonl --output artifacts/evaluation/sft-english-expanded
```

The command keeps the original examples and adds training questions about
supporting evidence and missing inventory. It also creates conversations
where a second question supplies an updated inventory for the same CVE.
Optional `--records` files add questions about documented CVSS, CWE and
publication dates for additional CVEs. These questions use the facts from the
normalized record and carry the NVD citation. Repeat `--seed-dir` or
`--records` to include another input.

On Kaggle, load the three JSONL files with the Hugging Face JSON loader and use
the `messages` column. The CLI preserves the seed validation and test rows.
When reporting dataset size, give both the number of rows and the number of
distinct CVEs. Multiple questions or follow-ups from the same case reuse its
underlying evidence.

## Build and review a dataset

After completing the NVD crawl, generate candidates.

```bash
python evaluation/datasets/build.py
```

| Question type | Draft answer |
| --- | --- |
| Version inventory | The CVE set returned for the requested version CPE |
| CVE/version check | `affected` for a matching CVE or `insufficient_evidence` for an adjacent-version case without a matching record |
| CVE detail | The CVE and source URL, plus the original description in `reference_answer` for reviewing the summary |
| CWE lookup | All CVEs in the product snapshot with the requested CWE. These questions exercise BM25 and Qdrant retrieval. |

Use `--product` to select a product and `--run` to pin its raw run. Use `--checks-per-version`, `--details-per-product`, and `--semantic-per-product` to cap candidate counts. The default output is `$ARTIFACTS_DIR/evaluation/questions.jsonl`. Use `--output` to choose another file.

For a single experiment, use `--data-dir` to select the corpus and `--artifacts-dir` to select the common evaluation root. Pass both to the builder and runner.

```bash
python evaluation/datasets/build.py --from-processed --data-dir artifacts/openssh-demo/data --artifacts-dir artifacts/openssh-demo/results
python evaluation/benchmarks/run.py --provider ollama --modes llm_raw llm_bm25 rag --limit 5 --data-dir artifacts/openssh-demo/data --artifacts-dir artifacts/openssh-demo/results
```

When building with a custom `--output` file, pass that file as `--dataset` to the runner. Use `--output-dir` to choose a separate destination for the timestamped run.

Set `EVAL_CHECKS_PER_VERSION`, `EVAL_DETAILS_PER_PRODUCT`, and `EVAL_SEMANTIC_PER_PRODUCT` in `.env` to reuse those limits across runs. Set `EVAL_LIMIT`, `EVAL_REQUEST_INTERVAL`, and `EVAL_MAX_RETRIES` for the benchmark runner. Command-line flags override the corresponding environment values.

Use `--from-processed` to build questions from the product scope and raw run IDs of the published processed snapshot. The `data_pipeline.prepare --evaluate` command uses this option before running the benchmark.

Check the expected CVEs, affected conditions, and citations against the original records. For natural-language descriptions, rewrite candidate CWE questions and verify the full set of matching CVEs. Select and freeze the reviewed dataset before benchmarking. See [questions.sample.jsonl](datasets/questions.sample.jsonl) for the JSONL format.

Generated rows have `review_status: draft`. Query membership means the CVE was returned for that exact NVD CPE query; it does not establish that every installation is affected regardless of platform or configuration. Absence from a query is not a `not_affected` label. For a negative label, record an explicit source-supported version or configuration conclusion.

### Review and freeze questions offline

Inspect coverage and export a review packet. These commands make no LLM or network requests.

```bash
python evaluation/experiment_tools/review.py quality --dataset artifacts/evaluation/questions.jsonl
python evaluation/experiment_tools/review.py packet --dataset artifacts/evaluation/questions.jsonl --output artifacts/evaluation/questions.review.json
```

The packet includes question text, source URLs, `reference_answer`, reference claims where available, label metadata, and counts by product, type, verdict and review status. Inspect the warnings for missing verdicts, conflicts and task imbalance. Review source conditions rather than accepting the generated labels automatically. Edit only each item's nested `review` object; the other fields are pinned to the source dataset.

An approved question review must include the following fields. Supply your actual review identity and timestamp, and a source excerpt supporting the label; the values below illustrate the shape only.

```json
{
  "review_status": "approved",
  "reviewed_by": "reviewer name",
  "reviewed_at": "2026-11-09T12:00:00Z",
  "label_basis": "Checked the version and required configuration in the source advisory",
  "label_evidence": [
    {"source_url": "https://example.org/advisory", "excerpt": "Source text supporting this label"}
  ],
  "reference_claims": ["The condition the answer must mention"]
}
```

The review may also correct `question`, `expected_cves`, `expected_status`, `expected_source_urls`, `reference_answer`, or `notes`. It cannot change the question ID, product or pinned raw run. Export a new dataset with only explicitly approved questions:

```bash
python evaluation/experiment_tools/review.py freeze --dataset artifacts/evaluation/questions.jsonl --reviews artifacts/evaluation/questions.review.json --output artifacts/evaluation/questions.reviewed.jsonl
python evaluation/benchmarks/run.py --provider ollama --dataset artifacts/evaluation/questions.reviewed.jsonl --require-reviewed
```

`freeze` rejects missing approval provenance and refuses to overwrite files. Its `.review.json` sidecar records source/review/output hashes and omitted question IDs. Draft and rejected questions are omitted, so check the resulting distribution before benchmarking. `--require-reviewed` refuses a dataset containing any draft or rejected row. Review metadata is an audit trail supplied by the reviewer, not automatic verification that the evidence is true.

### Review saved answers and rescore

Use the run's saved dataset to pin the model outputs and processed corpus manifest as well:

```bash
python evaluation/experiment_tools/review.py packet --dataset artifacts/evaluation/20261109T175123.151513Z/questions.jsonl --run-dir artifacts/evaluation/20261109T175123.151513Z --output artifacts/evaluation/pilot.review.json
```

For each answer, compare individual claims with `reference_answer`/source evidence. Rate `factual_correctness` against independently reviewed truth, `faithfulness` against the evidence actually supplied to the model, and `citation_support` against the claims attributed to each citation. If the exact supplied evidence is unavailable, leave faithfulness `null`; a URL or a CVE mention is insufficient to assign it. A nested answer `review` can look like:

```json
{
  "reviewed_by": "reviewer name",
  "reviewed_at": "2026-11-09T12:00:00Z",
  "notes": "Explain which statement is supported or contradicted and why",
  "evidence_sources": ["https://example.org/advisory"],
  "predicted_status": "affected",
  "asserted_cves": ["CVE-2024-1234"],
  "factual_correctness": true,
  "faithfulness": null,
  "citation_support": false
}
```

`predicted_status` and `asserted_cves` are optional parser corrections, not edits to the model answer. A correction cannot invent a CVE absent from the saved answer or turn a request failure into a successful response. Every answer review requires reviewer, timezone timestamp, explanatory notes and HTTP(S) evidence sources. Ratings must be booleans or `null`.

```bash
python evaluation/experiment_tools/review.py rescore --run-dir artifacts/evaluation/20261109T175123.151513Z --reviews artifacts/evaluation/pilot.review.json --output-dir artifacts/evaluation/pilot.rescored
```

Omit `--reviews` to run only the updated scorer on saved outputs. Legacy text verdicts remain heuristic and are marked `legacy_inference`; original predictions are retained. Manual verdict corrections have an explicit audit trail. Approved question reviews may also correct gold labels offline: result rows preserve `original_label`, and a separate `reviewed_questions.jsonl` records the effective labels. Changing the question text requires a new generation run and is rejected during rescoring.

Rescoring pairs outputs by question ID, writes to a new directory, pins source hashes, and leaves the original run untouched. It makes zero generation calls and does not complete missing benchmark questions. Supply `--all-cve-ids` explicitly to evaluate CVE existence against a verified catalog; its hash is recorded. Missing catalog-dependent metrics stay `null`, even if the original run used a catalog. Original catalog metadata is retained separately as source provenance.

## Run the benchmark

Use `--modes` to run one or more modes. Each mode requires an LLM and a question file. The table lists the additional inputs and the matching result key in `summary.json`.

| Mode | Evidence | Additional inputs | Summary key |
| --- | --- | --- | --- |
| `llm_only` (B0) | The question alone | None | `baseline` |
| `llm_document` (B1) | Fixed processed evidence per product | Processed manifest and chunks | `document` |
| `llm_raw` (B1-Raw) | Fixed whole NVD JSON records per product | Raw run pinned by `raw_run_id` or by the processed manifest in a joint run | `raw` |
| `llm_bm25` | Top-k processed chunks ranked by BM25 | Processed manifest and chunks | `bm25` |
| `rag` (B2) | Structured version checks or hybrid retrieval | Processed manifest, records, chunks, and a Qdrant index for semantic questions | `rag` |

B1-Raw sorts unique CVEs by ID and uses the same records for every question about that product. The context preserves each included JSON record intact. BM25 resolves the product with the same parser as RAG, then ranks chunks by term matches in one pass. Both baselines use the shared evidence prompt and answer checks.

After the OpenSSH pipeline, use the published snapshot to build the question set. Then run five questions with Ollama. The default modes are B0 and B2. `--with-documents` selects B0, B1, and B2. [Local model setup](#local-llm-for-benchmarks)

```bash
python evaluation/datasets/build.py --from-processed
python src/config/check.py --stage evaluate --provider ollama
python evaluation/benchmarks/run.py --provider ollama --limit 5
```

Use `--dataset` to run a reviewed file and `--limit` for a short smoke test. The runner matches each question's raw run against the processed manifest for the configured data source. Reports and per-question outputs are stored under `$ARTIFACTS_DIR/evaluation/<timestamp>/`.

HTTP benchmark calls stream quietly by default to measure first-text latency and time per output token. Use `--stream` to also see raw LLM output as text deltas arrive, followed by the final validated answer and verdict.

```bash
python evaluation/benchmarks/run.py --provider ollama --limit 5
```

Streaming supports Groq, Gemini, Ollama and OpenAI. The live draft can contain the model's JSON envelope; scoring, CVE/citation filtering and saved answers still use the fully assembled, validated response. Stream completion is required: a dropped connection or provider error is recorded as a failed attempt, even if partial text was displayed. Provider usage is read from streaming events, including Groq's `x_groq.usage` and OpenAI's final response. HTTP retries retain the existing policy. `run.json` records whether streaming was enabled.

Streaming protocol references: [Groq SSE and completion marker](https://console.groq.com/docs/api-reference), [Groq streaming usage fields](https://github.com/groq/groq-python/blob/main/src/groq/types/chat/chat_completion_chunk.py), [Ollama NDJSON](https://docs.ollama.com/api/streaming), and [OpenAI Responses events](https://developers.openai.com/api/reference/resources/responses/streaming-events).

Try the raw and BM25 baselines together with RAG, or pass a single mode such as `--modes llm_bm25` to run it independently. Comparisons with a context baseline use a shared 6,000-character evidence limit by default. Use `--context-max-chars` to change it for the run. Whole blocks that exceed the full budget are skipped. RAG applies the limit after retrieval, including for version inventories. `run.json` records the enabled modes, selection rules, raw run IDs, and context limit.

```bash
python evaluation/benchmarks/run.py --provider ollama --modes llm_raw llm_bm25 rag --limit 5
```

The runner saves `run.json`, the selected `questions.jsonl`, and the processed corpus manifest when used. It appends each answer to `<mode>_results.jsonl` as soon as the response is available. Each row includes the question, expected CVEs and status, model answer, verdict, assertions and any error. After a clean stop or interruption, `summary.json` reports the target questions, rows available for all modes, scored questions, and failures per mode.

The comparison scores questions for which all enabled modes completed without a request or retrieval error. Each pair of modes gets a score difference such as `rag_minus_bm25`. An incomplete run has `completed: false` and a nonzero exit code. Use the answer logs to inspect individual failures.

Groq calls are spaced by six seconds by default. Use `--request-interval` to set the minimum interval between LLM attempts and `--max-retries` to change the default of two retries for HTTP 429 and transient server errors. The runner honors a `Retry-After` delay up to one minute and stops on an exhausted rate limit or HTTP 401, 403, or 404. Reported per-question latency excludes deliberate pacing and retry waits. `wall_seconds` includes them.

## Inspect saved answers in the terminal

```bash
python evaluation/experiment_tools/manual_check.py
# Or open a specific saved run:
python evaluation/experiment_tools/manual_check.py artifacts/evaluation/20261109T175123.151513Z
```

Choose a run, then type a question number or ID. The viewer compares the system's saved reference answer with B0, B1 and B2 in terminal tables:

- A verdict table shows each mode's conclusion and whether it matches the reference.
- An **LLM efficiency** table shows input/output/total tokens, reasoning and cached tokens where reported, attempts, retries, failures, failure rate, total/mean LLM request time and observed output tokens/second for that question. Usage remains visible for failed or filtered answers. Pipeline latency is shown separately.
- A CVE matrix shows **one CVE per row**, with `System`, `B0`, `B1` and `B2` columns. `YES` means present and expected, `! MISSING` means an expected CVE was omitted, and `+ EXTRA` means a returned CVE is outside the reference set. `ERROR` and `NOT RUN` remain distinct from missing CVEs.
- A per-question evaluation table shows CVE exact match, verdict match, combined match, precision/recall/F1, evidence CVE recall, citation URL precision, expected URL hits and correct abstention where applicable. The task criteria explain what to inspect for that question type. Undefined per-question ratios display `N/A`.
- The question text, full reference text, model answers and source links appear immediately on selection. The full answers are shown side by side below the CVE matrix.

The viewer opens with an LLM efficiency overview for the whole saved run, including mean tokens per question, LLM latency p50/p95/p99 and mean/p95 TTFT for streaming runs. Type `u` to show it again. It uses all saved responses per mode, including unpaired and failed ones. `NOT RUN` means no saved response, `NOT RECORDED` means missing instrumentation or a provider count, and an explicit empty `llm_requests` list means zero calls and zero tokens. Partial token totals show the number of reporting calls, such as `120 (2/3 calls)`. Compare “Responses with logs” with “Saved responses” before interpreting totals from older runs. This viewer reads completed logs; live streaming is enabled on `evaluation.run` with `--stream`.

The reference is the saved dataset label, with its draft/review status shown; agreement is not independent verification of factual correctness. CVE assertions and per-question rule checks use the current scorer version printed in the viewer, without rewriting `summary.json`. New results use `asserted_cves` when present. Legacy results use the scorer's conclusion-aware assertion heuristic, which excludes identifiers merely repeated during a pure abstention and may differ from older saved scores.

There is **no LLM judge** in this evaluator. Factual correctness, faithfulness and citation support show only existing human ratings with valid review provenance; otherwise they display `NOT REVIEWED`. URL overlap is distinct from whether a source supports a claim. Faithfulness requires access to the evidence actually supplied to the model. The viewer reads saved files only, works offline and uses Python's standard library. It does not generate answers, write ratings or modify the run. Widen the terminal for longer answers, or use `--width 160` if your terminal supports it.

| Input | Action |
| --- | --- |
| `12` or a question ID | Open that question directly |
| `n` / `p` | Next / previous question; Enter also advances |
| `a` | Repeat the full reference/model answers and sources |
| `u` | Show the whole-run LLM efficiency metrics again |
| `r` | Pick another random question that has saved answers |
| `/CVE-2024-6387` or any search text | Search questions and saved answers |
| `/` | Clear the search |
| `l` / `l 2` | List matching questions / show the second list page |
| `q` | Exit |

Missing or failed responses are shown with the corresponding mode, so an interrupted run can still be inspected. For formal annotations and rescoring, use the separate `evaluation.review` commands above.

## Run the OpenSSH pilot on Kaggle

This online smoke test captures one device applicability response. Set `LLM_PROVIDER=groq` in `.env`, prepare an OpenSSH snapshot, and add the settings below. Replace `owner` with your Kaggle username and set `KAGGLE_GITHUB_COMMIT` to the full Git commit hash to test. Use `KAGGLE_SMOKE_PROMPTS_FILE` to select another prompt file.

```dotenv
KAGGLE_KERNEL=owner/netvuln-rag-smoke
KAGGLE_DATASET=owner/netvuln-openssh-inputs
KAGGLE_GITHUB_REPO=https://github.com/PhanManhTan/netvuln-rag.git
KAGGLE_GITHUB_COMMIT=
KAGGLE_OUTPUT_DIR=artifacts/kaggle/rag-smoke
KAGGLE_SMOKE_PRODUCT=openssh
KAGGLE_SMOKE_QUESTION="Our SSH server is running OpenSSH 9.7p1. Are we affected by CVE-2024-6387, and do we need to upgrade?"
```

```powershell
python evaluation/experiment_tools/kaggle_rag_smoke.py
Push-Location artifacts/kaggle/rag-smoke/dataset
kaggle datasets create -p .
Pop-Location
kaggle datasets status owner/netvuln-openssh-inputs
kaggle kernels push -p artifacts/kaggle/rag-smoke/notebook --no-run
```

Once the dataset is ready, open the uploaded notebook in Kaggle. Attach the selected provider key under **Add-ons → Secrets**, such as `GROQ_API_KEY` for Groq. Select **Save Version → Save & Run All** to write `rag-status.json` and `rag-response.json`.

```powershell
kaggle kernels status owner/netvuln-rag-smoke
kaggle kernels output owner/netvuln-rag-smoke -p artifacts/kaggle/rag-smoke-output
```

For checkpoint benchmarks on Kaggle, use the notebook GPU to run each checkpoint and save its outputs separately. [Local benchmark setup and checkpoint comparison](#local-llm-for-benchmarks)

## Metrics

The main system evaluation has two metric groups, compared across the same benchmark modes:

| Group | Main measures | Report location |
| --- | --- | --- |
| Answer quality | CVE F1, CVE-and-verdict accuracy, citation URL matches, correct abstention and reviewed content quality | Per-mode quality summaries in `summary.json`; `answer_quality` rows in `metrics.csv` |
| LLM efficiency | Input/output/total tokens, mean tokens/question, mean and p50/p95/p99 request latency, streaming TTFT, observed output tokens/second, attempts, retries and failure rate | `summary.json` → `llm_usage`; `llm_efficiency` rows in `metrics.csv`; terminal check overview and question tables |

Every benchmark and offline rescore writes `metrics.csv` with `mode`, `metric_group`, `metric` and `value` columns. Missing values are blank. Efficiency includes every saved response, while quality comparisons use successful questions paired across all selected modes. Inspect saved question counts and log coverage when a run is incomplete. Offline rescoring derives efficiency from the original request logs and makes no new LLM calls. Existing saved runs can be inspected directly in the updated terminal viewer without regeneration.

New generations request JSON with separate `verdict`, `answer` and `asserted_cves` fields. Verdict scoring reads that field rather than finding negative words anywhere in the explanation. `asserted_cves` identifies CVEs asserted as answer content, separately from identifiers merely mentioned while abstaining. The response and its assertions still need factual review. Legacy outputs use a flagged text heuristic for compatibility; new malformed structured outputs are recorded as output errors rather than guessed into a valid verdict.

`scorer_version` identifies the metric implementation. `citation_url_precision` and `citation_url_coverage` measure expected URL matches only; older `citation_precision`/`citation_coverage` keys are compatibility aliases. These do not measure whether the page supports a claim. Manual factual correctness, faithfulness and citation support are reported separately with their own reviewed denominators and stay `null` without valid reviews. Metrics for absent verdict/conflict groups include denominators and return `null` instead of implying a failed test of that group. Inspect per-type/product slices and macro scores alongside CVE micro F1, which weights questions with many expected CVEs more heavily.

`summary.json` reports `llm_usage` per mode for all attempted questions. It includes input, output, and total tokens, plus reasoning and cached input tokens when the provider reports them. Output counts include reasoning where the provider includes it or reports it separately. `reported_attempts` gives the denominator for each token total. A missing provider count is `null` when no attempt reports that field. Modes that made zero calls used zero tokens.

Each answer row includes `llm_requests` with token counts, duration, and success for each generation attempt. The summary counts retries and calls whose responses were filtered after generation. `average_request_latency_seconds` measures the generation request, including network time and excluding retrieval and pacing. `questions_with_llm_call` shows how often each mode called the model.

`average_total_tokens_per_question` divides total tokens by all saved responses, including zero-call responses, only when every response has request logs and every attempt reports total tokens. Otherwise it is `null`. `retry_attempts` counts extra attempts after the first for each question; the runner makes one logical generation call per question. `failed_request_rate` uses attempts with a recorded success flag. Request latency percentiles use recorded attempt durations with linear interpolation. Pipeline latency has its own reported-question count and includes retrieval; it excludes deliberate pacing/retry waits.

`output_tokens_per_second` is the sum of reported output tokens divided by the sum of their matching successful request durations; `throughput_reported_attempts` records its sample count. It includes network and request overhead, and output tokens may include reasoning. It is not a measurement of decoding speed alone. Failure, token and latency reporting counts are exported alongside their metrics. Monetary cost is not measured by this evaluator.

The benchmark records `ttft_seconds` from request start to the first nonempty output text delta. This includes network time and excludes retrieval and deliberate pacing. A JSON opening brace counts as text. Metadata, role-only chunks, and reasoning-only events are skipped. The report shows mean and p95 TTFT, including failed attempts that emitted text. Custom generation clients can supply timing in `last_generation`.

Client time per output token (TPOT) is `(latency_seconds - ttft_seconds) / (output_tokens - 1)` for successful requests with at least two output tokens. The report shows mean and p95 across those requests. This is an estimate because a text delta can contain multiple tokens and request latency includes final stream metadata.

For Ollama, the benchmark saves the provider's `prompt_eval_duration` and `eval_duration` as `prefill_seconds` and `decode_seconds` in both streaming and nonstreaming runs. The report divides total decode time by the corresponding generated token count to get `decode_seconds_per_token`. It also records the mean prefill time for uncached prompt tokens. Each timing metric includes its sample count. Unavailable timings remain `null`. [Ollama chat API](https://docs.ollama.com/api/chat)

`evidence_cve_recall` measures the fraction of expected CVE mentions present in the selected evidence. Compare it with answer `cve_recall` to see whether a missing CVE was available to the model. It is `null` for B0 and for slices without expected CVEs.

The report includes exact CVE-set match, status accuracy, combined CVE-and-status accuracy, version status accuracy, CVE precision, recall and F1, citation URL precision and coverage, correct abstention, and latency. Version status accuracy uses the CVE/version checks as its denominator. The CVE-outside-catalog metric uses an optional global NVD snapshot. Refresh it with the following command.

```bash
python src/data_pipeline/cve_catalog.py --refresh
```

Metrics that require the global snapshot are `null` when it is unavailable. The report includes catalog metadata when its manifest matches the CVE list used in the run. A partial or older catalog can overcount missing IDs. Use a verified complete snapshot for claims about CVE existence.

## OpenSSH pilot results

The pilot ran B0 and B2 on the same 40 draft NVD questions with Groq `openai/gpt-oss-120b`.

| Metric | What it counts | B0 | B2 |
| --- | --- | ---: | ---: |
| Exact CVE set | Questions where the predicted and expected CVE sets are equal | 21/40 | 30/40 |
| Exact CVE set and status | Questions where both the CVE set and the verdict match | 15/40 | 29/40 |
| Version status accuracy | Correct verdicts within the 20 CVE/version checks | 9/20 | 17/20 |
| CVE micro F1 | Harmonic mean of precision and recall, counting each CVE once per question and pooling across questions | 20.3% | 96.8% |

Five inventory questions account for 157 of the 192 expected CVE mentions, so they carry most of the weight in micro F1. The pilot scorer inferred verdicts from text and checked citation URLs against expected URLs. Verifying whether a citation supports the explanation, severity, or remediation requires reviewing the claim and its evidence. The pilot used draft labels and covered B0 and B2; its original scores have not been overwritten by the updated scorer.

### Scored examples

| Question from the pilot | Draft answer | What happened |
| --- | --- | --- |
| Is OpenSSH `9.5p1` affected by `CVE-2023-51384`? | `affected` and the named CVE | Both modes named the CVE. B0 said `not_affected`, so it passed the CVE-set check and failed the verdict check. B2 matched both. |
| Which OpenSSH CVEs in the snapshot belong to `CWE-1284`? | `CVE-2026-59997` | B2's top five missed the expected CVE and the answer abstained. The scorer marked the CVE set wrong. |
| Which OpenSSH CVEs in the snapshot belong to `CWE-284`? | `CVE-2023-51384` | B2 named the expected CVE. The verdict parser interpreted uncertainty about the other candidates as an abstention and marked the answer wrong. A manual check of CWE membership counted this case as correct. |
