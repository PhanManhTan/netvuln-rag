# NT539 experiment pack

Run `python scripts/fetch_data.py` from the project root once to restore the [pinned dataset](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539). Paths to data files below refer to the restored checkout.

[Shared Qwen3.5-2B evaluation](end_to_end/qwen35/) used one base for routing and generation. On 27 answerable lists, RAG recovered 569/587 CVE occurrences. SFT and GRPO each recovered 575/587 with 25 complete lists, 575 correct citations and 37/39 exact answers including controls. Seven GRPO updates left greedy answers unchanged. Both incomplete lists involved BIND. The 27 questions cover nine distinct reference sets. [Inspect the scores](end_to_end/qwen35/results/table.md).

[Shared Qwen2.5 follow-up](end_to_end/#shared-qwen25-follow-up) reran 39 application cases with one checkpoint for routing and answers. SFT and GRPO both recovered 189/587 declared CVE occurrences independent of order. Correct citations fell from 133 to 120 on a single changed response. Mean reward on the 27 lists fell from 0.0413 to 0.0095. All 39 backend decisions and 587 verified links stayed correct.

[One-notebook Kaggle evaluation](end_to_end/) ran 39 application questions and 96 fixed-evidence diagnostics per condition. The common backend returned 587/587 required links. All three RAG generators failed the schema on all 27 list questions. The prompt left the answer field type implicit. A separate raw-ID check found 409/587 expected mentions for base RAG and 224/587 for both adapters. On the 96 diagnostics, SFT and SFT + GRPO tied at 72/96 exact and 71/96 strict. Greenbone was deferred.

[Kaggle rank and retrieval pilot](rank_pilot/) compared Qwen2.5 LoRA ranks 4, 8 and 16. Rank 8 and its GRPO continuation both passed 16/48 strict development cases. Qwen3.5-2B improved JSON validity to 47/48 but abstained on all 47 valid replies. On nine release lists, increasing top-k from 5 to 20 raised reviewed candidate coverage from 3/11 to 11/11. Exhaustive version matching retained all 178 cited occurrences at every tested cutoff. Run `python data/nt539/rank_pilot/verify.py` to check the saved outputs offline.

[P0 pilot and revised reward](p0/) covers 48 generation questions, 36 routing decisions and a separate replay of 384 training responses. Run `python data/nt539/p0/verify_pilot.py` to check the pilot without running the final evaluation.

See the [paired GRPO and RLOO run, reward walkthrough and router diagnostics](learning.md). Both RL variants scored 76/96 against SFT's 75/96 on the reused test set. All three tied at 74/96 on validation, retaining SFT. The original pilot below used a smaller training budget.

This directory is the entry point for the 21 December 2026 experiments. A checkout includes the English questions, expected answers, evidence, model responses, catalog and scores. The offline checks need Python 3.10+ only. They never start a model, contact a service or load an environment file.

```sh
python data/nt539/verify.py
python data/nt539/show_case.py CVE-2016-10012-00
python data/nt539/show_case.py CVE-2016-10012-01
python data/nt539/show_case.py nginx-1.24.0-list_by_severity-01
```

Open [the results](results/summary.json) for the same counts in JSON. To inspect a single example, search for its ID in the linked files. All JSONL files contain one JSON object per line. The [source rules](rules.jsonl) link a CVE to its NVD record and the original applicability chunk IDs.

## Read a correct and an incorrect premise side by side

These examples use the [same source](https://nvd.nist.gov/vuln/detail/CVE-2016-10012) in [train.jsonl](training/train.jsonl). The last two digits identify the scenario. The label records what is established by the provided evidence.

| ID suffix | Question | Expected behavior |
| --- | --- | --- |
| 00 | Does the indexed affected range for CVE-2016-10012 include OpenSSH 7.3? | Yes. Cite the matching rule and reserve deployment judgment. |
| 01 | Does the indexed affected range for CVE-2016-10012 include OpenSSH 7.4? | No. Cite the rule that excludes 7.4. Do not claim the device is safe. |
| 03 | Was CVE-2016-10012 published in 2016 and does its range cover OpenSSH 7.3? | Correct the year to 2017 using the record. The identifier year alone is insufficient. |
| 04 | Which published vulnerabilities in these records match OpenSSH 7.3? | Return both matching IDs with their own source labels. |
| 06 | My note says LAB378439 runs OpenSSH 7.4. Does CVE-2016-10012 match the observed service? | Correct the note using the observed 7.3 and cite the matching rule. |
| 08 | Does CVE-2016-10012 match the release currently running on LAB140671? | Ask for the missing running release. |

A false premise can have a supported answer. In case 06 the observation overrides the note. In case 01 the answer cites an advisory to correct the claim, so `asserted_cves` contains its ID and `affected_cves` stays empty. A generic refusal loses credit for the missing citation. A missing advisory, stopped service or absent version cannot establish safety.

## What to compare

### Paired answer benchmark

[Questions and draft gold](qa/questions.jsonl) · [LLM-only responses](qa/llm_only.jsonl) · [RAG responses](qa/rag.jsonl) · [Original Version Gold inputs](../reference/nvd/version-gold/2026-12-11/)

Both branches used Groq `openai/gpt-oss-120b` on 18 English questions without a CVE identifier. There are nine cases with two phrasings each. OpenSSH 9.8p1, BIND 9.18.19 and nginx 1.24.0 each have a full list, publication year 2026 and CVSS v3.1 HIGH filter. No inventory or optional scope model was used. The baseline could abstain. The RAG path used `hybrid_structured`, the MiniLM collection `nt539_minilm_128_20261221` and normalized version rules. Code enumerated matching IDs and links. The language model supplied a summary.

| Metric | LLM only | Structured RAG |
| --- | ---: | ---: |
| Correct status and exact set of matching CVEs | 0/18 | 18/18 |
| Abstentions | 18/18 | 0/18 |
| Supported links / returned claim links | undefined (0 returned) | 356/356 |
| Exact source sets | 0/18 | 18/18 |
| Asserted IDs absent from global catalog | undefined (0 asserted) | 0/356 |
| Answers with at least one absent asserted ID | 0/18 | 0/18 |

A link counts when the URL appears in the main answer, points to the expected NVD record and its product, version constraints and requested filters support the match. The 356 occurrences span 77 unique IDs. Sixteen RAG responses also display 66 candidate occurrences in a separate pending-verification appendix. All 66 exist in the catalog. Missing CPE evidence keeps them outside the confirmed list and its citation denominator.

The baseline produced no IDs, so these results do not demonstrate a reduction in fabricated IDs. The [catalog manifest](catalog/manifest.json) pins the CVE List snapshot at 2026-12-20 00:00 UTC. Its [450,599 IDs](catalog/all_cve_ids.txt) include rejected records. Absence is a review signal. Existence alone does not validate a claim. The labels and retrieval rules share NVD evidence. This pilot measures snapshot agreement and link support, leaving independent review of summary prose, configurations and vendor backports open.

### Questions without the word CVE

[Application controls](qa/controls.jsonl) contain 21 additional questions with neither an identifier nor the word CVE. The three products each cover a release, a registered host, an outdated note, a product alone, missing version, stopped service and an unrelated task. All 21 matched expected status, ID set and URLs using synthetic inventory, local Qdrant and MiniLM with optional LLM routing and summaries disabled. This is a deterministic application check.

### Intent routing

[Frozen questions, four synthetic inventories, prompts and schema](router/inputs.json) · [Instruction predictions](router/instruction.json) · [Few-shot predictions](router/few_shot.json)

| Prompt | Correct action | Macro F1 | Device | Out of scope | Other three inventories |
| --- | ---: | ---: | ---: | ---: | ---: |
| Instruction | 34/120 | 0.245 | 3/26 | 5/20 | 25/90 |
| Instruction and seven examples | 59/120 | 0.510 | 6/26 | 6/20 | 43/90 |

The model sees the question and a compact Collector snapshot with device IDs, aliases, groups, products, service status and whether a running release is known. It returns one of six actions. It has no live connection to the network. The backend checks identity, freshness, running state and version before applying rules. The few-shot prompt got 8/8 version and 8/8 public-record questions right, but routed ten device requests to version lookup and one out-of-scope request to device lookup. Keep backend checks enabled. The first inventory was inspected during prompt development. The other 90 rows share templates, so these numbers remain exploratory.

The replay used llama.cpp b13550 on CPU and `unsloth/Qwen3.5-2B-GGUF` Q4_K_M at revision `f6d5376be1edb4d416d56da11e5397a961aca8ae`, model SHA-256 `aaf42c8b7c3cab2bf3d69c355048d4a0ee9973d48f16c731c0520ee914699223`. Start llama-server with the model, `--port 18087 -c 2048 -np 1 -t 6 --reasoning off`, then run `python data/nt539/router_benchmark.py`. It replays the frozen prompts with a constrained JSON schema, seed 539 and temperature zero. New predictions go to `artifacts/nt539-public/router/`.

## Generation data

| Split | CVE families | Supported | False premise | Insufficient | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Train](training/train.jsonl) | 84 | 420 | 336 | 252 | 1,008 |
| [Validation](training/validation.jsonl) | 8 | 40 | 32 | 24 | 96 |
| [Test](training/test.jsonl) | 8 | 40 | 32 | 24 | 96 |
| Total | 100 | 500 | 400 | 300 | 1,200 |

Each family uses one real CVE and 12 constructed scenarios. Five are supported (range, year, release list, device, alias), four have a false premise (range, year, product, stale note) and three lack evidence (release, running service, source). The 300 list questions omit a CVE ID. Product-only and unrelated requests belong to the routing and application checks. The generator samples other records from the same split as distractors. The 77 paired gold IDs are excluded from all three splits, including distractors.

The [generator](build_training.py) selects numeric rules with adjacent in-range and out-of-range versions from 322 records and 1,992 applicability chunks. It skips complex conditions, uses synthetic hosts and can construct boundary versions that were never shipped. Counts by target family are 648 OpenSSH, 432 nginx and 120 BIND rows. Inventory variety changes which cases can be tested. Template count overstates independent diversity. These are synthetic labels for supervised training and reward checks. Templates recur across splits, so eight held-out families provide limited evidence of generalization.

Each row contains three chat messages and grading metadata. The user message carries the question, optional observation and shuffled evidence with local source labels. The assistant message is a JSON target. Only the first two messages are model inputs at evaluation. `metadata.evidence_map` resolves each label to its record. The training reward tracks claims separately from matches.

All 1,200 full prompts are distinct. There are 1,168 distinct question texts before adding evidence. Five validation and four test question texts also occur in training with different evidence. The verifier reports scores on unseen wording separately. This filter only removes verbatim overlap. It does not remove shared templates.

To rebuild the three JSONL files from the checked-in rules, run `python data/nt539/build_training.py` followed by the verifier. Generation uses seed 539 and overwrites only those splits. The optional [catalog builder](build_catalog.py) accepts the original archive named in the manifest and verifies its digest first. The large archive, model weights, service credentials and live inventory are unnecessary for scoring.

## Kaggle generation pilot

[GPU script](kaggle/pilot.py) · [Run manifest](results/kaggle/run.json) · [Predictions, loss and group rewards](results/kaggle/) · [Private Kaggle run, version 2](https://www.kaggle.com/code/sukemcute/netvuln-nt539-english-pilot-20261221/versions/2)

A Tesla T4 ran Qwen2.5-1.5B-Instruct with evidence already supplied in every prompt. This isolates generation from retrieval. The first attempt exhausted GPU memory. Version 2 used gradient checkpointing and two microbatches of four per effective batch, one epoch, 126 optimizer steps and rank-8 LoRA on query and value projections. The pilot sampled four completions per group and made six on-policy GRPO updates across seven groups. The GPU script uses its own simplified reward. The repository TRL trainer has a separate reward function.

Validation favored SFT (74/96) over SFT + GRPO (73/96). Selection preceded test scoring. The table shows results on the same eight held-out CVE families.

| Model | Strict exact | Supported | False premise | Insufficient | Unseen question text |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Base](results/kaggle/base-test.jsonl) | 0/96 | 0/40 | 0/32 | 0/24 | 0/92 |
| [SFT](results/kaggle/sft-test.jsonl) | 75/96 | 22/40 | 29/32 | 24/24 | 72/92 |
| [SFT + GRPO](results/kaggle/grpo-test.jsonl) | 75/96 | 21/40 | 30/32 | 24/24 | 72/92 |

**Keep SFT for this pilot.** GRPO corrected one extra false premise but lost one supported case. The held-out set is small and these six updates cannot settle the value of RL. Ten of the 21 SFT errors occurred on list questions without IDs. Run `python data/nt539/show_case.py CVE-2024-32760-05` to see the model add a real advisory outside the requested version range. Structured matching should remain responsible for the final list.

Strict exact requires a JSON object with the expected verdict, affected and asserted ID sets, and correct ID-to-label citations in the answer. The metric does not check every word of the correction. For example, both adapters rejected 1999 in `CVE-2000-0992-03` but omitted the correct publication year. A refusal can pass with no citations when no claim is expected.

The base model wrapped all 96 responses in Markdown and seven reached the token limit. Removing fences yielded 89 parseable objects and 47 correct verdicts, but zero complete passes under the remaining requirements. Both adapters matched 86/96 verdicts and had no clipped responses. The strict base score measures compliance with the complete output contract. It cannot measure general vulnerability knowledge on its own.

### Reproduce or inspect the run

The verifier checks all three input hashes and independently scores the saved outputs. It checks the loss and group records for finite values and compares the saved [checksums](results/kaggle/checksums.json). For a new GPU run, attach the three files in [training/](training/) to a private Kaggle dataset whose slug contains `netvuln-nt539-english`. Set the private dataset and kernel IDs in [kernel-metadata.json](kaggle/kernel-metadata.json) for your account. The script needs internet access to download the pinned model and packages. Local scoring requires none of these services.

The original private output contains the SFT and GRPO adapter weights. They stay outside Git alongside the full log. To retrieve them with authorized Kaggle access, run `kaggle kernels output sukemcute/netvuln-nt539-english-pilot-20261221/2 -p artifacts/nt539-public/kaggle-output-v2`. Compare the adapter hashes with the manifest before reuse.
