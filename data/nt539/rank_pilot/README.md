# How many CVEs survive retrieval and generation?

This development pilot uses two private Kaggle notebooks and a local replay of the frozen 11 December 2026 NVD snapshot. All questions and lab names are synthetic. It reuses existing development labels and does not touch the main test split.

## Review without a GPU

Run `python data/nt539/rank_pilot/verify.py` from the repository root with Python 3.10 or later. The verifier regrades predictions, checks training data hashes and GRPO rewards, compares NVD links to the cited IDs, and checks all five retrieval cutoffs against the same labels. See [the computed metrics](results/summary.json), [questions and model outputs](results/) and [the rubric](../../../training/p0_reward.py). No Kaggle credentials or model weights are needed for the offline review.

## What changes when top-k increases?

Nine list questions cover three software releases, each with an unrestricted list, a 2026 publication filter and a HIGH CVSS 3.1 filter. The 178 matches count a CVE again when it answers another question. The 11 reviewed candidate occurrences represent six distinct CVEs also counted per question. Their labels come from `verified_missing_cpe` in [answers.csv](../../reference/nvd/version-gold/2026-12-11/answers.csv). These candidates remain outside the confirmed list.

| k | Gold occurrences in the raw RRF top-k / 178 | Correctly cited after exhaustive matching / 178 | Candidates shown | Reviewed candidates found / 11 |
| ---: | ---: | ---: | ---: | ---: |
| 3 | 11 | 178 | 21 | 1 |
| 5 | 17 | 178 | 33 | 3 |
| 10 | 40 | 178 | 54 | 9 |
| 20 | 75 | 178 | 79 | 11 |
| 50 | 145 | 178 | 85 | 11 |

Use **k = 20** as a starting point for this snapshot when candidate coverage matters. It was the smallest tested cutoff to recover all reviewed candidates. Moving from 20 to 50 surfaced six more candidates without an additional reviewed hit. There are no labels for every other candidate, so the table cannot establish their precision. The BIND list had a reviewed candidate at rank 13 and the BIND severity query had one at rank 15. The settings default stays at 5.

[The sweep](k_sweep.py) holds the raw scope decisions fixed. It runs actual retrieval separately at each cutoff using local MiniLM embeddings, in-memory Qdrant and BM25. The per-CVE RRF pool in each branch is max(3k, 10). RRF prioritizes the hits shown first. VersionMatcher examines every in-scope record and appends other confirmed matches in stable order. Only trusted record URLs are used. The separate missing-CPE lane applies product and available metadata filters, then dense ranking. These lanes have different denominators. Inspect [all 45 ranked outputs](results/top_k.jsonl).

## What the router got wrong

[The 19 requests](pipeline_probe.py) use a Q4_K_M Qwen3.5-2B local router at temperature zero with a JSON schema, the English few-shot instructions and a compact synthetic inventory. Six questions name releases, three use device observations, five should be refused, four need clarification and one has a stopped service. The raw model chose the intended action in 8/19 cases. The router and backend together delivered the expected status and exact cited set in [17/19 cases initially](results/before_parser_fix.jsonl). They missed the word ?release? and ignored a year placed before ?published?. The [same 19 cases](results/pipeline.jsonl) passed after parser fixes. This is a regression check on the development cases used for debugging. The raw action score and final output score measure different things.

The structured replay disables free-form summaries. It uses the gold answers only for scoring. It checks IDs and NVD URL mappings, without establishing patch status or actual device exposure. A shared alias requires clarification. For LARCH the observed release takes precedence over the old note.

## Which LoRA rank helped?

The [Qwen2.5 notebook](qwen25.ipynb) starts with the original 1.5B-Instruct checkpoint and merges the same prior SFT adapter trained on 1,008 examples. Each run then trains a separate low-rank update on the query and value projections. Rank changes the size of the additional update. The prior SFT adapter remains intact. Each arm sees the same [144 examples](../p0/cases/varied.jsonl) once in the same order, with 18 optimizer steps, batch size 8, learning rate 0.00005, alpha twice the rank, dropout zero and seed 539.

[The probe](../p0/cases/probe.jsonl) has six cases per family. It covers inclusion, exclusion, one match, several matches, long lists, zero matches, missing evidence and context corrections. The 48 prompts require 69 affected ID occurrences spanning 15 distinct IDs. All 21 IDs in the probe evidence are absent from both the original 1,008 training examples and the new 144. The literal questions are disjoint. Both sets still use related templates, and repeated use of the probe for model selection makes this a development result. A strict pass requires the right verdict, exact affected and asserted sets, matching IDs in prose, correct local source labels and the applicable explanation checks. The citation column includes cases that correctly require no citations. It measures question-level compliance. Invalid responses recover zero usable IDs. The scorer checks specific correction patterns and cannot guarantee every free-text claim is true.

| Model and training | Strict / 48 | Verdict / 48 | Citation checks / 48 | Unrecovered / 69 | Invalid | Clipped |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Qwen2.5 r4 | 14 | 35 | 26 | 40 | 0 | 0 |
| Qwen2.5 r8 | 16 | 36 | 25 | 44 | 0 | 0 |
| Qwen2.5 r16 | 14 | 34 | 26 | 48 | 0 | 0 |
| Qwen2.5 r8 + GRPO | 16 | 36 | 25 | 45 | 0 | 0 |
| Qwen3.5 original | 0 | 1 | 1 | 69 | 46 | 20 |
| Qwen3.5 r8 | 0 | 20 | 7 | 59 | 1 | 0 |

Rank 8 won the strict selection rule. Rank 4 missed fewer IDs. The previous [varied continuation](../p0/) scored 17/48 using a different update strategy. All new Qwen2.5 arms missed all six long-list questions on strict grading. The 16 training groups contained four sampled responses each. Thirteen groups produced a gradient update at learning rate 0.000005. The others had no usable reward contrast. The GRPO step uses within-group standardized rewards and a single on-policy update without a separate KL term. It did not change which questions passed. These results do not justify replacing the existing serving model.

The Qwen3.5-2B text model started without the earlier 1,008-example SFT. Its rank-8 update targeted q_proj, v_proj and in_proj_qkv. After 18 updates, valid JSON rose from 2/48 to 47/48. **All 47 valid responses chose insufficient_evidence.** In probe-05-long it even put a matched ID into the affected list while abstaining. Only seven citation checks passed. The 58 misses in the training log cover valid JSON only. The invalid reply adds one further unrecovered ID. The raw responses contained two per-question ID occurrences outside the supplied evidence, yet all 54 raw ID occurrences appeared in the frozen 450,599-ID catalog. This illustrates the difference between citing a real but unsupported CVE and inventing an identifier. Catalog membership includes rejected records. The training histories, target layers and numeric precision differ, so this pilot cannot rank the two model families fairly.

## Can a model copy a verified list?

The [local retrieval step](results/pipeline.jsonl) supplied nine verified lists. We froze the question, release and cited IDs before replay on Kaggle. The generator saw every match in its batch, without distractors or the label file. The task measures copying a verified answer into the required format. These lists come from known releases and overlap training topics. This test cannot establish generalization to new products.

| Adapter | Input per generation | Token cap | Strict batches | Complete lists | Unrecovered / 178 | Clipped |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| r8 | Full list | 480 | 1/9 | 1/9 | 149 | 3 |
| r8 + GRPO | Full list | 480 | 1/9 | 1/9 | 149 | 3 |
| r8 | Full list | 1,600 | 3/9 | 3/9 | 104 | 0 |
| r8 + GRPO | Full list | 1,600 | 4/9 | 4/9 | 104 | 0 |
| r8 | Up to 4 IDs | 480 | 38/48 | 5/9 | 21 | 0 |
| r8 + GRPO | Up to 4 IDs | 480 | 37/48 | 5/9 | 25 | 0 |

[Token counts](results/budget.json) explain why the original comparison needs a length control. A compact JSON example including every ID in the prose and both arrays took 403 to 1,321 tokens including EOS. Eight of nine compact examples exceeded 480. The longest four-ID example took 199 tokens. These examples show the cost of the chosen representation, without asserting an absolute minimum. [budget.py](budget.py) uses the pinned Qwen2.5 tokenizer. The high-cap run kept the nine full-list prompts, weights, greedy decoding and seed. Removing the short prompts changed batch composition.

A larger cap removed all clipping. Both adapters still missed 104 occurrences, so a larger output window alone did not solve list omission. The grouped run recovered 157/178 IDs for SFT and 153/178 for GRPO. There is no evidence of a consistent GRPO gain across these settings.

For a list to pass, every batch must pass strict checks. Splitting increased the number of generations from 9 to 48 and increased the aggregate output budget. An invalid JSON response counts as recovering no usable IDs. The [validated answers](results/validated.jsonl) keep only IDs from accepted batches, substitute the verified records for failed batches and rebuild citations with the original source URLs. The offsets identify each substitution. This deterministic fallback preserves the evidence by construction. Its coverage must be reported separately from model accuracy.

## Reproduction and provenance

- [Kaggle Qwen2.5](https://www.kaggle.com/code/sukemcute/netvuln-nt539-rank-pilot-20261221) ran the rank sweep as a script in version 1. [prepare.py](prepare.py) builds that script from [sweep.py](sweep.py) and the checked-in reward. The local notebook contains the same training code. Version 2 is the follow-up notebook built by [followup.py](followup.py) using the two rank-8 adapters. Version 3 reruns just the nine full lists with a 1,600-token cap using the same script with `--long`. The model inputs contain the question, observed or requested version and verified public matches. No expected response is provided.
- [Kaggle Qwen3.5](https://www.kaggle.com/code/sukemcute/netvuln-nt539-qwen35-2b-20261221) runs [qwen35.ipynb](qwen35.ipynb). [prepare_q35.py](prepare_q35.py) generates both training notebooks. Version 1 encountered an incompatible optional torchao package. Version 2 failed a finite-gradient check on FP16. Version 3 removes that unused package in the disposable notebook environment and uses FP32.
- The [adapter manifest](results/adapters.json) identifies weights stored outside Git. The private datasets contain the two P0 splits and the two replay adapters. The English pilot supplies the Qwen2.5 parent. GPU runs require authorized Kaggle inputs and internet access for the pinned models and packages.
- To rerun local retrieval in the refactored application workspace, set PYTHONPATH to include the repository and src. Run pipeline_probe.py followed by k_sweep.py. Both use the local index export under artifacts/evaluation/nt539-online-20261221 and the cached MiniLM model. The pipeline probe also requires llama-server and the Q4_K_M router under artifacts/nt539-public. The compact review archive contains the frozen outputs for offline scoring and omits external binaries and weights.
