# P0 pilot ? 21 December 2026

**Decision.** Keep the existing SFT checkpoint. Use the application version matcher to enumerate matching records and attach citations. Prioritize recall on valid lists before promoting a new adapter. The new data reduced false positives but increased missed matches. No production settings changed. The main test split and paired benchmark were not run.

[Private Kaggle job](https://www.kaggle.com/code/sukemcute/netvuln-nt539-p0-pilot-20261221) ? [Training script](kaggle/run.py) ? [Predictions and manifests](results/) ? [Detailed scores](results/summary.json) ? [Scope examples](scope_cases.txt)

## One experiment per question

| Question | What changed | What stayed fixed |
| --- | --- | --- |
| Does more diverse data help? | Continue SFT on either [control](cases/control.jsonl) or [varied](cases/varied.jsonl) data. | Same starting LoRA, 144 examples, 18 optimizer updates, learning rate, seed, decoding and 48 [probe questions](cases/probe.jsonl). |
| Does the reward detect the intended errors? | Regrade saved answers with [the P0 scorer](../../../training/p0_reward.py). | Identical responses, including 384 prior RL training samples. No RL updates. |
| Can inventory rules improve routing? | Inspect exact name, alias, group, release and scope patterns before deciding whether to accept the model action. | Same [36 questions](scope/inputs.json) and two simulated inventories. |
| Can code enumerate a complete list? | Evaluate the application VersionMatcher against every supplied record. | Same 24 list prompts with resolved product, version and evidence IDs supplied. |

## Generation results on the pilot

The Qwen2.5-1.5B-Instruct base remained frozen. The Kaggle T4 job restored the same SFT LoRA tensors before each continuation, created a fresh optimizer and saved separate weights. Each example had equal loss weight. The control processed 55,387 input and 9,998 target tokens. The varied arm processed 81,847 and 15,861. The study matches update count and examples, not token budget. Control replays previously seen training examples. The varied arm mixes new prompts and a different task distribution.

| Metric | Original LoRA | Control continuation | Varied continuation |
| --- | ---: | ---: | ---: |
| Original exact metric | 19/48 | 16/48 | 22/48 |
| P0 exact with explanation checks | 15/48 | 12/48 | 17/48 |
| Verdict correct | 35/48 | 32/48 | 35/48 |
| Exact affected, asserted and prose ID sets | 19/48 | 16/48 | 22/48 |
| Required citation mappings correct | 25/48 | 25/48 | 27/48 |
| Matching IDs recovered | 30/69 | 30/69 | 26/69 |
| Missing matching IDs | 39 | 39 | 43 |
| Wrong IDs selected from the evidence | 25 | 27 | 17 |
| IDs outside supplied evidence across all fields | 0 | 1 | 0 |

The observed gain in P0 exact over the original adapter is two questions. Retrieval completeness declined from 43.5% to 37.7%. Citation mapping is scored per response. An answer with no required assertions and no citations can pass it. An ID outside the provided records is unsupported for that prompt. This alone does not prove that the identifier was fabricated globally.

### Failure patterns

The table uses the original exact metric, which requires the correct verdict, both ID sets and matching source labels. P0 also checks the reason given for corrections and abstentions. Both versions are in [the summary](results/summary.json).

| Six questions per row | Original | Control | Varied |
| --- | ---: | ---: | ---: |
| No matching records | 0 | 0 | 1 |
| One match | 2 | 2 | 4 |
| Two or three matches | 2 | 2 | 2 |
| Four to eight matches | 0 | 0 | 0 |
| Inside a boundary | 6 | 6 | 2 |
| Outside a boundary | 0 | 0 | 5 |
| Year filter or stale user note | 5 | 4 | 2 |
| Missing release, missing advisory or stopped service | 4 | 2 | 6 |

For example, compare `probe-03-inside` and `probe-03-outside` in the source and predictions. The paired version changes force a decision about a boundary. For long lists, the model still omits records. On all 24 list cases the [application matcher](version_check.py) reproduced the expected sets and label mappings, covering 59 IDs. The original and varied models passed four and seven list cases respectively on the original metric. The matcher uses normalized rules derived from the same sources as the labels. This is a consistency check with the target and evidence supplied. It cannot measure live retrieval, device resolution, prose accuracy or independent deployment exposure.

### Coverage and limitations

The pilot has 21 development evidence families across OpenSSH, nginx and BIND. Thirteen families were outside the earlier training and validation splits and eight come from the earlier validation pool. They do not occur in the original SFT training pool or either continuation. There are 48 distinct probe questions with wording different from the new training templates. Some releases are constructed numerical neighbors. Only OpenSSH provided enough matching records for the long-list probe cases. There is only one eligible BIND family in the probe. Long-list training reaches 12 matches, while the probe stops at eight. These are synthetic diagnostics with one seed. They do not establish performance on independently reviewed or 30-ID lists.

## Reward design and LoRA updates

When only the score changes, no training is needed. The optional TRL callback passes the gold fields and required correction facts to the scorer separately from the prompt. A future policy update can use `--reward p0 --train-file varied.jsonl` with the original adapter and its matching base model. Existing training runs keep their original scorer by default. This pilot measures the reward offline. It does not claim that training with it improves the model.

For a well-formed answer, the [reward](../../../training/p0_reward.py) starts with 0.20 for verdict, 0.20 for exact ID sets and mentions, 0.20 times affected-set intersection over union, 0.25 times citation recall and 0.15 for passing the applicable explanation checks. The following deductions apply before clipping to a minimum of ?1.

| Error | Deduction or ceiling |
| --- | --- |
| Missing required matches or claims | 0.35 times the fraction of distinct required IDs missed in any required field |
| Irrelevant affected ID present in evidence | 0.20 per ID, capped at 0.60 |
| ID outside evidence in prose or either ID field | 0.75 per ID and a maximum reward of ?0.50 |
| Incorrect or unattached source label or unpaired ID | 0.25 per error, capped at 0.75, with maximum final reward zero |
| Wrong verdict | Maximum final reward zero |
| Failed correction or abstention reason | 0.35, plus loss of the 0.15 explanation credit |
| Invalid JSON schema or duplicate IDs | ?1 total |

The scorer checks local CVE-to-source pairs, so swapping two labels in the same sentence fails. Corrections use English patterns and recorded facts for the publication year, product, range, observed version or missing evidence. A year appearing only inside a CVE ID cannot earn credit. Pattern checks can miss valid paraphrases and cannot certify all prose. The patterns were refined using pilot outputs, so P0 exact is exploratory.

On each of the two old RL training runs, 14 false-year completions previously got the maximum reward. The revised scorer retained ten and rejected the four that omitted the correct year. Across each set of 192 samples, maximum scores fell from 120 to 106 for GRPO and from 119 to 105 for RLOO. A drop in maximum scores measures stricter grading, not better generation.

## Routing on new wording

| Method | Correct action | Out-of-scope routed to retrieval | Device recognized |
| --- | ---: | ---: | ---: |
| Qwen3.5-2B few-shot | 22/36 | 3/6 | 1/6 |
| Rules with clarification fallback | 27/36 | 0/6 | 6/6 |
| Rules with model fallback | 33/36 | 1/6 | 6/6 |

Each of six actions has six questions. One alias maps to both machines and the second inventory has different registered names. The hybrid failed on a fleet request, a CVE applicability question for nginx without a release and a less common version phrasing. Keep the independent release requirement in the backend. These pilot rules have a limited English vocabulary and were not installed as the serving policy.

## Reproduce

Run from the repository root with Python 3.10+.

```sh
python data/nt539/p0/verify_pilot.py
python data/nt539/p0/verify_pilot.py --case probe-03-outside
```

This offline command rebuilds the input cases in memory, checks input and output hashes, regrades all saved pilot responses, verifies the rule enumeration output and replays training rewards. It does not call a model or read the final test split. To rerun application matching with project dependencies installed, run `python data/nt539/p0/version_check.py`. The optional [router runner](scope.py) expects a local llama.cpp server on port 18089 with the [recorded Q4 model](../README.md#intent-routing). Running the builders or live inference again overwrites the corresponding files, so use a separate checkout for new experiments.

The two new adapter files are held locally under `artifacts/nt539-public/p0-output-v1/p0/`. Their hashes are recorded in [checksums.json](results/checksums.json). The original adapter has a different hash and remains intact. The raw weights and private credentials are excluded from Git.
