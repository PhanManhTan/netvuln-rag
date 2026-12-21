# What the model learned from the examples

## Matched Kaggle results

[Private run](https://www.kaggle.com/code/sukemcute/netvuln-nt539-rloo-grpo-20261221) · [Saved samples and predictions](results/rl/) · [Training script](kaggle_rl/compare.py) · [Offline summary](results/summary.json)

| Method | Validation | Test | Supported | False premise | Insufficient | Unseen wording |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| SFT | 74/96 | 75/96 | 22/40 | 29/32 | 24/24 | 72/92 |
| SFT + GRPO | 74/96 | 76/96 | 22/40 | 30/32 | 24/24 | 73/92 |
| SFT + RLOO | 74/96 | 76/96 | 21/40 | 31/32 | 24/24 | 73/92 |

SFT remains the validation choice under the tie rule. GRPO had 24 active groups and 13 updates. RLOO had 25 active groups and 14 updates. Each skipped one clipped group. The original six-update GRPO pilot is recorded separately in [the first run](results/kaggle/).

Both methods corrected the false version claim in `CVE-2016-8858-01`. RLOO also corrected `CVE-2024-32760-01` but incorrectly rejected the supported BIND year and version question `CVE-2022-0635-02`. The one-question net improvement leaves no clear winner.

### A reward error worth fixing

Run `python data/nt539/show_case.py CVE-2016-10012-03` to see the source, four sampled responses and advantages for each method. In this follow-up, rewards were 1, 0.45, 1 and 1. Only sample 4 explicitly corrected the publication year to 2017. Samples 1 and 3 received full credit for matching fields and citations despite unreliable explanations.

For each method, four of 14 maximum-reward completions on the four false-year training prompts omitted the correct year outside the CVE ID. Samples are correlated across both runs. The verifier recomputes this diagnostic from the saved text. An improved reward should validate the corrected fact against the record and penalize contradictory prose. This diagnostic leaves the original rewards unchanged.

For a repeat run, attach the original private dataset and the pilot kernel output using [the metadata](kaggle_rl/kernel-metadata.json). The runner checks the SFT weight hash and all split hashes. Run `python data/nt539/verify.py` to reproduce the recorded scores offline, including all 384 sample rewards and the active groups' advantages.

The [paired QA benchmark](README.md#paired-answer-benchmark) measures a complete application. The generation runs on this page give the model the evidence directly. They measure whether it can select the right records and cite them. The optional intent router has a separate model, prompts and test set.

## Does the dataset explain the errors?

The training verdicts are balanced at 504 matches and 504 insufficient-evidence responses. The distribution changes when questions are separated by task.

| Evidence and answer patterns | Train | Validation | Test |
| --- | ---: | ---: | ---: |
| ID-free lists with no matching record | 0 | 0 | 0 |
| ID-free lists with a single match | 157 | 18 | 21 |
| ID-free lists with two or three matches | 95 | 6 | 3 |
| Supported questions on an exact version | 75 | 15 | 20 |
| Supported questions at an inclusive upper bound | 155 | 10 | 10 |
| Supported questions on an adjacent version | 190 | 15 | 10 |

All 252 ID-free training questions have at least one match. Every training prompt contains at most four sources, with at most three matching CVEs. The 18 paired application questions require 9 to 30 IDs each. Their lists are assembled by code, so the generation study cannot establish performance on lists of that length.

SFT passed 14/21 single-match list questions and 0/3 multiple-match list questions on test. Only four of the 48 RL prompts had multiple matches. For each method, just three such groups contributed gradients. The exact-version share of supported cases rose from 75/420 in training to 20/40 on test. The inclusive upper bound was also difficult (4/10 test cases passed) despite 155 training examples. The splits are small and these observations cannot establish causation.

A controlled next experiment would keep SFT settings and the training budget fixed, replace repeated templates with paired zero-match and positive lists, diversify boundary conditions, and evaluate on fresh independently reviewed families. Change the reward in a separate run to distinguish its effect from the data change. The original examples and reported labels stay frozen.

## Why supported questions were difficult

Of the 40 supported test cases, SFT passed 22. Examining the remaining 18 reveals two different problems.

| Observed error in the affected set | Cases | Example |
| --- | ---: | --- |
| No match returned | 8 | The model treated the inclusive upper bound in case `CVE-2013-2028-00` as excluded. |
| Some correct IDs omitted | 3 | In `CVE-2000-0992-11` the model kept one of two matching records. |
| Extra IDs | 6 | In `CVE-2024-32760-05` the model added a record for an older release. |
| Both extra and missing IDs | 1 | In `CVE-2019-9513-04` the model selected a different advisory. |

Check a specific error with `python data/nt539/show_case.py CVE-2024-32760-05`. The supplied observation says nginx 1.26.0. S1 covers this release. S2 ends at 1.4.0, yet SFT included both. Both IDs exist and both citations point to real records. The error concerns applicability.

### Can a version check help?

We replayed SFT's existing predictions with a filter that can only remove IDs. It sees the supplied source IDs, normalized version rules and the resolved product and version from the example. Gold affected IDs are used only after filtering for scoring. Run [verify.py](verify.py) and inspect `proposed_id_filter`.

| Supported examples | Exact affected sets before | After | Wrong IDs removed | Correct IDs removed |
| --- | ---: | ---: | ---: | ---: |
| Validation | 19/40 | 21/40 | 6 | 0 |
| Test | 22/40 | 28/40 | 7 | 0 |

The filter cannot recover an omitted ID. The remaining 12 test cases all require adding at least one match. The filter assumes correct target resolution and uses the same rules as the synthetic labels. It leaves answer prose and citations unchanged. These numbers describe the affected ID field only. They do not change the recorded strict score.

For complete lists, evaluate all supplied records against the resolved product, release and filters before producing prose. Build the list and citations from those matches. For the next training set, include matched pairs just inside and outside inclusive and exclusive boundaries, plus questions with several valid sources. Hold out new wording and CVE families.

## How the RL experiment works

The model first learns to imitate a reference response by supervised fine-tuning (SFT). During reinforcement learning, the model samples its own answers. One round consists of a question, optional simulated observation and source excerpts, followed by one generated response and one terminal reward. The scorer is the environment feedback. It uses the reference fields and evidence map. No device or live network is queried during training.

In [the Kaggle runner](kaggle_rl/compare.py), each training prompt gets four independent samples at temperature 1. A valid response starts at 0.15. The scorer adds 0.55 for an exact verdict and both ID sets, and 0.30 for matching citations and required mentions. It subtracts 0.50 if an ID was absent from the supplied evidence. A malformed response receives -0.50. With no required assertions, a clean abstention can earn the citation component. The scorer does not prove that every sentence in a correction is true.

The model updates its LoRA parameters to increase the probability of answers with a positive relative score (advantage) and decrease it for negative ones. For example, the [first pilot group](results/kaggle/groups.json) had rewards 1, 1, 0.45 and 1. This table applies both rules to those same pilot rewards for illustration.

| Sample | Reward | GRPO advantage | RLOO advantage |
| --- | ---: | ---: | ---: |
| 1 | 1.00 | +0.577 | +0.183 |
| 2 | 1.00 | +0.577 | +0.183 |
| 3 | 0.45 | −1.732 | −0.550 |
| 4 | 1.00 | +0.577 | +0.183 |

- **GRPO** subtracts the group mean and divides by the population standard deviation plus a small constant. Here the group mean is 0.8625.
- **RLOO** means REINFORCE Leave-One-Out. Each sample uses the mean reward of the other three responses as its baseline. For sample 3 the baseline is 1.00, giving 0.45 − 1.00 = −0.55.
- If all rewards are equal, neither method has a relative preference. The runner skips the group. It also skips a group if any response hit the generation limit without an end token.

With four responses, RLOO's advantage is 4/3 times the deviation from the group mean. Both rules rank the same four answers in the same order. GRPO normalizes variation across prompts. RLOO retains more information about the size of reward differences. Neither can repair a scorer that rewards an incorrect explanation.

### Paired training protocol

Both methods start from the same hash-verified SFT weights and use the same 48 training prompts (four from each scenario), prompt order, seed schedule, four samples per prompt, AdamW learning rate of 0.000005 and 16 opportunities for an update. Each opportunity combines three groups. The two models may sample different responses after the first update. A method can skip an entire step if none of its groups contribute a gradient.

The GRPO implementation uses one on-policy step and mean token log probability. At the sampling policy the probability ratio is one. The RLOO implementation uses sequence log probability divided by a fixed 96 for scale. Neither uses a separate critic, reference KL penalty or repeated optimization on the same samples. This compares two training recipes. It does not isolate the advantage estimator alone.

Adapter selection compares validation exact matches, preferring the original SFT adapter on ties and then GRPO. The test set was previously examined during the pilot. Treat the comparison as exploratory. Eight test families, repeated templates and one seed do not support a general ranking of RL algorithms.

## Does a clearer router prompt help?

The original 120 questions tested six actions but omitted product-only list requests. We wrote [30 additional questions](router/contrast/inputs.json), five per action, with two fictional hosts. One alias maps to both hosts. The prompts and labels were frozen before their respective runs. The literal inventory hint variant was designed after inspecting the first two runs. This is a diagnostic set.

| Qwen3.5-2B prompt | Exact action | Correct out-of-scope decisions | Other cases incorrectly rejected | Device | Version |
| --- | ---: | ---: | ---: | ---: | ---: |
| Original seven examples | 17/30 | 2/5 | 0 | 0/5 | 4/5 |
| Ordered rules and examples | 19/30 | 5/5 | 3 | 1/5 | 5/5 |
| Ordered rules with explicit name matches | 18/30 | 4/5 | 2 | 2/5 | 4/5 |

The first two questions differ only by a release. The original router treated both as version lookups. The ordered instructions correctly rejected the product alone but also rejected two legitimate device requests. Explicit device and alias matches recovered some device decisions while reducing accuracy elsewhere.

The application should distinguish the scope decision from target resolution. Backend checks remain necessary for a missing release, ambiguous aliases, running status and freshness. These experiments leave the serving prompt unchanged. To repeat the three runs with the same local server settings as the [router benchmark](README.md#intent-routing), run `python data/nt539/router_benchmark.py --contrast`.
