# NT539 | One Qwen3.5-2B for routing and generation

Run `python scripts/fetch_data.py` from the project root once to restore the [pinned dataset](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539). Paths to data files below refer to the restored checkout.

[Single Kaggle notebook](nt539_qwen35.ipynb) | [Score tables](results/table.md) | [Predictions and traces](results/) | [Hugging Face adapters](https://huggingface.co/phanmanhtan/netvuln-nt539-qwen35-2b-lora)

## Results and limitations

| Generator | Exact answers across 39 | Exact lists | Declared ID recall | Correct links among emitted links |
| --- | ---: | ---: | ---: | ---: |
| Qwen3.5 without retrieval | 4/39 | 0/27 | 0/587 | Undefined, no links |
| RAG + Qwen3.5 | 35/39 | 23/27 | 569/587 (96.93%) | 569/569 |
| RAG + SFT | 37/39 | 25/27 | 575/587 (97.96%) | 575/575 |
| RAG + SFT + GRPO | 37/39 | 25/27 | 575/587 (97.96%) | 575/575 |

The backend returned every required link and the correct status for all 39 questions. All three RAG conditions passed the 12 gated controls. The unaided baseline passed four and emitted no CVE IDs, so its rate of nonexistent IDs is undefined. None of the RAG outputs contained an ID absent from the frozen catalog. In this evaluation, the 587 required occurrences represent 77 distinct CVEs in only nine distinct reference sets. Many questions are paraphrases or reuse a release. These scores describe the saved examples.

SFT recovered six more required IDs and completed two more lists than the original RAG generator. Both remaining errors involved BIND 9.18.19. The HIGH severity question missed seven of fourteen IDs. The release question phrased with "published vulnerabilities" missed five of seventeen. Its paraphrase with "published CVEs" returned all seventeen. Their input order also differed, so the wording effect cannot be isolated. Both incomplete answers finished within the token budget. The next useful check is to hold each question fixed, randomize the supplied evidence order, and measure omissions. A deterministic set check against the verified records can already flag both incomplete answers.

Seven of sixteen GRPO groups updated the adapter. Seven had a constant reward and two had truncated samples. All 64 sampled rewards matched the offline replay. Both adapter files have different hashes, yet their greedy output files are identical. Mean reward on the 27 lists stayed at 0.9617. Use SFT as the simpler default and retain GRPO for comparison.

Compared with the earlier shared Qwen2.5 run, 15 raw routing actions changed. The final statuses, versions, ordered citations, candidates and answer prompt hashes stayed identical. SFT declared 189/587 IDs in that run. The increase to 575/587 here does not isolate the effect of the base model. The earlier [48-case probe](../../rank_pilot/) also asked the model to decide which items in mixed evidence were supported. The current benchmark supplies the verified list, making it a test of faithful reporting.

## What the comparison tests

Can the model report every supported CVE and bind each ID to the right source? Each of the four conditions receives the same 39 English application questions. Eighteen release questions and nine controls require lists. The other twelve controls test abstention or scope. The baseline sees the question and any supplied inventory. The RAG conditions share one routing pass with the original Qwen3.5 text model, scope checks, MiniLM and BM25 retrieval, reciprocal rank fusion at k = 20, and exhaustive version matching. The matcher can append additional verified records beyond the ranked pool.

The question can omit the word CVE. The backend resolves the requested product and release or an identified device with a running version. Gates bypass generation. The remaining prompts include verified matches and labelled source URLs. No gold answer is used to choose a model response. The JSON instructions request source order for readability. Scoring ignores order and evaluates the source mapping separately. Each question contributes at most one hit per required ID. The same CVE can count again on another question.

[Inspect the four answers](results/) alongside the [retrieved evidence](results/retrieval.jsonl), [per-answer grades](results/graded.jsonl), [aggregate measures](results/summary.json) and [reward replay](results/audit.json). The frozen catalog tests whether an ID existed in the snapshot. It does not establish applicability. Greenbone is deferred.

## Reproduce the audit

From the project root, run the following with Python 3.10 or later. The offline check uses the standard library and requires no model access.

```sh
python data/nt539/end_to_end/qwen35/verify.py
```

The check compares the question and inventory fields against the frozen input, recomputes all 156 grades, replays the 64 training rewards, and compares the prompt hashes and routing results against [Qwen2.5](../shared_results/). It also compares the two adapters on the 27 list questions using the same P0 reward. The number of correct links, declared IDs, raw mentions and fully correct responses answer different questions.

## Training and inference

The [rank pilot](../../rank_pilot/qwen35.ipynb) trained the rank-8 SFT adapter directly on 144 synthetic examples for 18 optimizer steps. The [GRPO continuation](adapt.py) takes the first two training prompts in each of eight families. Each group contains four samples at temperature 1 with a limit of 480 tokens. A truncated completion or constant reward skips the whole group. Otherwise the code standardizes each reward within the group and weights the mean token loss by the resulting advantage. It performs one on-policy AdamW step per eligible group at 0.000005 with gradient norm clipping at 1. There is no reference-model KL term or repeated optimization of a saved batch.

The base router runs before attaching either answer adapter. All four answer conditions use greedy generation, thinking off and at most 1,600 output tokens. The notebook uses the pinned Qwen3.5 text backbone in FP32. The [Qwen2.5 comparison](../README.md) started from a different training history with 1,008 additional examples and used FP16. These development runs do not isolate model size or demonstrate unseen performance. The optional 96 fixed-evidence questions are excluded here.

To reproduce the GPU run, use the [notebook metadata](kernel-metadata.json) with access to the private benchmark inputs, P0 training data and rank pilot output. The [builder](build_qwen35.py) derives the notebook from the shared prompt, retrieval and grading code. It pins the SFT weights and training data by SHA-256. After downloading the Kaggle output, use `verify.py --import-run PATH_TO_EVALUATION` to validate and import it. Only the benchmark traces, scores and reproducibility files belong in this directory.

## Load the public release

[Immutable Hub release](https://huggingface.co/phanmanhtan/netvuln-nt539-qwen35-2b-lora/tree/08205f19d50ec103aa0198aa5309d4ee3416e0a9) | [SFT weights](https://huggingface.co/phanmanhtan/netvuln-nt539-qwen35-2b-lora/resolve/08205f19d50ec103aa0198aa5309d4ee3416e0a9/adapter_model.safetensors) | [GRPO weights](https://huggingface.co/phanmanhtan/netvuln-nt539-qwen35-2b-lora/resolve/08205f19d50ec103aa0198aa5309d4ee3416e0a9/grpo/adapter_model.safetensors)

Run the following from this directory with the dependencies listed in the model card. The compatibility check downloads only the base configuration and adapter files.

```sh
python check_layout.py 08205f19d50ec103aa0198aa5309d4ee3416e0a9 --grpo --public
```

```python
from load_adapter import load_adapter

tokenizer, model = load_adapter("sft", revision="08205f19d50ec103aa0198aa5309d4ee3416e0a9")
# To evaluate the continuation instead, use "grpo" as the first argument.
```

The [model card](model_card.md) explains how to use [load_adapter.py](load_adapter.py). The root holds the supervised LoRA adapter. The experimental GRPO variant lives in the grpo subfolder. Both need a separate download of the pinned original base. Use the supplied loader because training targeted the language backbone inside a multimodal checkpoint. The Hub adapter configuration records the original base ID and revision. The weight bytes are unchanged from Kaggle.

[check_layout.py](check_layout.py) compares remote tensor names and shapes with a PEFT model on the meta device. It downloads the base configuration without allocating the full backbone. This is a compatibility check. The generated predictions come from the GPU experiment. [publish.py](publish.py) stages only adapter weights, configuration, loader, checksums and the model card in a temporary folder, checks the destination account and expected visibility, and verifies downloads at the new commit. It requires the previous Hub commit for an update. Public updates and anonymous verification require the explicit --public flag.
