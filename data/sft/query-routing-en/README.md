# English RAG query routing dataset

`synthetic-routing.csv` teaches a model to convert an English question and the full Collector inventory into structured retrieval fields. The target identifies the action, the inventory scope, any named targets, an explicit CVE or software version, and publication filters. The retrieval backend makes applicability decisions after resolving the route.

| CSV column | Use |
| --- | --- |
| `instruction` | System message. It defines the route, scope, entity grounding, and output rules. |
| `input_question` | English user question. |
| `input_collector_snapshot` | Complete JSON response for that inventory. It includes coverage, snapshots, software, package versions, network facts, collection times, errors, and limitations. Missing observations remain explicit. |
| `output_json` | Assistant completion with the expected retrieval route. |
| `sample_id`, `split`, `scenario`, `inventory_id`, `inventory_source` | Metadata for splitting and evaluation. Keep it outside the prompt. |

Use `instruction` as the system message. Build the user message as a JSON object with `question` and `collector_snapshot`. Use `output_json` as the assistant completion. The conversion command works with the existing QLoRA trainer and keeps `test` separate.

```powershell
$env:PYTHONPATH = 'src;.'
.venv/Scripts/python.exe -m training.build_query_sft `
  --csv data/sft/query-routing-en/synthetic-routing.csv `
  --export-jsonl artifacts/query-routing-en-sft
```

Keep the Qwen3-4B-Instruct-2507 trainer at its default sequence length of 5,120 tokens for these full snapshots. A 3,072-token setting truncates most examples. Recheck token lengths if the tokenizer or the input snapshot sizes change.

To export the same prompt and inventory fields used by the runtime scope router, add `--scope-router-input` and write to a separate export directory. Train on `train.jsonl`, select the checkpoint using `validation.jsonl`, and keep `test.jsonl` held out. The scope comparison uses the source CSV test split and sends identical inputs and decoding settings to both Ollama tags.

```powershell
python -m evaluation.benchmarks.scope_model_comparison `
  --prompt-model qwen3.5:2b `
  --fine-tuned-model netvuln-scope-qwen35-2b `
  --out artifacts/query-routing-qwen35-2b/comparison.json
```

Compare scope accuracy, exact route accuracy, per-class recall and the two directions of scope errors. Use the same quantization for both tags when comparing the effect of fine-tuning. The report measures the router's decisions; the current API may still ask for a single device when a valid route names a fleet, group or several devices.

## Prompt-only benchmark on Kaggle

Generate the private GPU notebook from the source runner. It embeds the synthetic test inputs and leaves gold answers local. Use a fresh output directory for each run.

```powershell
python -m evaluation.benchmarks.kaggle_scope_prompt --prepare <owner> --archive --out artifacts/scope-prompt
kaggle kernels push -p artifacts/scope-prompt/launch --timeout 1800 --accelerator NvidiaTeslaT4
python -m evaluation.benchmarks.kaggle_scope_prompt --watch --out artifacts/scope-prompt
```

The scorer checks the held-out case IDs, prompt hash and model revision before producing `comparison.json`. [Saved experiment results](../../../evaluation/results/scope-routing/README.md) distinguish the current parser baseline from model predictions.

The CSV contains 450 train, 90 validation, and 120 test examples. The splits use different inventory snapshots and different question wording within a shared set of scenario families. This is a controlled test of wording and inventory grounding. Example families cover one device, multiple named devices, groups, the whole fleet, an explicit software version, and public CVE summaries. They also cover ambiguous aliases, missing or stale observations, unregistered devices, publication filters, and requests outside published-CVE lookup.

The synthetic snapshots use the Collector response envelope. Some fixtures include aliases and group IDs in `snapshots[].network` to exercise inventory grounding. The Collector only supplies those fields when they have been captured. The public release excludes six examples derived from the lab inventory. The original 666-row CSV stays local. To replay those private rows, pass the original file explicitly.

The public sources below informed the dataset design and supplied reference CVE IDs. The CSV's questions, routes, and network fixtures were authored for this task. The targets contain no vulnerability verdicts.

- [NVD CVE and CPE data feeds](https://nvd.nist.gov/vuln/data-feeds) provide reference records for published CVEs and affected products.
- [NetConfEval](https://huggingface.co/datasets/NetConfEval/NetConfEval) uses natural-language inputs and structured expected outputs for network configuration tasks.
