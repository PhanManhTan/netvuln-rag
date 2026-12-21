# RAG and Greenbone comparison

Use `python -m evaluation.benchmarks.network_comparison --dataset-id aws-20261218 --check-inputs` to validate the inventory, gold and configured report without calling a model or writing scores. Replace the dataset ID with `demo` to verify the fixture. A missing export returns `missing_real_xml`. A namespaced XML wrapper is accepted if it contains a single completed report. The five-device dataset currently has two reviewed negatives and eight unknown pairs. Recall and F1 require reviewed positives.

Open `cases.csv` and `gold.csv` in each dataset directory. `demo` contains synthetic predictions and an XML fixture. `aws-20261218` uses the archived inventory and paired KB from the five-device AWS network. The two independently reviewed AWS pairs use Ubuntu package revisions from the archived Collector run. The remaining combinations are marked `unknown` pending review.

Run all AWS cases, or add `--case-id A01` to run one case. The benchmark defaults to local LLM generation and records skipped remote calls. For a cloud provider, set `BENCHMARK_ALLOW_REMOTE_LLM=1` only when sending prompts with device labels and observed software versions to that provider is authorized. The setting is specific to this benchmark.

To use a local OpenAI-compatible runner such as llama.cpp, set `BENCHMARK_LOCAL_LLM_URL` to its loopback base URL (for example `http://127.0.0.1:8091/v1`) and `BENCHMARK_LOCAL_LLM_MODEL` to its served model alias. Set `BENCHMARK_LOCAL_LLM_REVISION` to the model artifact hash when available. Benchmark requests to this endpoint use temperature 0 and a fixed seed.

For GPU generation on a private Kaggle notebook, `python -m evaluation.benchmarks.kaggle_network_generation --prepare <owner> --out <folder>` stages the notebook under `<folder>/launch`. It prepares anonymized generation prompts locally. The prompts still contain software and version facts, so send the notebook only if the destination is authorized to receive them. The raw Collector snapshot, gold and Greenbone XML stay local. After downloading `network-generation.json`, use the same module with `--replay <file> --out <folder>` to verify the prompt IDs and model revision and score the real output locally.

```powershell
python -m evaluation.benchmarks.network_comparison --dataset-id aws-20261218
python -m evaluation.benchmarks.network_comparison --dataset-id demo --case-id D01
$env:BENCHMARK_ENABLED = "1"
python -m api.main
```

To include Greenbone, set `BENCHMARK_GREENBONE_XML` to the complete XML export and `BENCHMARK_GREENBONE_META` to a local JSON sidecar with `origin: "greenbone_export"`, `feed_version`, `snapshot_sha256` from the dataset manifest and `xml_sha256` for the export (use `Get-FileHash -Algorithm SHA256`). Bind the sidecar only to a report for the same devices and recorded software state. The runner checks report completion and device mapping. It scores the archived demo separately and leaves the real Greenbone score empty until a matching export is configured.

Each `artifacts/network-comparison/<run_id>/` has `comparison.csv`, two prediction CSVs with identical columns, raw local outputs and `run.json`. Precision, Recall and F1 cover reviewed case–device–CVE observations. A pair can occur in three task types. Compare the task-specific scores separately. `not_detected` indicates an absent finding, and an empty metric indicates an undefined denominator or an unavailable system. Findings on unreviewed pairs are counted separately. A real rerun has a new run ID. Add `--baseline-run-id` to check normalized changes against a compatible saved run.
