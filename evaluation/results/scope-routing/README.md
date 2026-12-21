# Scope-routing experiment results

The test split contains 120 synthetic English questions with Collector-shaped inputs and reviewed expected routes. Use the [dataset guide](../../../data/sft/query-routing-en/README.md) to recreate the Kaggle run and score its output locally.

`parser-baseline/` contains the saved results from running the existing query parser and inventory gate without an explicit device ID. `scope-metrics.json` groups predictions into `in_scope`, `out_of_scope` and `clarify`. `report.json` also reports exact route scores and an explicit-device diagnostic on the applicable subset.

A model run records the Kaggle job ID, pinned model revision, prompt hash, raw predictions and the local score. Use `--archive` with `kaggle_scope_prompt --prepare` or `--score` to save verified outputs here. Keep outputs from different runs in separate directories. Unit-test and fixture outputs belong under `artifacts/`.
