# Evaluation notebooks

| Evaluation | Notebook | Saved run files |
| --- | --- | --- |
| OpenSSH full pipeline | [OpenSSH](openssh/openssh_local_pipeline.ipynb) | [Summary](openssh/output/result.json) · [Kaggle v7](https://www.kaggle.com/code/tnphanmnh/netvuln-local-full-pipeline?scriptVersionId=382256615) |
| QA100 v3 | [QA100](qa100/qa100_full_pipeline.ipynb) | [Summary](qa100/output/result.json) · [Kaggle](https://www.kaggle.com/code/tnphanmnh/netvuln-qa100-full-pipeline) |
| Version Gold checkpoint comparison | [Base, SFT and GRPO](version-gold/compare_checkpoints.ipynb) | [Previous baselines](version-gold/output/result.json) |

Save downloaded run files under `output/<run>/` beside their notebook. The checkpoints, full logs, and generated training rows stay local or in the Kaggle run. `output/result.json` contains the compact report for review in Git.

The Version Gold notebook rebuilds training rows from the frozen product KB. It excludes the benchmark version branches, trains small SFT and GRPO adapters, and compares them with Qwen3-4B base in `hybrid_cpe` on the same 18 questions. The final cell displays the comparison and writes `version-gold-results/result.json`. The pilot measures the first training runs. Increase the training budget for a follow-up comparison.
