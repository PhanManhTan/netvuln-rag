# Data directories

The source checkout keeps scripts, notebooks, configuration and guides. The [public NT539 dataset](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539) holds the frozen input files, original crawl pages, processed records, chunks, training splits and model outputs. Restore these files before installing the project as a non-editable package or running the offline benchmarks.

```sh
python scripts/fetch_data.py
python scripts/fetch_data.py --check
python data/nt539/verify.py
python data/nt539/end_to_end/qwen35/verify.py
```

For an offline machine, copy the pinned [snapshot.zip](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539/resolve/68a4f4ae929c589e554e0905bacc3aecb4a3fdfd/snapshot.zip) and use `python scripts/fetch_data.py --archive PATH_TO_ZIP`. The installer checks SHA-256 before reading the archive and leaves modified local files intact. The local data directories are ignored by Git. Only the first online download needs network access.

| Release | Raw input after restoration | Processed root | CVE records | Chunks |
| --- | --- | --- | ---: | ---: |
| [NT539](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539/tree/main/corpus/nt539) | `data/reference/nvd/product-kb/2026-12-11/` | `data/nt539/corpus/nt539/processed/` | 322 | 2,518 |
| [Legacy](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539/tree/main/corpus/legacy) | `data/raw/` | `data/nt539/corpus/legacy/processed/` | 36 | 195 |

Each processed directory contains a manifest, structured records and chunks grouped by product. Both exports remain separate from the active local `data/processed/` directory. For NT539, include the 48 supplemental records from unindexed.jsonl alongside the 274 product-query records. The legacy export uses portable source paths. The [experiment guide](nt539/) describes the labels and evaluation splits.

The public routing CSV is `data/sft/query-routing-en/synthetic-routing.csv`. It contains 660 synthetic examples. The original lab CSV, AWS inventory, real scanner exports and logs stay local. Testing against private lab labels requires a separate local fixture.

Paths are relative to `DATA_DIR`, which defaults to this directory.

| Path | Contents |
| --- | --- |
| `raw/<product>/<source>/<run-id>/` | Original crawl pages and a run manifest |
| `processed/snapshots/<snapshot-id>/structured/` | Normalized CVE records by product |
| `processed/snapshots/<snapshot-id>/chunks/` | Evidence chunks for retrieval and indexing |
| `processed/manifest.json` | Published snapshot with input run IDs, relative artifact paths, and hashes |
| `reference/nvd/` | Saved NVD reference data |
| `reference/nvd/product-kb/<date>/` | Frozen product crawls used to build the corpus |
| `reference/nvd/qa100/<date>/` | Dated NVD API response, CVE lookup answer CSV, and linked evaluation questions |
| `reference/nvd/version-gold/<date>/` | CPE dictionary checks, raw NVD CVE pages, reviewed gold CSV, and version-list evaluation questions |
| `curated/` | Reviewed vendor advisories for profiles that use them |
| `sft/` | Training examples and their train, validation, and test splits |

Copy the manifest with its referenced files when moving a snapshot between machines. Older snapshots using `processed/structured/` and `processed/chunks/` remain readable. See the [data pipeline guide](../src/data_pipeline/README.md) for rebuild commands. Generated evaluation datasets are stored under `$ARTIFACTS_DIR/evaluation/`.

The [OpenSSH example](../src/data_pipeline/README.md#example-data-from-openssh) shows the same CVE in its raw, normalized, and chunked forms.

