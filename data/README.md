# Data directories

For the course review, start with [nt539/](nt539/). It contains the English questions, labels, frozen rules, global ID list, model responses and offline verifier. Run `python data/nt539/verify.py` from the repository root. The dated directories below preserve the inputs and previous experiments referenced by the project.

Paths are relative to `DATA_DIR`, which defaults to this directory.

| Path | Contents |
| --- | --- |
| `raw/<product>/<source>/<run-id>/` | Original crawl pages and a run manifest |
| `processed/snapshots/<snapshot-id>/structured/` | Normalized CVE records by product |
| `processed/snapshots/<snapshot-id>/chunks/` | Evidence chunks for retrieval and indexing |
| `processed/manifest.json` | Published snapshot with input run IDs, relative artifact paths, and hashes |
| `reference/nvd/` | Optional global NVD CVE catalog |
| `reference/nvd/qa100/<date>/` | Dated NVD API response, CVE lookup answer CSV, and linked evaluation questions |
| `reference/nvd/version-gold/<date>/` | CPE dictionary checks, raw NVD CVE pages, reviewed gold CSV, and version-list evaluation questions |
| `curated/` | Reviewed vendor advisories for profiles that use them |

Copy the manifest with its referenced files when moving a snapshot between machines. Older snapshots using `processed/structured/` and `processed/chunks/` remain readable. See the [data pipeline guide](../src/knowledge/README.md) for rebuild commands. Generated evaluation datasets are stored under `$ARTIFACTS_DIR/evaluation/`.

