# Data directories

The source checkout keeps scripts, notebooks, configuration and guides. The [public NT539 dataset](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539) holds the frozen input files, original crawl pages, processed records, chunks, training splits and model outputs. Restore these files before installing the project as a non-editable package or running the offline benchmarks.

```sh
python scripts/fetch_data.py
python scripts/fetch_data.py --check
```

For an offline machine, copy the pinned [snapshot.zip](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539/resolve/68a4f4ae929c589e554e0905bacc3aecb4a3fdfd/snapshot.zip) and use `python scripts/fetch_data.py --archive PATH_TO_ZIP`. The installer checks SHA-256 before reading the archive and leaves modified local files intact. The local data directories are ignored by Git. Only the first online download needs network access.

**Data behind the current results.** The evaluation commands download the first two folders by themselves.

| Folder on Hugging Face | Contents | Size |
| --- | --- | --- |
| [catalog-v1](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539/tree/main/catalog-v1) | Raw NVD pages and records for all six products | 349 CVE records, 1,941 chunks at 256 tokens |
| [bilingual-v1](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539/tree/main/bilingual-v1) | English and Vietnamese test questions with expected CVEs | 282 release questions, 698 CVE lookups, 120 topics |
| [sft-v2](https://huggingface.co/datasets/phanmanhtan/netvuln-nt539/tree/main/sft-v2) | Training examples for the SFT adapter | 1,130 training examples |

`fetch_data.py` also restores the first NVD snapshots under `data/nt539/corpus/` (322 records and 36 records). Some notebooks and one test still read them. The current results do not use them.

Paths are relative to `DATA_DIR`, which defaults to this directory.

| Path | Contents |
| --- | --- |
| `raw/<product>/<source>/<run-id>/` | Original crawl pages and a run manifest |
| `processed/snapshots/<snapshot-id>/structured/` | Normalized CVE records by product |
| `processed/snapshots/<snapshot-id>/chunks/` | Evidence chunks for retrieval and indexing |
| `processed/manifest.json` | Published snapshot with input run IDs, relative artifact paths, and hashes |
| `reference/nvd/` | Saved NVD reference data |
| `reference/nvd/product-kb/<date>/` | Frozen product crawls used to build the corpus |
| `curated/` | Reviewed vendor advisories for profiles that use them |
| `sft/` | Training examples and their train, validation, and test splits |

Copy the manifest with its referenced files when moving a snapshot between machines. Older snapshots using `processed/structured/` and `processed/chunks/` remain readable. See the [data pipeline guide](../src/data_pipeline/README.md) for rebuild commands. Generated evaluation datasets are stored under `$ARTIFACTS_DIR/evaluation/`.

The [OpenSSH example](../src/data_pipeline/README.md#example-data-from-openssh) shows the same CVE in its raw, normalized, and chunked forms.

