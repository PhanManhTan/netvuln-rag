# Data pipeline

The starter environment selects the product-wide [experiment catalog](../config/products.version-gold.json). Process the frozen crawl with `python -m data_pipeline.process --product-snapshot data/reference/nvd/product-kb/2026-12-11`. Valid outbound links and tags from NVD are stored in `nvd_references` for review. Only ingested evidence contributes citations. Exact-version crawls also record `nvd_query_versions` alongside their literal rules. Product-wide snapshots retain ranges in `effective_rules`.

The default [product catalog](../config/products.json) defines products, version labels, and full CPE names. The crawler calls NVD CVE API 2.0 with `cpeName` and `isVulnerable` for each configured version, including labels such as `9.7p1`.

Run the scripts from the repository root with the [uv environment](../config/README.md#set-up-the-environment) active. Start with the saved example to inspect the data, or run the commands below to build an index.

## Build the OpenSSH index

With [Qdrant configured](../config/README.md#set-up-the-environment), this command runs crawl, normalization, chunking, and indexing in order.

```bash
python -m data_pipeline.prepare --product openssh
```

If you already have a processed snapshot, run `python -m data_pipeline.index` to embed and upload it in one step. Use the separate prepare and push commands below when embedding and uploading happen on different machines.

## Example data from OpenSSH

These samples come from the [local retrieval walkthrough](../../evaluation/experiment_tools/README.md#trace-one-cve).

### 1. Raw NVD record

Each entry contains a CVE ID, descriptions, and applicability data. This excerpt shows the affected OpenSSH range for **CVE-2023-51384**. [Raw NVD page](../../data/reference/nvd/product-kb/2026-12-11/openssh/cves/page_0001.json)

```json
{
  "cve": {
    "id": "CVE-2023-51384",
    "configurations": [{
      "nodes": [{
        "cpeMatch": [{
          "vulnerable": true,
          "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
          "versionStartIncluding": "8.9",
          "versionEndExcluding": "9.6"
        }]
      }]
    }]
  }
}
```

### 2. Normalize, then chunk

The processor writes `vulnerabilities.jsonl`. The normalized record keeps the product, source, and version rule. The matcher reads this rule as **8.9 ≤ version < 9.6**. [Processor](process.py)

```json
{
  "record_id": "openssh:CVE-2023-51384",
  "product_id": "openssh",
  "applicability": [{
    "source_id": "nvd:CVE-2023-51384",
    "status": "affected",
    "version_start_including": "8.9",
    "version_end_excluding": "9.6"
  }]
}
```

The chunker writes **two rows** for this record to `chunks.jsonl`. Each keeps its own chunk ID, the CVE ID, and the source URL. [Chunker](chunker.py)

| Chunk | Example content |
| --- | --- |
| `overview` | Description of incomplete destination constraints in `ssh-agent` |
| `applicability` | Affected versions `>= 8.9` and `< 9.6`, with the original CPE |

For example, the applicability row in `chunks.jsonl` contains these fields.

```json
{
  "chunk_id": "98e49e9a5bbc471339889933d19b615a7c7b623e0a4e2f2fd1fa3ad36ea930d4",
  "vulnerability_id": "CVE-2023-51384",
  "section": "applicability",
  "text": "CVE-2023-51384 OpenSSH: affected. Coverage: version >= 8.9; version < 9.6. Evidence: NVD CPE configuration cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
  "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2023-51384"
}
```

### 3. Embed a chunk

MiniLM embeds the `text` field. The overview chunk becomes a Qdrant point with a **384-dimensional vector** and a payload containing the chunk ID, CVE, section, and source. [Indexer](index.py)

```text
Point ID         920ea0cb-5172-5271-8b5a-9d023579a3c8
Vector (first 4) [-0.023018, 0.028354, -0.074799, -0.022981]
Payload          CVE-2023-51384 · openssh · overview
```

The chunk ID is a SHA-256 hex string. The indexer maps it to a Qdrant UUID with the same fixed namespace on every run. This lets an upsert update the existing point when the chunk is indexed again.

## Storage

Set the storage roots in `.env` to reuse the same paths across commands and the API. Both settings accept repository-relative and absolute paths.

```dotenv
DATA_DIR=data
ARTIFACTS_DIR=artifacts
```

`data/` and `artifacts/` are the default roots. `DATA_DIR` contains `raw/`, `processed/`, `curated/`, and `reference/`. When `DATA_DIR` is set, these directories follow that root. Existing configurations can still use individual directory variables when `DATA_DIR` is unset. The evaluation builder and runner share `$ARTIFACTS_DIR/evaluation/`.

Crawl and processing create their output folders as needed. To reuse a corpus at a new location, copy its processed manifest and snapshot files together, along with the matching raw runs and any curated inputs used by the catalog.

For a single run, pass `--data-dir` and, for commands that use the index bundle or evaluation files, `--artifacts-dir`. CLI values take precedence over `.env`. Keep the roots consistent across the steps that share a snapshot.

```bash
python src/data_pipeline/crawl.py --product openssh --data-dir "artifacts/openssh demo/data"
python src/data_pipeline/process.py --product openssh --data-dir "artifacts/openssh demo/data"
python src/data_pipeline/index.py --stage prepare --data-dir "artifacts/openssh demo/data" --artifacts-dir "artifacts/openssh demo/results"
python src/data_pipeline/index.py --stage push --artifacts-dir "artifacts/openssh demo/results"
```

After processing, open `artifacts/openssh demo/data/processed/manifest.json`. After index preparation, the bundle is at `artifacts/openssh demo/results/index/points.json`. `--bundle` can choose an individual bundle file. `--artifacts-dir` selects files on disk. `QDRANT_URL` and `QDRANT_COLLECTION` select where the vectors go.

Run `python src/config/check.py --stage index --data-dir "artifacts/openssh demo/data"` to check the chosen snapshot. When answering questions from that corpus, pass the same `--data-dir` to `src/rag/generation/pipeline.py` or set `DATA_DIR` in `.env` for the API. Keep the Qdrant collection paired with the snapshot.

## Files to read

| Start here | Related code |
| --- | --- |
| `crawl.py` selects a product and saves the raw run | `nvd.py` handles NVD queries and normalization of NVD records. `fortiguard.py` handles the optional vendor source |
| `process.py` builds and publishes the processed snapshot | `schemas.py` defines the saved records, `versioning.py` evaluates version rules, and `chunker.py` constructs the evidence chunks |
| `index.py` prepares and pushes the Qdrant points | `prepare.py` calls the crawl, process, and index stages in order |
| `product_kb.py` rebuilds the KB from a frozen product-wide NVD crawl | Used by the offline audit below and by the Version Gold and QA100 benchmark scripts |

## Choose a product or a release

Run the commands below from the project root. Each example uses its own data directory.

```bash
python -m data_pipeline.prepare --productlist src/config/products.version-gold.json --data-dir artifacts/catalog --skip-index
python -m data_pipeline.prepare --product openssh 9.7p1 --data-dir artifacts/release --skip-index
```

| Selection | NVD requests |
| --- | --- |
| `--productlist FILE` | Read the JSON catalog at FILE. Process each product with its configured versions or product-wide CPEs. |
| `--product ID VERSION` | Request only this release with `cpeName` and `isVulnerable`. A configured CPE takes priority. |
| `--product ID` | Use that product's default scope in the active catalog. |

Use the [three-product catalog](../config/products.version-gold.json) for product-wide queries or the [versioned catalog](../config/products.json) for explicit version targets. To choose one release, the ID must exist in the active catalog. Set `PRODUCT_CONFIG_FILE` to choose another catalog. A new numeric release inherits its product's CPE fields. OpenSSH 9.7p1 maps to version `9.7` and update `p1`. For other version formats, supply an explicit version target in the JSON file.

Use the same selection for separate crawl and normalization commands. For a single release, run both commands with `--product openssh 9.7p1`. For a file, pass `--productlist FILE` through chunking and indexing or set `PRODUCT_CONFIG_FILE` to the same file. The legacy `--all-products` flag still uses the active catalog. With a catalog, `--output` sets the raw root and preserves a separate run per product. With `--product` it selects one run directory. With `--cve` it selects one JSON file.

### Follow the demo files

```bash
python -m data_pipeline.crawl --productlist src/config/products.version-gold.json --output artifacts/demo/raw
python -m data_pipeline.process --productlist src/config/products.version-gold.json --data-dir artifacts/demo --normalize-only
python -m data_pipeline.process --productlist src/config/products.version-gold.json --data-dir artifacts/demo --chunks-only
```

The processor looks for the `raw/` directory inside `--data-dir`. If you choose a standalone folder such as `--output rawdata`, set `RAW_DATA_DIR=rawdata` for processing and leave both `DATA_DIR` and `--data-dir` unset.

| Stage | Location under `artifacts/demo/` | What the demo counts |
| --- | --- | --- |
| Crawl | `raw/<product>/nvd/<run-id>/manifest.json` | Downloaded entries across the pages of that run |
| Normalize | `processed/normalized-manifest.json` | CVE records per product after combining repeated entries |
| Chunk | `processed/manifest.json` | Evidence chunks per product and mean chunks per record |
| Embed | `points.json` | One vector per chunk |

The [notebook](../../evaluation/notebooks/demo/demo.ipynb) uses the raw run IDs recorded in the normalized manifest. Its totals count each product separately. The same CVE may appear in multiple products.

## Crawl

To inspect one CVE step by step, run these commands from the repo root in the activated Python environment.

```powershell
python -m data_pipeline.crawl --cve CVE-2023-51384 --output artifacts/cve-demo/raw.json
Get-Content artifacts/cve-demo/raw.json -Raw

python -m data_pipeline.process --product openssh --file artifacts/cve-demo/raw.json --output artifacts/cve-demo/processed.json
Get-Content artifacts/cve-demo/processed.json -Raw
```

The first command saves the full NVD response. The second writes an indented JSON array using the same compact record fields as the normalized JSONL. This mode uses the version evidence in the raw page and skips chunking and snapshot publication.

```bash
python -m data_pipeline.crawl --productlist src/config/products.version-gold.json
```

Each product run is stored under `$DATA_DIR/raw/<product>/<source>/<run-id>/`. The raw manifest records the source, query CPEs, page filenames, and record counts. Use `--product openssh --limit 2` for a sample of up to two records per CPE. The evaluation builder requires completed queries with all results.

Use `--product` to choose a product for one run, `DEFAULT_PRODUCT_ID` to change the default selection, or `PRODUCT_CONFIG_FILE` to select another catalog. The bundled catalog uses NVD. Set `SOURCE_API_KEY` if you have an NVD key. For custom sources or rate limits, the crawl reads `DATA_SOURCE`, `SOURCE_API_URL`, `SOURCE_PAGE_SIZE`, `SOURCE_REQUEST_DELAY`, `SOURCE_REQUEST_TIMEOUT`, `SOURCE_MAX_RETRIES`, `SOURCE_RETRY_BACKOFF`, and `SOURCE_USER_AGENT`.

## Process and index

### Normalize the raw data

```bash
python -m data_pipeline.process --productlist src/config/products.version-gold.json --normalize-only
```

This reads the latest completed raw run for each selected product, deduplicates CVEs, and writes `structured/<product>/vulnerabilities.jsonl` under `processed/snapshots/<snapshot-id>/`. `processed/normalized-manifest.json` records the structured file hashes and raw run IDs. Use `--product openssh --run <run-id>` to pin a specific run. The published retrieval snapshot stays active during normalization.

The output keeps the CVE ID, product, description, version evidence, source URLs, and publication or severity data when available. JSONL files omit fields whose values match schema defaults. For NVD records, `sources[].updated` carries the source update time.

### Create chunks

```bash
python -m data_pipeline.process --chunks-only --productlist src/config/products.version-gold.json
```

This reads the normalized manifest, runs [`chunker.py`](chunker.py), and writes `chunks/<product>/chunks.jsonl` into a new snapshot alongside the structured files. It publishes `processed/manifest.json` after all selected products finish. Use `--rechunk` to take structured files from the already published retrieval snapshot instead. The default `process` command combines normalization and chunking.

Both `process` and `prepare` accept these options. A CLI argument overrides its environment variable. The published manifest records the chosen settings.

| Environment variable | CLI argument | Effect |
| --- | --- | --- |
| `CHUNK_SECTIONS` | `--chunk-sections` | Accepts `overview,applicability,remediation`. An unset value includes all available sections |
| `CHUNK_MAX_TOKENS` | Environment only | Count the document prefix and special tokens with the embedding tokenizer. Set 128 for MiniLM. Use separately from character limits and overlap. |
| `CHUNK_MAX_CHARS` | `--chunk-max-chars` | An unset value or `0` keeps each section whole |
| `CHUNK_OVERLAP_CHARS` | `--chunk-overlap-chars` | An unset value or `0` gives no overlap. A positive overlap must be smaller than the chunk limit |

```powershell
python src/data_pipeline/process.py --rechunk --chunk-max-chars 1200 --chunk-overlap-chars 120
```

Copy the processed directory with its manifest when moving a corpus between machines. Source references use the configured raw and curated roots. The manifest reader also translates absolute artifact paths from older snapshots to the corresponding portable legacy paths.

### Prepare index inputs

```bash
python -m data_pipeline.index --stage prepare --productlist src/config/products.version-gold.json
```

This reads the published `chunks.jsonl` files and saves `$ARTIFACTS_DIR/index/points.json`. With `EMBEDDING_PROVIDER=local`, the file contains computed vectors. With `EMBEDDING_PROVIDER=qdrant_cloud`, it contains document text and model names. Both contain the point IDs, source metadata, and embedding settings.

### Push to Qdrant

```bash
python src/data_pipeline/index.py --stage push --qdrant-url "http://127.0.0.1:6333"
```

This reads the saved file and upserts into the selected Qdrant collection. `--qdrant-url` and `--qdrant-collection` take precedence over `QDRANT_URL` and `QDRANT_COLLECTION` in `.env`. Qdrant Cloud Inference computes vectors during the upsert. Use `--bundle` on both commands to choose a different file or transfer it between machines. Keep the same embedding settings when pushing the file. Run `python src/data_pipeline/index.py` to prepare and push in one command.

### Run all stages in order

Run from the repository root on a laptop or in a Kaggle notebook shell.

```bash
python -m data_pipeline.prepare --productlist src/config/products.version-gold.json
```

Add `--evaluate` to build questions from the published snapshot and compare LLM-only, raw documents, BM25 and RAG. Start Ollama with the model configured in `OLLAMA_MODEL` before running the benchmark. In PowerShell, set `$env:LLM_PROVIDER = "ollama"` in the benchmark terminal before running the Python command. [Local benchmark setup](../../evaluation/README.md#local-llm-for-benchmarks)

```bash
LLM_PROVIDER=ollama python -m data_pipeline.prepare --productlist src/config/products.version-gold.json --evaluate --eval-limit 5
```

Omit `--eval-limit` to score the entire generated question file. Use `--product openssh` in place of `--productlist src/config/products.version-gold.json` for an OpenSSH run. The individual commands above retain the normalized manifest and prepared index input for later use.

### What to rerun

| Change | Reuse | Run |
| --- | --- | --- |
| Change chunk length, overlap, or sections | Normalized records and their raw run IDs | `process --rechunk` with the new settings, then prepare and push |
| Change the embedding model, provider, or prefixes | The published chunks | Update `.env`, then prepare and push |
| Change the Qdrant destination | The prepared index input | Update `QDRANT_URL` or `QDRANT_COLLECTION` and run `index --stage push` |
| Change normalization or version rules | Existing raw crawl | Normalize, create chunks, prepare, and push |

`--rechunk` rebuilds the chunks for the products in the currently published manifest. It copies the structured records into a new snapshot, preserves their raw run IDs, and switches the manifest after all chunks are written. Use a fresh `QDRANT_COLLECTION` before indexing changes to the corpus or embedding configuration. This keeps the previous collection available for comparison. `--recreate` explicitly drops the configured collection before rebuilding it.

Use `python -m data_pipeline.prepare --productlist src/config/products.version-gold.json --skip-index` to crawl and process in one command. Without `--skip-index`, the command creates a new collection. Choose a fresh collection for a new corpus or pass `--recreate-index` to explicitly replace the current one. With the standalone index command, `--recreate` drops the current collection before indexing.

## OpenSSH example

This example follows `CVE-2023-51384` for OpenSSH `9.5p1` through the saved pilot. The catalog supplies the CPE and the NVD request applies `isVulnerable`.

Use a fresh data directory and a dedicated Qdrant collection for the example. Run the stages separately to inspect each output. `check.py` verifies local prerequisites and reports the configured paths.

```bash
python src/config/check.py --stage crawl
python src/data_pipeline/crawl.py --product openssh
python src/data_pipeline/process.py --product openssh
python src/config/check.py --stage index
python src/data_pipeline/index.py
python evaluation/datasets/build.py --from-processed
```

| Stage | File or destination | Example from the pilot |
| --- | --- | --- |
| Crawl | `$DATA_DIR/raw/openssh/nvd/<run-id>/page_0001.json` | The `9.5p1` query returned 34 records. One entry has `cve.id = "CVE-2023-51384"`. |
| Process | `$DATA_DIR/processed/manifest.json` points to `structured/openssh/vulnerabilities.jsonl` within the snapshot | The record has `product_id = "openssh"` and an effective `affected` rule with `exact_versions = ["9.5p1"]`. |
| Create chunks | `chunks/openssh/chunks.jsonl` within the manifest's snapshot | The `overview` chunk keeps the CVE ID and its NVD URL. |
| Embed and upsert | The configured Qdrant collection | Qdrant stores one vector and its metadata for each chunk. |
| Build a draft benchmark | `$ARTIFACTS_DIR/evaluation/questions.jsonl` | A version check asks whether `9.5p1` is affected. Its draft label is `affected` and its expected CVE set contains `CVE-2023-51384`. |

The pilot produced 34 normalized CVEs, 191 indexed chunks, and 222 draft questions. Counts depend on the NVD snapshot.

See the [scored examples](../../evaluation/README.md#openssh-pilot-results) for the difference between retrieving a CVE, naming it in an answer, and getting the affected version right.

## Audit the frozen product snapshot

This check rebuilds the structured records and chunks from the archived product-wide NVD crawl. Use a separate activated PowerShell terminal for the catalog override. It writes a new processed manifest under the directory selected with `--data-dir`.

```powershell
$env:PRODUCT_CONFIG_FILE = "src/config/products.version-gold.json"
python src/data_pipeline/process.py --product-snapshot data/reference/nvd/product-kb/2026-12-11 --data-dir artifacts/audit/knowledge --chunk-sections overview,applicability,remediation --chunk-max-chars 0 --chunk-overlap-chars 0
```

Open `artifacts/audit/knowledge/processed/manifest.json` to check the product counts, raw snapshot IDs, and hashes of the records and chunks. The archived input yields 322 product/CVE records and 2,314 chunks. The command runs offline.

## Legacy catalog

[src/config/products.legacy.json](../config/products.legacy.json) contains RouterOS and FortiOS profiles with vendor advisories. Select it through `PRODUCT_CONFIG_FILE` and use separate data roots and a separate Qdrant collection for that corpus. See the [RouterOS advisory curation guide](../../data/curated/routeros/README.md).
