# Configuration

The application and demo share [products.json](products.json). A `versions` array selects exact queries. Without it, the crawler uses every configured CPE family for the product. The optional `example_version` only selects a release for the notebook preview. Inventory is read at question time.

Use [`.env.example`](../../.env.example) to start with [multilingual E5-base](https://huggingface.co/intfloat/multilingual-e5-base), `CHUNK_MAX_TOKENS=256` including the document prefix and special tokens, a local Qdrant server and Groq. A new embedding model or chunking policy requires rebuilding the affected index.

Multilingual E5 models get the `passage: ` and `query: ` prefixes automatically, for both languages. Other models get none. Set `EMBEDDING_DOCUMENT_PREFIX` or `EMBEDDING_QUERY_PREFIX` only to override this. The [selection experiment](../../docs/decisions.md) used 768-dimensional vectors. When migrating from MiniLM, use a fresh collection and reprocess the raw files to include conditional RouterOS records. Keep the previous collection paired with its original processed directory for rollback. To reproduce the old MiniLM profile, use 128 tokens and leave both prefix variables unset.

## Try a setting for one run

For settings exposed by a command, the order of precedence is **CLI flag > process environment > repository `.env` > Python default**. The application reads `.env` via `get_settings()`. `.env.example` is a template. Use `--help` to see what a particular command accepts. CLI overrides leave `.env` unchanged.

```bash
python -m rag.generation.pipeline --text "Which published CVEs affect BIND 9.18.19?" --top-k 10 --reranker none
python -m rag.generation.pipeline --text "Which published CVEs affect BIND 9.18.19?" --top-k 10 --reranker cross_encoder
```

| Setting | Override | Applies to |
| --- | --- | --- |
| `PRODUCT_CONFIG_FILE` | `--productlist src/config/products.json` | Crawl, process, prepare, index |
| `CHUNK_MAX_TOKENS` | `--chunk-max-tokens 256` | Process and prepare. An explicit character limit switches to the character splitter |
| `EMBEDDING_MODEL` | `--embedding-model NAME` | Index and query. Use the model that built the vectors |
| `RAG_RETRIEVAL_MODE` | `--retrieval-mode hybrid_structured` | Query CLI and `evaluation.run`. QA100 uses `--mode` and the version benchmark uses `--modes` |
| `TOP_K` | `--top-k 20` | Query CLI and answer benchmarks |
| `RAG_RERANKER` | `--reranker none` or `--reranker cross_encoder` | Structured release lists in the query CLI and answer benchmarks |

Start the API with the desired environment and restart it after changing settings. In a notebook, set the environment before loading settings and creating the retriever. Restart the kernel to clear cached configuration. Keep credentials in the environment.

Set a profile's `version_scheme` to `openssh_portable` when its release suffix is represented by the CPE `update` field, such as `9.8:p1` for `9.8p1`. Existing `openbsd:openssh` profiles select that scheme automatically when the field is omitted. Other profiles default to `numeric`.

## Set up the environment

Create and activate the Python environment using [Quick setup](../../README.md#quick-setup). Copy `.env.example` to `.env` and set your LLM provider and Qdrant URL. For a local Qdrant server, run this once with Docker.

```bash
docker run -d --name netvuln-qdrant -p 127.0.0.1:6333:6333 -v netvuln-qdrant:/qdrant/storage qdrant/qdrant
```

Then follow the [OpenSSH indexing example](../data_pipeline/README.md#openssh-example) or run the [in-memory walkthrough](../../evaluation/experiment_tools/README.md#trace-one-cve).

## Choose services and device

Set these options in `.env` on a laptop or as environment variables in a notebook.

Explicit CLI arguments take precedence over their matching environment variables for a single run. Omit the arguments to reuse `.env`. Index, prepare, RAG, configuration checks, and the standard benchmark accept `--qdrant-url` and `--qdrant-collection`.

| Setting | Local service or device | Remote service |
| --- | --- | --- |
| `LLM_PROVIDER` | `ollama` with the configured `OLLAMA_URL` and `OLLAMA_MODEL` | `groq`, `gemini`, or `openai`. Set the selected provider's key in `GROQ_API_KEY`, `GEMINI_API_KEY`, or `OPENAI_API_KEY` |
| `QDRANT_URL` | `http://127.0.0.1:6333` with a running Qdrant server | Cluster HTTPS URL with `QDRANT_API_KEY` |
| `EMBEDDING_PROVIDER` | `local` to run Sentence Transformers in Python | `qdrant_cloud` to use Qdrant Cloud Inference |
| `EMBEDDING_DEVICE` | `auto` to choose an available device, `cpu` to force CPU, or `cuda:0` to select the first GPU | Qdrant Cloud Inference selects its own device |

Embedding computation and vector storage are independent. Local embeddings can be written to either a local or remote Qdrant server. Both embedding providers use the configured document and query prefixes. Rebuild the index after changing the model, provider, or prefixes, including when reusing a local index built before local embeddings applied prefixes. Ollama manages the generation device on its own server.

Set `EMBEDDING_PROVIDER` and `EMBEDDING_MODEL` before indexing or doing vector search. For Qdrant Cloud indexing, set `EMBEDDING_DIMENSIONS` or pass `--embedding-dimensions` with the selected model's vector size. For a one-off run, `data_pipeline.index` and `rag.generation.pipeline` accept `--embedding-provider`, `--embedding-model`, and `--embedding-device` with precedence over the environment. Use matching embedding settings when preparing and pushing a bundle and when querying the resulting collection. For generation, configure `LLM_PROVIDER` and the provider's model in `.env`, or use `--provider` and `--model` in the RAG CLI.

## Use a local LLM

The quickstart uses Groq online. To use Ollama for both the RAG and the API, set these values in `.env` and start Ollama with the model available.

```dotenv
LLM_PROVIDER=ollama
OLLAMA_URL=http://localhost:11434
OLLAMA_MODEL=qwen2.5:3b
```

To keep Groq for the quickstart and select Ollama for a single standard benchmark, pass `--provider ollama`. Add `--model` to select a specific registered checkpoint, or use `OLLAMA_MODEL` in `.env`. [Local benchmark commands](../../evaluation/README.md#local-llm-for-benchmarks)

## Use an OpenSSH profile

Copy `.env.example` to `.env` on first setup. Fill in `GROQ_API_KEY` and set the following values for a separate OpenSSH run. Use the local Qdrant URL in the example or fill in the HTTPS URL and database key for a hosted cluster.

```dotenv
DEFAULT_PRODUCT_ID=openssh
DATA_DIR=artifacts/evaluation/openssh-demo/data
ARTIFACTS_DIR=artifacts/evaluation/openssh-demo
LLM_PROVIDER=groq
QDRANT_COLLECTION=netvuln_openssh_minilm_demo
```

Relative paths resolve from the repository root in a checkout or editable install. After installing a wheel, they resolve from the working directory where you start the app. The default catalog is bundled in either case. Use absolute paths to place data and reports on a server volume or in Kaggle's working directory.

## Use Qdrant Cloud Inference

To have Qdrant Cloud compute the embeddings, set the cluster URL and database key, enable Cloud Inference, and set these values together. Rebuild the index in the E5 collection before pointing the RAG at it. [Qdrant Cloud Inference models](https://qdrant.tech/documentation/embeddings/qdrant-cloud-inference/)

```dotenv
EMBEDDING_PROVIDER=qdrant_cloud
EMBEDDING_MODEL=intfloat/multilingual-e5-small
EMBEDDING_DIMENSIONS=384
EMBEDDING_DOCUMENT_PREFIX="passage: "
EMBEDDING_QUERY_PREFIX="query: "
QDRANT_COLLECTION=netvuln_e5_v1
```

## Move local data or change compute

| Setting | Default behavior | Example override |
| --- | --- | --- |
| `DATA_DIR` | Keep raw, processed, curated, and reference data under `data/` | `DATA_DIR=/mnt/netvuln/data` or `--data-dir /mnt/netvuln/data` |
| `ARTIFACTS_DIR` | Keep index bundles, evaluation inputs, and results under `artifacts/` | `ARTIFACTS_DIR=/mnt/netvuln/results` or `--artifacts-dir /mnt/netvuln/results` |
| `EMBEDDING_CACHE_DIR` | Use the model library's default cache | `/mnt/netvuln/model-cache` |
| `EMBEDDING_BATCH_SIZE` | Use batches of 32 during indexing | `8` for a machine with less memory |

To use the same local embedding model on a different device, keep `EMBEDDING_MODEL` and the Qdrant collection settings the same. A model change requires re-embedding the corpus. With Qdrant Cloud Inference, the service handles embedding compute.

CLI storage arguments take precedence over `.env` for the current command. Set the roots in `.env` for a shared configuration across scripts and the API. [Storage CLI examples](../data_pipeline/README.md#storage)

## Configure a specific task

| Task | Where to configure it |
| --- | --- |
| Choose a product, tune the crawl, or change chunk sizes | [Crawl options](../data_pipeline/README.md#crawl) and [chunk settings](../data_pipeline/README.md#create-chunks) |
| Tune retrieval or generation | Use `TOP_K`, `MIN_SCORE`, `RAG_RETRIEVAL_MODE`, `RAG_RERANKER`, `CONTEXT_MAX_CHARS`, `LLM_MAX_OUTPUT_TOKENS`, `LLM_TIMEOUT`, or `RAG_PROMPTS_FILE` for the setting you want to override |
| Answer questions about devices | [Collector and mock inventory setup](../api/README.md#configure-inventory) |
| Set evaluation limits and pacing | [Evaluation settings](../../evaluation/README.md#build-and-review-a-dataset) |
| Run the Kaggle smoke test | [Kaggle settings and commands](../../evaluation/README.md#run-the-openssh-pilot-on-kaggle) |
| Deploy the AWS lab | [AWS setup](../../infra/aws/README.md) |

## Check the resolved settings

Run the check for the stage you plan to start. It shows the configured paths and reports missing prerequisites by name.

```bash
python src/config/check.py --stage crawl
python src/config/check.py --stage index
python src/config/check.py --stage chat
python src/config/check.py --stage evaluate --provider ollama
```

For evaluation, pass `--dataset`, `--output-dir`, or `--provider` to mirror overrides you plan to pass to the benchmark. Example output from the crawl check

```text
[OK] Product catalog: openssh, bind, nginx, openvpn, fortios, routeros (…/config/products.json)
[OK] Source: nvd
[OK] Raw output: …/raw
[OK] Processed output: …/processed
```

The check exits with status 1 if a prerequisite fails. It checks local files, the selected device, URL syntax, and whether required credential variables are set. Service reachability and model availability are verified when the corresponding stage runs.

## Kaggle Notebook

With `uv` available in the notebook, run this cell from the checkout to install into the kernel's Python environment.

```python
import subprocess
import sys

subprocess.run(["uv", "pip", "install", "--python", sys.executable, "-r", "requirements.txt", "-e", "."], check=True)
```

For an online demo on Kaggle with hosted Qdrant, add `GROQ_API_KEY`, `QDRANT_URL`, and `QDRANT_API_KEY` to Kaggle Secrets and enable them for the notebook. Run the following cell from the repository root. [Kaggle User Secrets](https://www.kaggle.com/discussions/product-feedback/114053)

```python
import os

from dotenv import load_dotenv
from kaggle_secrets import UserSecretsClient

load_dotenv(".env.example")
secrets = UserSecretsClient()
for name in ("GROQ_API_KEY", "QDRANT_URL", "QDRANT_API_KEY"):
    os.environ[name] = secrets.get_secret(name)

os.environ.update(
    DEFAULT_PRODUCT_ID="openssh",
    LLM_PROVIDER="groq",
    QDRANT_COLLECTION="netvuln_kaggle_openssh_minilm",
    DATA_DIR="/kaggle/working/netvuln-data",
    ARTIFACTS_DIR="/kaggle/working/netvuln-results",
)
```

This example uses a dedicated collection for the [fresh OpenSSH run](../data_pipeline/README.md#openssh-example). For a checkpoint benchmark on Kaggle, run the model on the notebook GPU. [QA100 v3 notebook and results](../../docs/evaluation.md#chạy-lại-và-xem-log)
