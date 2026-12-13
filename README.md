# NetVuln RAG

NetVuln RAG answers questions about CVEs for a software version or a device in the inventory. It looks up NVD records and returns answers with citations through a CLI or an HTTP API.

## 1. Configure the project

Install Git and uv, then clone the repository. [Install uv](https://docs.astral.sh/uv/getting-started/installation/)

```sh
git clone https://github.com/PhanManhTan/netvuln-rag.git
cd netvuln-rag
```

Run the setup block for your OS once in a fresh checkout. It creates a Python 3.12 environment, installs the dependencies, and copies the example configuration.

**Windows PowerShell**

```powershell
uv venv --python 3.12
.\.venv\Scripts\Activate.ps1
uv pip install -r requirements.txt -e .
Copy-Item .env.example .env
```

**Linux or macOS**

```bash
uv venv --python 3.12
source .venv/bin/activate
uv pip install -r requirements.txt -e .
cp .env.example .env
```

For a quick demo, set `GROQ_API_KEY` in `.env`. The example uses Groq online, MiniLM embeddings on your machine, and Qdrant at `http://127.0.0.1:6333`. Start a local Qdrant server with Docker.

```sh
docker run -d --name netvuln-qdrant -p 127.0.0.1:6333:6333 -v netvuln-qdrant:/qdrant/storage qdrant/qdrant
```

Use `docker start netvuln-qdrant` to restart the container. Set `DATA_DIR` and `ARTIFACTS_DIR` in `.env` to choose where data and results are saved. [Configuration guide](src/config/README.md)

## 2. Prepare the data

With `.venv` active, run this from the repository root. It fetches OpenSSH records from NVD, splits them into evidence chunks, and indexes them in Qdrant.

```bash
python src/knowledge/prepare.py --product openssh
```

[Run each stage separately and check its output](src/knowledge/README.md#openssh-example)

## 3. Ask a question

Ask from the terminal.

```bash
python src/rag/generation/chatbot.py --provider groq --text "Is OpenSSH 9.5p1 affected by CVE-2023-51384?"
```

Or start the API.

```bash
python src/api/main.py
```

Open `http://127.0.0.1:8000/docs` to try `POST /chat`. Use `GET /health` to check whether the corpus and Qdrant are ready. [Example request body](src/api/README.md#ask-a-question)

## Guides

| Task | Guide |
| --- | --- |
| Choose models, Qdrant, and storage paths | [Configuration](src/config/README.md) |
| Crawl, chunk, index, and audit the data | [Knowledge base](src/knowledge/README.md) |
| Understand retrieval, generation, and citations | [RAG](src/rag/README.md), [Pipeline](docs/pipeline.md) |
| Benchmark base, SFT, and RL checkpoints locally | [Evaluation](evaluation/README.md#local-llm-for-benchmarks) |
| Set up the AWS lab and collect device inventory | [Infrastructure](infra/aws/README.md), [Collector](collector/README.md) |
| View experiment results and run tests | [Project notes](docs/README.md) |
