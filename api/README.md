# FastAPI

Send questions to `POST /chat`. It can look up a managed device in collector inventory, retrieve advisories for its running version, and return a cited answer. It also accepts general CVE and software version questions.

## Start the API

Configure the [runtime settings](../config/README.md) and [prepare the OpenSSH corpus](../data_pipeline/README.md#openssh-example).

```bash
python -m uvicorn api.main:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/docs` to try `/chat`.

## Configure inventory

Set these in `.env` for a running collector service.

```dotenv
COLLECTOR_URL=https://collector.example.test
COLLECTOR_READ_TOKEN=
COLLECTOR_CA_FILE=
COLLECTOR_TIMEOUT=5
COLLECTOR_MAX_AGE_SECONDS=300
```

Supply the collector's reader token through `COLLECTOR_READ_TOKEN`. Set `COLLECTOR_CA_FILE` when the collector uses a private CA. When RAG and the Ansible collector share storage, use `COLLECTOR_SNAPSHOT_FILE` instead of `COLLECTOR_URL`. It accepts the frozen snapshot JSON or an Ansible `summary.json` with `collector_snapshot`. The collector or deployment process must keep that file current. Set `RAG_PROMPTS_FILE=rag/generation/prompts.en.json` to use the English generation prompts.

### Try the mock collector

The standalone mock serves `GET /v1/snapshot` with the same response contract as the collector. Copy [the example observations](../collector/mock_inventory.example.json) to `artifacts/evaluation/mock-collector/inventory.json`. The mock reads this file and timestamps the observations on each authenticated request. Change `software[].version` and send the same question again to try an upgrade without restarting either service.

Create a local certificate with OpenSSL from the repository root.

```powershell
New-Item -ItemType Directory -Force artifacts/evaluation/mock-collector | Out-Null
Copy-Item collector/mock_inventory.example.json artifacts/evaluation/mock-collector/inventory.json
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=localhost" -addext "subjectAltName=IP:127.0.0.1" -keyout artifacts/evaluation/mock-collector/localhost.key -out artifacts/evaluation/mock-collector/localhost.pem
```

Set these values in `.env` and leave `COLLECTOR_SNAPSHOT_FILE` empty.

```dotenv
COLLECTOR_MOCK_INVENTORY_FILE=artifacts/evaluation/mock-collector/inventory.json
COLLECTOR_URL=https://127.0.0.1:8443
COLLECTOR_READ_TOKEN=replace-with-a-local-reader-token
COLLECTOR_CA_FILE=artifacts/evaluation/mock-collector/localhost.pem
RAG_PROMPTS_FILE=rag/generation/prompts.en.json
```

Run the mock collector in one terminal and start the RAG API in another using the command above.

```powershell
python -m uvicorn collector.mock_api:app_factory --factory --host 127.0.0.1 --port 8443 --ssl-certfile artifacts/evaluation/mock-collector/localhost.pem --ssl-keyfile artifacts/evaluation/mock-collector/localhost.key
```

## Ask a question

```json
{
  "question": "What version of OpenSSH is our SSH server running, and does it need to be upgraded?"
}
```

If several devices match, the response lists `candidate_device_ids`. Name the intended device in the next question or send `device_id` in the same `/chat` request. With current observations, `device` reports the observed component, version, and collection time. `matches` contains decisions for the observed version, and `citations` contains advisory links. When evidence is insufficient, the response reports the observed version when available and explains which part could not be determined.

The infrastructure probe at `GET /health` returns HTTP 503 when the corpus or vector store is unavailable. General chat requests return HTTP 502 on an upstream generation error.
