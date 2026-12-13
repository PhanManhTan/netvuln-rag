# FastAPI

Send questions to `POST /chat`. It can look up a managed device in collector inventory, retrieve advisories for its running version, and return a cited answer. It also accepts general CVE and software version questions.

## Start the API

From the repository root, activate the [uv environment](../../README.md#1-configure-the-project), configure the [runtime settings](../config/README.md), and [prepare the OpenSSH corpus](../knowledge/README.md#openssh-example).

```bash
python src/api/main.py
```

The server defaults to `127.0.0.1:8000`. Choose a different port with `python src/api/main.py --port 8001` and use that port in the URLs below.

| Route | Default URL | Use |
| --- | --- | --- |
| `GET /docs` | `http://127.0.0.1:8000/docs` | Try requests from Swagger UI |
| `GET /openapi.json` | `http://127.0.0.1:8000/openapi.json` | Inspect the request schema |
| `GET /health` | `http://127.0.0.1:8000/health` | Check corpus and vector-store readiness |
| `POST /chat` | `http://127.0.0.1:8000/chat` | Send a CVE or device question |

## Configure inventory

Set these in `.env` for a running collector service.

```dotenv
COLLECTOR_URL=https://collector.example.test
COLLECTOR_READ_TOKEN=
COLLECTOR_CA_FILE=
COLLECTOR_TIMEOUT=5
COLLECTOR_MAX_AGE_SECONDS=300
```

Set `COLLECTOR_URL` to the collector's HTTPS base URL. The application appends `/v1/snapshot` and uses `COLLECTOR_READ_TOKEN` for authentication. Set `COLLECTOR_CA_FILE` when the collector uses a private CA. For a shared file, set `COLLECTOR_SNAPSHOT_FILE` to the frozen snapshot JSON or an Ansible `summary.json` with `collector_snapshot`. Configure one inventory source and keep its observations current. Set `RAG_PROMPTS_FILE=src/rag/generation/prompts.en.json` to use the English generation prompts.

### Try the mock collector

The standalone mock serves `GET /v1/snapshot` with the same response contract as the collector. Copy [the example observations](../../collector/mock_inventory.example.json) to `artifacts/evaluation/mock-collector/inventory.json`. The mock reads this file and timestamps the observations on each authenticated request. Change `software[].version` and send the same question again to try an upgrade without restarting either service.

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
RAG_PROMPTS_FILE=src/rag/generation/prompts.en.json
```

Run the mock collector in one terminal and start the RAG API in another using the command above.

```powershell
uvicorn collector.mock_api:app_factory --factory --host 127.0.0.1 --port 8443 --ssl-certfile artifacts/evaluation/mock-collector/localhost.pem --ssl-keyfile artifacts/evaluation/mock-collector/localhost.key
```

## Ask a question

Open `http://127.0.0.1:8000/docs`, select **POST /chat → Try it out**, paste the JSON body, and select **Execute**.

```json
{"question": "Is OpenSSH 9.5p1 affected by CVE-2023-51384?"}
```

The response includes `answer`, `verdict`, and `citations`. Check `/health` for the configured Qdrant collection, indexed point count, and local corpus counts.

In PowerShell, call the running API with a JSON request.

```powershell
$body = @{ question = "Which CVEs affect OpenSSH 9.7p1?" } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/chat -ContentType "application/json" -Body $body
```

For an inventory question, the body can be as simple as the following.

```json
{
  "question": "What version of OpenSSH is our SSH server running, and does it need to be upgraded?"
}
```

If several devices match, the response lists `candidate_device_ids`. Name the intended device in the next question or send `device_id` in the same `/chat` request. With current observations, `device` reports the observed component, version, and collection time. `matches` contains decisions for the observed version, and `citations` contains advisory links. When evidence is insufficient, the response reports the observed version when available and explains which part could not be determined.

For version inventory questions, an unresolved publication year, severity, or CVSS version returns HTTP 200 with `status: "clarification_needed"`. The response includes `clarification_fields` and a follow-up question. Send the software and release with the clarified value in the next request.

The infrastructure probe at `GET /health` returns HTTP 503 when the corpus or vector store is unavailable. General chat requests return HTTP 502 on an upstream generation error.
