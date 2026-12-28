# Collector

The collector runs on the network system's MGMT host, applies the selected software manifest through Ansible, and captures what is actually running on each target. It writes a `summary.json` with the observed inventory and functional probe results. The application can read that file as an inventory source.

## How the RAG uses a snapshot

1. `devices[]` lists the registered targets and their coverage status.
2. `snapshots[]` contains observations for individual devices. Each `software[]` entry records the product, component, version, and running status.
3. The RAG selects a matching device and checks whether its observation is current before using the version for a CVE lookup.

See the [snapshot schema](models.py) and [example observations](mock_inventory.example.json).

### From a host to the model prompt

The answering model never receives the snapshot itself. Code reduces it to the observed services.

| Step | What happens | Code |
| --- | --- | --- |
| 1. Read the host | Over SSH, Ansible runs `python3 -m collector.facts` on each target. It reads the running binary's version, the effective configuration, OS, addresses, routes and installed packages. | [facts.py](facts.py) |
| 2. Freeze | One file per device is validated and combined into one snapshot. | [`SnapshotStore.freeze`](store.py) |
| 3. Load | The application validates the file or the HTTPS response against the same schema. | [`read_inventory`](../src/rag/inventory.py) |
| 4. Select | The question is matched to a device by name, alias, role or product. Stale, incomplete, stopped or ambiguous observations are rejected. | [`select_service`](../src/rag/inventory.py) |
| 5. Reduce | Only device, product, component, version and collection time are kept. | [`ObservedService`](../src/rag/inventory.py) |
| 6. Look up | The version is compared with the NVD rules in code. | [`_ask_fleet` and `answer_search`](../src/rag/generation/pipeline.py) |
| 7. Prompt | For a question about one CVE, one sentence precedes the evidence. CVE lists and questions about several devices are built in code, without this prompt. | [`_answer_retrieved`](../src/rag/generation/pipeline.py) |

The sentence in step 7 looks like this.

```text
Collector inventory: WEB is running nginx from nginx version 1.24.0. Use this observed version for the device.
```

The optional [scope router](../src/rag/generation/scope.py) (`RAG_SCOPE_MODEL`) sees a short device list with names, products, roles, aliases and groups. The optional list summary sees the question and the CVE table.

Packages and configuration are saved but not used to decide whether a CVE applies. On the 2026-12-27 snapshot, 92 questions gave identical answers and prompts with the full snapshot and with a copy holding only device, product, component, version and running status.

### Try it without a collector

Describe devices on the command line, or pass a file. Both skip the age limit below.

```sh
python -m rag.generation.pipeline --device WEB=nginx:1.24.0 --text "Which published CVEs affect WEB?"
python -m rag.generation.pipeline --inventory collector/mock_inventory.example.json --text "Which published CVEs affect SSH-A?"
```

### Saved snapshots

| File | Devices |
| --- | --- |
| [network-system-20261218.json](../evaluation/datasets/inventory/network-system-20261218.json) | WEB, DNS, VPN, ROUTER, CLIENT |
| [network-system-20261227.json](../evaluation/datasets/inventory/network-system-20261227.json) | WEB (nginx 1.24.0), DNS (BIND 9.18.19), VPN (OpenVPN 2.6.8), with packages and configuration. Taken just before the Greenbone scan. |

Observations older than 300 seconds are rejected by default, so a saved snapshot answers `incomplete`. To replay one, raise the limit in `.env`. Leave the limit at its default for a live network.

```sh
COLLECTOR_SNAPSHOT_FILE=evaluation/datasets/inventory/network-system-20261227.json
COLLECTOR_MAX_AGE_SECONDS=315360000
```

### Example device question

The mock inventory reports `SSH-A` running `sshd` from OpenSSH `9.7p1`. Send the device ID with the question so the RAG can use that observed version.

```json
{
  "device_id": "SSH-A",
  "question": "Is this device affected by CVE-2023-51384?"
}
```

After starting the [mock Collector and API](../src/api/README.md#try-the-mock-collector), check `device.version` in the response for the version used in the lookup.

## Inputs and outputs

| Item | Default |
| --- | --- |
| MGMT bootstrap config | `/etc/netvuln/bootstrap.json` |
| Desired software manifest | [`infra/aws/experiment.json`](../infra/aws/experiment.json) |
| Local run directory on MGMT | `/var/lib/netvuln/ansible/<run-id>/` |
| Application input | A local snapshot or `summary.json` set in `COLLECTOR_SNAPSHOT_FILE`, or a collector HTTPS base URL set in `COLLECTOR_URL` |

From the repository root with the [uv environment](../src/config/README.md#set-up-the-environment) active, inspect the collector arguments.

```sh
python collector/__main__.py --help
```

The [network system guide](../infra/aws/README.md#cấu-hình-và-kiểm-tra-hệ-thống-mạng-sau-khi-tạo-stack) documents the configured MGMT run. For a local integration check, the [API guide](../src/api/README.md#try-the-mock-collector) includes an HTTPS collector fixture. The application reads `GET /v1/snapshot` from the configured collector host and serves user questions at `POST /ask` on its own API host.

## Audit inventory locally

Install the test extra in the activated environment and run the collector and inventory API checks.

```sh
uv pip install -e ".[test]"
pytest -q tests/collector tests/retrieval/test_inventory_ask.py
```

The tests cover snapshot integrity, freshness, device selection, and the version used to answer a question. For a saved MGMT run, use its actual `summary.json` path in this PowerShell example.

```powershell
$summary = Get-Content "artifacts/aws/saved-run/summary.json" -Raw | ConvertFrom-Json
$summary.complete
$summary.collector_snapshot.devices | Select-Object device_id, status
$summary.probes | Select-Object device_id, status
```

`complete: true` reports inventory and functional readiness. Score CVE answers separately against a reviewed dataset using the [evaluation guide](../evaluation/README.md).
