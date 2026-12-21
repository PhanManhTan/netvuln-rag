# Collector

The collector runs on the lab's MGMT host, applies the selected software manifest through Ansible, and captures what is actually running on each target. It writes a `summary.json` with the observed inventory and functional probe results. The application can read that file as an inventory source.

## How the RAG uses a snapshot

1. `devices[]` lists the registered targets and their coverage status.
2. `snapshots[]` contains observations for individual devices. Each `software[]` entry records the product, component, version, and running status.
3. The RAG selects a matching device and checks whether its observation is current before using the version for a CVE lookup.

See the [snapshot schema](models.py) and [example observations](mock_inventory.example.json).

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

The [AWS lab guide](../infra/aws/README.md#cấu-hình-và-kiểm-tra-lab-sau-khi-tạo-stack) documents the configured MGMT run. For a local integration check, the [API guide](../src/api/README.md#try-the-mock-collector) includes an HTTPS collector fixture. The application reads `GET /v1/snapshot` from the configured collector host and serves user questions at `POST /ask` on its own API host.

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
