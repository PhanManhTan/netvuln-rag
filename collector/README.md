# Collector

The collector runs on the lab's MGMT host, applies the selected software manifest through Ansible, and captures what is actually running on each target. It writes a `summary.json` with the observed inventory and functional probe results. The application can read that file as an inventory source.

## Inputs and outputs

| Item | Default |
| --- | --- |
| MGMT bootstrap config | `/etc/netvuln/bootstrap.json` |
| Desired software manifest | [`infra/aws/experiment.json`](../infra/aws/experiment.json) |
| Local run directory on MGMT | `/var/lib/netvuln/ansible/<run-id>/` |
| Application input | A local snapshot or `summary.json` set in `COLLECTOR_SNAPSHOT_FILE`, or a collector HTTPS base URL set in `COLLECTOR_URL` |

From the repository root with the [uv environment](../README.md#1-configure-the-project) active, inspect the collector arguments.

```sh
python collector/__main__.py --help
```

The [AWS lab guide](../infra/aws/README.md#cấu-hình-và-kiểm-tra-lab-sau-khi-tạo-stack) documents the configured MGMT run. For a local integration check, the [API guide](../src/api/README.md#try-the-mock-collector) includes an HTTPS collector fixture. The application reads `GET /v1/snapshot` from the configured collector host and serves user questions at `POST /chat` on its own API host.

## Audit inventory locally

Install the test extra in the activated environment and run the collector and inventory API checks.

```sh
uv pip install -e ".[test]"
pytest -q tests/collector tests/retrieval/test_inventory_chat.py
```

The tests cover snapshot integrity, freshness, device selection, and the version used to answer a question. For a saved MGMT run, use its actual `summary.json` path in this PowerShell example.

```powershell
$summary = Get-Content "artifacts/aws/saved-run/summary.json" -Raw | ConvertFrom-Json
$summary.complete
$summary.collector_snapshot.devices | Select-Object device_id, status
$summary.probes | Select-Object device_id, status
```

`complete: true` reports inventory and functional readiness. Score CVE answers separately against a reviewed dataset using the [evaluation guide](../evaluation/README.md).
