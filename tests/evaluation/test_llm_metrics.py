import csv

from evaluation.llm_metrics import export_llm_metrics


def test_export_combines_native_and_external_measurements_and_preserves_missing_values(tmp_path):
    rows = [
        {"id": "Q1", "input_tokens": 12, "output_tokens": 8, "latency_seconds": 2.0, "cached_input_tokens": 3,
         "ttft_seconds": 0.25, "prefill_seconds": 0.125, "decode_seconds": 1.0,
         "succeeded": True, "finish_reason": "stop"},
        {"id": "Q2", "llm_requests": [{"succeeded": False, "latency_seconds": 1.0},
                                     {"input_tokens": 10, "output_tokens": 10,
                                      "latency_seconds": 2.0, "succeeded": True, "finish_reason": "length"}]},
        {"id": "Q3"},
    ]
    output = tmp_path / "portable"
    report = export_llm_metrics(rows, {"suite_id": "suite-hash", "latency_scope": "wall"}, output)
    summary = report["summary"]
    assert summary["input_tokens"] == 22
    assert summary["output_tokens"] == 18
    assert summary["request_latency_seconds"] == 5.0
    assert summary["output_tokens_per_second"] == 4.5
    assert summary["finish_reasons"] == {"length": 1, "stop": 1}
    assert summary["questions_with_request_logs"] == 2
    with (output / "llm-metrics.csv").open(encoding="utf-8", newline="") as file:
        exported = list(csv.DictReader(file))
    assert exported[0]["total_tokens"] == "20"
    assert exported[0]["cached_input_tokens"] == "3"
    assert exported[0]["ttft_seconds"] == exported[0]["tpot_seconds"] == "0.25"
    assert exported[0]["prefill_seconds"] == exported[0]["decode_seconds_per_token"] == "0.125"
    assert exported[1]["failed_attempts"] == "1"
    assert exported[2]["input_tokens"] == exported[2]["llm_wall_seconds"] == ""
