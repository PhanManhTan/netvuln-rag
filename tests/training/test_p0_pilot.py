import json
from pathlib import Path
import subprocess
import sys

from training.grpo_train import load_prompts
from training.p0_reward import p0_reward, score

PILOT = Path(__file__).resolve().parents[2] / "data/nt539/p0"
A, B, C, D = [f"CVE-2023-{i:04d}" for i in range(1, 5)]
SOURCES = {"S1": A, "S2": B, "S3": C}


def evaluate(ids, answer, *, claims=None, verdict="affected"):
    raw = json.dumps(dict(answer=answer, asserted_cves=ids if claims is None else claims,
                          affected_cves=ids, verdict=verdict))
    return score(raw, [A, B], [A, B], SOURCES, {"scenario": "several"})


def test_disentangle_misses_and_unseen_inventions():
    correct = evaluate([A, B], f"{A} [S1], {B} [S2]")
    miss = evaluate([A], f"{A} [S1]")
    irrelevant = evaluate([A, B, C], f"{A} [S1], {B} [S2], {C} [S3]")
    assert correct["reward"] == 1
    assert miss["missed"] == 1 and miss["reward"] < 1
    assert irrelevant["wrong_in_evidence"] == 1 and irrelevant["outside_evidence"] == 0
    for result in (evaluate([A, B, D], f"{A} [S1], {B} [S2]"),
                   evaluate([A, B], f"{A} [S1], {B} [S2]", claims=[A, B, D]),
                   evaluate([A, B], f"{A} [S1], {B} [S2], {D} [S3]")):
        assert result["outside_evidence"] == 1 and result["reward"] <= -.5


def test_bad_citation_and_verdict_cannot_receive_positive_reward():
    for prose in (f"{A} [S2], {B} [S1]", f"{A} [S1], {B} [S2] [S99]", f"{A} [S1], {B}"):
        assert evaluate([A, B], prose)["reward"] <= 0
    assert evaluate([A, B], f"{A} [S1], {B} [S2]", verdict="insufficient_evidence")["reward"] <= 0


def test_year_is_a_fact_in_prose_not_the_identifier():
    def grade(message):
        raw = json.dumps(dict(affected_cves=[], asserted_cves=[A], verdict="insufficient_evidence",
                              answer=f"{A} [S1] {message}"))
        return score(raw, [], [A], SOURCES, {"scenario": "false_year", "year": "2023"})
    assert grade("was published in 2023.")["reward"] == 1
    for text in ("is in the evidence.", "was published in 2022.", "was not published in 2023.",
                 "was published in 2023. The publication year is 2024."):
        assert not grade(text)["exact"]


def test_p0_callback_does_not_put_labels_in_messages():
    rows = load_prompts(PILOT / "cases/varied.jsonl", 12, p0=True)
    assert all([m["role"] for m in r["prompt"]] == ["system", "user"] for r in rows)
    examples = [json.loads(line) for line in (PILOT / "cases/varied.jsonl").read_bytes().splitlines()[:12]]
    results = p0_reward(prompts=[r["prompt"] for r in rows], completions=[[r["messages"][-1]] for r in examples],
                        **{k: [r[k] for r in rows] for k in rows[0] if k != "prompt"})
    assert results == [1.0] * len(rows)


def test_offline_pilot():
    subprocess.run([sys.executable, "-B", "-E", "-S", str(PILOT / "verify_pilot.py")],
                   cwd=PILOT, check=True, capture_output=True)
