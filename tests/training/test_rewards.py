import json

from training.rewards import grpo_reward, score_version_answer

EVIDENCE = {"S1": "CVE-2024-0001", "S2": "CVE-2024-0002", "S3": "CVE-2024-0003"}
GOLD = {"CVE-2024-0001", "CVE-2024-0002"}


def answer(cves, text=None, verdict="affected"):
    text = text if text is not None else "; ".join(f"{c} [{next(k for k, v in EVIDENCE.items() if v == c)}]" for c in cves)
    return json.dumps({"verdict": verdict, "answer": text or "No CVE is established.",
                       "asserted_cves": list(cves), "affected_cves": list(cves)})


def test_exact_cited_answer_gets_full_reward():
    assert score_version_answer(answer(sorted(GOLD)), GOLD, EVIDENCE)["reward"] == 1.0


def test_correcting_a_false_premise_requires_the_matching_source():
    claim = EVIDENCE["S1"]
    good = json.dumps({"answer": f"{claim} [S1] has a different publication year.",
                       "asserted_cves": [claim], "affected_cves": [], "verdict": "insufficient_evidence"})
    empty = answer([], verdict="insufficient_evidence")
    assert score_version_answer(good, set(), EVIDENCE, {claim})["reward"] == 1.0
    assert score_version_answer(empty, set(), EVIDENCE, {claim})["reward"] < 1.0
    assert score_version_answer(good.replace("[S1]", "[S2]"), set(), EVIDENCE, {claim})["reward"] < 1.0


def test_missing_cve_scores_lower_than_exact():
    partial = score_version_answer(answer(["CVE-2024-0001"]), GOLD, EVIDENCE)["reward"]
    assert 0 < partial < 1


def test_listing_every_block_loses_to_the_exact_answer():
    everything = score_version_answer(answer(sorted(EVIDENCE.values())), GOLD, EVIDENCE)
    assert everything["false_positives"] == 1 and everything["reward"] < 1


def test_cve_not_in_prompt_is_penalised_hard():
    cves = sorted(GOLD) + ["CVE-2099-0001"]
    result = score_version_answer(answer(cves, text="; ".join(f"{c} [S1]" for c in cves)), GOLD, EVIDENCE)
    assert result["hallucinated"] == 1 and result["reward"] < 0.5


def test_wrong_citation_label_loses_citation_credit():
    wrong = answer(sorted(GOLD), text="CVE-2024-0001 [S2]; CVE-2024-0002 [S1]")
    assert score_version_answer(wrong, GOLD, EVIDENCE)["citation"] == 0


def test_grounding_penalizes_unsupported_cves_and_labels_in_answer_text():
    text = "CVE-2024-0001 [S1]; CVE-2024-0002 [S2]; CVE-2099-0001 [S99]."
    result = score_version_answer(answer(sorted(GOLD), text), GOLD, EVIDENCE)
    assert result["exact"] == 1.0
    assert result["hallucinated"] == result["unsupported_citations"] == 1
    assert result["reward"] == 0.0


def test_empty_gold_rewards_abstention_not_a_list():
    abstain = answer([], verdict="insufficient_evidence")
    assert score_version_answer(abstain, set(), EVIDENCE)["reward"] == 1.0
    assert score_version_answer(answer(["CVE-2024-0003"]), set(), EVIDENCE)["reward"] < 0.5


def test_prose_or_invalid_json_is_a_format_failure():
    assert score_version_answer("Both are affected.", GOLD, EVIDENCE)["reward"] == -1.0
    assert score_version_answer('{"verdict": "affected"', GOLD, EVIDENCE)["reward"] == -1.0


def test_grpo_wrapper_accepts_conversational_completions():
    completions = [[{"role": "assistant", "content": answer(sorted(GOLD))}]]
    assert grpo_reward([None], completions, [sorted(GOLD)], [json.dumps(EVIDENCE)]) == [1.0]
