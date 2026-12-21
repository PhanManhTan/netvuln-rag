"""Export frozen NVD membership questions for the paired LLM-only and RAG runner."""

import argparse
import json
from hashlib import sha256
from pathlib import Path

from evaluation.dataset import EvaluationQuestion
from evaluation.qa_rubric import read_answers


def paired_questions(snapshot: Path) -> list[EvaluationQuestion]:
    manifest = json.loads((snapshot / "manifest.json").read_bytes())
    for name in ("answers.csv", "questions.jsonl"):
        if sha256((snapshot / name).read_bytes()).hexdigest() != manifest["sha256"][name]:
            raise ValueError(f"Version Gold input changed: {name}")
    answers = {row["case_id"]: row for row in read_answers(snapshot / "answers.csv")}
    questions = []
    for line in (snapshot / "questions.jsonl").read_text(encoding="utf-8").splitlines():
        item = json.loads(line)
        case = answers[item["case_id"]]
        expected = case["must_include"]
        refs = json.loads(case["gold_refs"])
        questions.append(EvaluationQuestion(
            id=item["id"], product_id=case["product"].lower(), question_type="version_inventory",
            question=item["request"]["question"], expected_cves=expected,
            expected_source_urls=[url for cve in expected for url in refs[cve]],
            expected_status="affected" if expected else "insufficient_evidence",
            raw_run_id=manifest["date"], famous=False, has_conflict=False,
            notes="NVD version membership only. Deployment and vendor verdicts are outside this label.",
            label_basis="version_gold_nvd_membership",
        ))
    return questions


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", type=Path, default=Path("data/reference/nvd/version-gold/2026-12-11"))
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    questions = paired_questions(args.snapshot)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("x", encoding="utf-8") as stream:
        for question in questions:
            stream.write(question.model_dump_json() + "\n")


if __name__ == "__main__":
    main()
