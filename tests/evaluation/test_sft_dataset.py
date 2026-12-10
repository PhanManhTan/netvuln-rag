import json
from pathlib import Path

import pytest

from evaluation.sft_dataset import SPLITS, build_dataset, parse_seed, read_rows
from rag.generation.answers import parse_answer
from rag.identifiers import find_cve_ids


PILOT = Path(__file__).resolve().parents[2] / "data" / "sft" / "english-pilot"


def test_seed_accepts_the_same_citation_format_as_chatbot():
    row = read_rows(PILOT / "train.jsonl")[0]
    assistant = row["messages"][-1]
    assert "[S1]" in assistant["content"]
    assistant["content"] = assistant["content"].replace("[S1]", "【 s1 】")
    assert parse_seed(row, "train").verdict == "affected"


@pytest.mark.parametrize("problem", ["duplicate_source", "unsupported_cve"])
def test_seed_rejects_ambiguous_or_unsupported_evidence(problem):
    row = read_rows(PILOT / "train.jsonl")[0]
    _, user, assistant = row["messages"]
    if problem == "duplicate_source":
        source = row["metadata"]["evidence_sources"][0]
        user["content"] += f"\n[{source['id']}] Source: {source['url']}"
    else:
        user["content"] = user["content"].replace("\n\n", " Could CVE-2024-0001 apply too?\n\n", 1)
        answer = json.loads(assistant["content"])
        answer["answer"] += " CVE-2024-0001 also applies."
        assistant["content"] = json.dumps(answer)

    with pytest.raises(ValueError, match="invalid answer envelope or source references"):
        parse_seed(row, "train")


def test_expansion_uses_two_inventories_and_preserves_held_out_rows() -> None:
    dataset = build_dataset([PILOT], [])
    for split in ("validation", "test"):
        assert dataset[split] == read_rows(PILOT / f"{split}.jsonl")

    base_cases = {row["metadata"]["case_id"]: row for row in read_rows(PILOT / "train.jsonl")}
    assert len(dataset["train"]) > len(base_cases)
    follow_ups = [row for row in dataset["train"] if "follow_up_case_id" in row["metadata"]]
    assert follow_ups
    for row in follow_ups:
        metadata = row["metadata"]
        first = base_cases[metadata["base_case_id"]]
        updated = base_cases[metadata["follow_up_case_id"]]
        assert metadata["cve_id"] == updated["metadata"]["cve_id"]
        assert [message["role"] for message in row["messages"]] == [
            "system", "user", "assistant", "user", "assistant",
        ]
        assert row["messages"][:3] == first["messages"]
        assert row["messages"][-1] == updated["messages"][-1]
        assert parse_answer(row["messages"][2]["content"]).verdict != parse_answer(
            row["messages"][-1]["content"]
        ).verdict
        assert "Device inventory" in row["messages"][-2]["content"]


def test_seed_cve_cannot_appear_in_two_splits(tmp_path: Path) -> None:
    for split in SPLITS:
        rows = read_rows(PILOT / f"{split}.jsonl")
        if split == "validation":
            duplicated = read_rows(PILOT / "train.jsonl")[0]
            cve = duplicated["metadata"]["cve_id"]
            assert cve in find_cve_ids(duplicated["messages"][1]["content"])
            duplicated["metadata"]["split"] = split
            duplicated["metadata"]["case_id"] += "-duplicate"
            rows.append(duplicated)
        (tmp_path / f"{split}.jsonl").write_text(
            "\n".join(json.dumps(row) for row in rows), encoding="utf-8",
        )
    with pytest.raises(ValueError, match="appears in multiple seed splits"):
        build_dataset([tmp_path], [])
