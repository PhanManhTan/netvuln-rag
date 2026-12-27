"""Check selection, pairing and the deployed profile without downloading models."""
from pathlib import Path

from dotenv import dotenv_values
import pytest

from config.settings import Settings
from evaluation.embedding_application import FINALISTS
from evaluation.embedding_chunks import token_counter
from evaluation.embedding_search import DEPTH, TARGET, lock
from evaluation.retrieval_ranking_comparison import ENCODERS


def test_budget_selection_uses_paired_dev_scores_only():
    rows = [
        dict(encoder="E5-base", method=TARGET, tokens=budget, split="dev",
             id=f"topic/{lang}", lang=lang, hit1=hit, hit5=1, mrr5=1, recall5=1)
        for budget, hit in [(128, 0), (256, 1), (512, 1)]
        for lang in ("en", "vi")
    ]
    assert lock(rows).iloc[0].tokens == 256
    with pytest.raises(ValueError, match="different inputs"):
        lock(rows[:-1])
    rows[-1]["split"] = "test"
    with pytest.raises(ValueError, match="Dev"):
        lock(rows)


def test_count_includes_prefix_and_special_tokens_without_truncation():
    class Tokenizer:
        def encode(self, text, *, add_special_tokens, truncation, verbose):
            assert text == "passage: sample text"
            assert add_special_tokens and not truncation
            return [0, 1, 2, 3, 4]

    assert token_counter(Tokenizer(), "passage: ")("sample text") == 5


def test_starter_config_matches_the_selected_application_profile(monkeypatch):
    settings = dotenv_values(Path(__file__).resolve().parents[2] / ".env.example")
    model, _, passage, query = ENCODERS["E5-base"]
    assert settings["EMBEDDING_MODEL"] == model
    monkeypatch.delenv("EMBEDDING_DOCUMENT_PREFIX", raising=False)
    monkeypatch.delenv("EMBEDDING_QUERY_PREFIX", raising=False)
    app = Settings(embedding_model=settings["EMBEDDING_MODEL"])
    assert (app.embedding_document_prefix, app.embedding_query_prefix) == (passage, query)
    for other in ("MiniLM", "BGE-M3"):
        app = Settings(embedding_model=ENCODERS[other][0])
        assert (app.embedding_document_prefix, app.embedding_query_prefix) == ("", "")
    monkeypatch.setenv("EMBEDDING_QUERY_PREFIX", "")
    assert Settings(embedding_model=model).embedding_query_prefix == ""
    assert int(settings["CHUNK_MAX_TOKENS"]) == FINALISTS["E5-base"]
    assert int(settings["TOP_K"]) == DEPTH
    assert settings["RAG_RETRIEVAL_MODE"] == "hybrid_structured"
    assert settings["RAG_RERANKER"] == "cross_encoder"
