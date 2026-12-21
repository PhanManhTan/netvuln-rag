"""Trace a frozen OpenSSH advisory from NVD JSON to local retrieval results."""

from __future__ import annotations

import argparse
from contextlib import closing
from dataclasses import asdict
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from qdrant_client import QdrantClient

from config.settings import PROJECT_ROOT, ChunkOptions, Settings
from data_pipeline.index import prepare_index_input, push_index_input
from data_pipeline.process import processed_snapshot_paths
from data_pipeline.product_kb import process_product_snapshot
from rag.retrieval.retriever import Retriever


SNAPSHOT = PROJECT_ROOT / "data/reference/nvd/product-kb/2026-12-11"
NVD_PAGE = SNAPSHOT / "openssh/cves/page_0001.json"
CATALOG = PROJECT_ROOT / "src/config/products.version-gold.json"
MODEL = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
CVE = "CVE-2023-51384"
SEMANTIC_QUESTION = "Which OpenSSH advisory covers incomplete destination constraints for PKCS#11 keys in ssh-agent?"
VERSION_QUESTION = f"Does {CVE} affect OpenSSH 9.5p1?"


def search_trace(retriever: Retriever, question: str) -> dict:
    result = retriever.search(question)
    context, sources = retriever.format_context(result, max_chars=retriever.settings.context_max_chars)
    return {
        "query": asdict(result.query),
        "results": [asdict(hit) for hit in result.results],
        "version_matches": [asdict(match) for match in result.version_matches],
        "context": context,
        "sources": sources,
    }


def walkthrough(model: str, workdir: Path) -> dict:
    page = json.loads(NVD_PAGE.read_bytes())
    raw = next(entry["cve"] for entry in page["vulnerabilities"] if entry["cve"]["id"] == CVE)
    settings = Settings(
        product_config_file=CATALOG, processed_data_dir=workdir / "processed", chunking=ChunkOptions(),
        embedding_provider="local", embedding_model=model, embedding_device="cpu",
        embedding_document_prefix="", embedding_query_prefix="",
        qdrant_collection="openssh_walkthrough", rag_retrieval_mode="default",
        top_k=5, min_score=0, context_max_chars=6000,
    )
    products = process_product_snapshot(SNAPSHOT, settings)
    openssh = next(product for product in products if product["product_id"] == "openssh")
    paths = processed_snapshot_paths(settings, product_id="openssh")
    prepared = prepare_index_input(settings.chunks_data_dir, settings, product_ids={"openssh"})

    with closing(QdrantClient(":memory:")) as client:
        push_index_input(prepared, settings, client=client)
        retriever = Retriever(settings, client=client, snapshot_paths=paths)
        record = retriever.records["openssh", CVE]
        chunks = [chunk for chunk in retriever.chunks if chunk.vulnerability_id == CVE]
        overview = next(chunk for chunk in chunks if chunk.section == "overview")
        point = next(item for item in prepared.points if item.payload["chunk_id"] == overview.chunk_id)

        semantic = search_trace(retriever, SEMANTIC_QUESTION)
        query_vector = retriever.embedding_model.encode(SEMANTIC_QUESTION, normalize_embeddings=True).tolist()
        return {
            "raw_page": NVD_PAGE.relative_to(PROJECT_ROOT).as_posix(),
            "raw_record": raw,
            "processed_openssh": {key: openssh[key] for key in ("record_count", "chunk_count")},
            "normalized_record": record.model_dump(mode="json"),
            "chunks": [chunk.model_dump(mode="json") for chunk in chunks],
            "overview_point": {
                "id": point.id,
                "chunk_id": overview.chunk_id,
                "embedding_model": prepared.embedding_model,
                "vector_dimensions": prepared.vector_size,
                "vector": point.vector,
            },
            "semantic_search": {**semantic, "query_vector": query_vector},
            "version_lookup": search_trace(retriever, VERSION_QUESTION),
        }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--embedding-model", default=MODEL, help="Model ID or a local model directory")
    parser.add_argument("--out", type=Path, default=PROJECT_ROOT / "artifacts/retrieval-walkthrough.json")
    args = parser.parse_args()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=args.out.parent) as directory:
        trace = walkthrough(args.embedding_model, Path(directory))
    args.out.write_text(json.dumps(trace, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Saved the NVD, chunk, vector, and retrieval trace to {args.out}")


if __name__ == "__main__":
    main()
