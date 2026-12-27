"""Runtime configuration shared by all project components."""

from __future__ import annotations

import os
from argparse import ArgumentParser
from dataclasses import dataclass, field, replace
from functools import lru_cache
from math import isfinite
from pathlib import Path

from dotenv import load_dotenv


PACKAGE_ROOT = Path(__file__).resolve().parents[1]
PROJECT_ROOT = next(
    (root for root in (PACKAGE_ROOT, PACKAGE_ROOT.parent) if (root / "pyproject.toml").is_file()),
    Path.cwd().resolve(),
)
DEFAULT_PRODUCT_CONFIG = PACKAGE_ROOT / "config" / "products.json"
MANIFEST_FILENAME = "manifest.json"
CHUNK_SECTIONS = ("overview", "applicability", "remediation")
EMBEDDING_PROVIDERS = ("local", "qdrant_cloud")
RETRIEVAL_MODES = ("default", "vector_only", "hybrid_cpe", "hybrid_structured")
RERANKERS = ("none", "cross_encoder")


def _resolve_project_path(path: Path) -> Path:
    return (PROJECT_ROOT / path.expanduser()).resolve()


def _path_from_env(name: str, default: Path) -> Path:
    return _resolve_project_path(Path(os.getenv(name) or default))


def resolve_app_file(path: Path) -> Path:
    """Resolve project-relative files, including paths saved before source directories moved."""
    resolved = (PROJECT_ROOT / path.expanduser()).resolve()
    if not resolved.exists() and resolved.is_relative_to(PROJECT_ROOT):
        parts = resolved.relative_to(PROJECT_ROOT).parts
        if parts and parts[0] in {"app", "src"}:
            parts = parts[1:]
        if parts and parts[0] in {"api", "config", "data_pipeline", "knowledge", "rag"}:
            package = "data_pipeline" if parts[0] == "knowledge" else parts[0]
            moved = PACKAGE_ROOT.joinpath(package, *parts[1:])
            if moved.is_file():
                return moved
    return resolved


def _data_path_from_env(legacy_name: str, subdir: str) -> Path:
    if os.getenv("DATA_DIR"):
        return _path_from_env("DATA_DIR", Path("data")) / subdir
    return _path_from_env(legacy_name, Path("data") / subdir)


def add_storage_arguments(parser: ArgumentParser, *, artifacts: bool = False) -> None:
    parser.add_argument("--data-dir", type=Path, help="Override DATA_DIR (relative to the repository root or absolute)")
    if artifacts:
        parser.add_argument("--artifacts-dir", type=Path, help="Override ARTIFACTS_DIR (relative to the repository root or absolute)")


def add_ranking_arguments(parser: ArgumentParser, *, include_mode: bool = True) -> None:
    if include_mode:
        parser.add_argument("--retrieval-mode", choices=RETRIEVAL_MODES, help="Override RAG_RETRIEVAL_MODE")
    parser.add_argument("--reranker", choices=RERANKERS, help="Override RAG_RERANKER for structured version lists")


def add_qdrant_arguments(parser: ArgumentParser) -> None:
    parser.add_argument("--qdrant-url", type=str.strip, help="Override QDRANT_URL for this run")
    parser.add_argument("--qdrant-collection", type=str.strip, help="Override QDRANT_COLLECTION for this run")


@dataclass(frozen=True)
class ChunkOptions:
    sections: tuple[str, ...] | None = None
    max_chars: int | None = None
    overlap_chars: int | None = None
    max_tokens: int | None = None

    def __post_init__(self) -> None:
        if self.max_tokens is not None and self.max_tokens <= 0:
            raise ValueError("CHUNK_MAX_TOKENS must be positive")
        if self.max_tokens and self.max_chars:
            raise ValueError("Choose CHUNK_MAX_TOKENS or CHUNK_MAX_CHARS, not both")
        if self.sections is not None and (not self.sections or set(self.sections).difference(CHUNK_SECTIONS)):
            raise ValueError(f"CHUNK_SECTIONS must list one or more of {', '.join(CHUNK_SECTIONS)}")
        if self.max_chars is not None and self.max_chars < 0:
            raise ValueError("CHUNK_MAX_CHARS must be nonnegative")
        overlap = self.overlap_chars
        if overlap is not None and (
            overlap < 0 or overlap > 0 and (not self.max_chars or overlap >= self.max_chars)
        ):
            raise ValueError("CHUNK_OVERLAP_CHARS must be nonnegative and less than CHUNK_MAX_CHARS when splitting")

    @classmethod
    def from_env(
        cls, *, sections: str | None = None, max_chars: int | None = None, overlap_chars: int | None = None,
        max_tokens: int | None = None,
    ) -> ChunkOptions:
        selected = sections if sections is not None else os.getenv("CHUNK_SECTIONS")
        limit = max_chars if max_chars is not None else os.getenv("CHUNK_MAX_CHARS")
        overlap = overlap_chars if overlap_chars is not None else os.getenv("CHUNK_OVERLAP_CHARS")
        # Explicit CLI limits switch splitters even when the other one is configured in .env.
        if max_tokens is not None:
            limit, overlap = max_chars, overlap_chars
        elif max_chars is None and os.getenv("CHUNK_MAX_TOKENS"):
            max_tokens = int(os.environ["CHUNK_MAX_TOKENS"])
        return cls(
            sections=(tuple(part.strip().lower() for part in selected.split(","))
                      if selected is not None else None),
            max_chars=int(limit) if limit is not None else None,
            overlap_chars=int(overlap) if overlap is not None else None,
            max_tokens=max_tokens,
        )

    def to_manifest(self) -> dict[str, object]:
        return {
            "sections": [section for section in CHUNK_SECTIONS
                         if self.sections is None or section in self.sections],
            "max_chars": self.max_chars or None,
            "overlap_chars": self.overlap_chars or None,
            **({"max_tokens": self.max_tokens} if self.max_tokens else {}),
        }


@dataclass(frozen=True)
class Settings:
    """Runtime settings shared by product-independent components."""

    data_source: str = field(
        default_factory=lambda: os.getenv("DATA_SOURCE", "nvd").strip().lower()
    )
    default_product_id: str = field(
        default_factory=lambda: os.getenv("DEFAULT_PRODUCT_ID", "fortios")
        .strip()
        .lower()
    )
    product_config_file: Path = field(
        default_factory=lambda: resolve_app_file(Path(os.getenv("PRODUCT_CONFIG_FILE") or DEFAULT_PRODUCT_CONFIG))
    )

    raw_data_dir: Path = field(
        default_factory=lambda: _data_path_from_env("RAW_DATA_DIR", "raw")
    )
    processed_data_dir: Path = field(
        default_factory=lambda: _data_path_from_env("PROCESSED_DATA_DIR", "processed")
    )
    curated_data_dir: Path = field(
        default_factory=lambda: _data_path_from_env("CURATED_DATA_DIR", "curated")
    )
    reference_data_dir: Path = field(
        default_factory=lambda: _data_path_from_env("REFERENCE_DATA_DIR", "reference")
    )
    artifacts_dir: Path = field(
        default_factory=lambda: _path_from_env("ARTIFACTS_DIR", Path("artifacts"))
    )

    source_api_url: str = field(
        default_factory=lambda: os.getenv(
            "SOURCE_API_URL",
            os.getenv(
                "NVD_API_URL",
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
            ),
        )
    )
    source_api_key: str = field(
        repr=False,
        default_factory=lambda: os.getenv(
            "SOURCE_API_KEY", os.getenv("NVD_API_KEY", "")
        )
    )
    source_page_size: int = field(
        default_factory=lambda: int(
            os.getenv("SOURCE_PAGE_SIZE", os.getenv("NVD_RESULTS_PER_PAGE", "2000"))
        )
    )
    source_request_delay: float = field(
        default_factory=lambda: float(
            os.getenv("SOURCE_REQUEST_DELAY", os.getenv("NVD_REQUEST_DELAY", "6"))
        )
    )
    source_request_timeout: float = field(
        default_factory=lambda: float(os.getenv("SOURCE_REQUEST_TIMEOUT", "60"))
    )
    source_max_retries: int = field(
        default_factory=lambda: int(os.getenv("SOURCE_MAX_RETRIES", "3"))
    )
    source_retry_backoff: float = field(
        default_factory=lambda: float(os.getenv("SOURCE_RETRY_BACKOFF", "2"))
    )
    source_user_agent: str = field(
        default_factory=lambda: os.getenv(
            "SOURCE_USER_AGENT", "netvuln-rag/0.1"
        ).strip()
    )

    qdrant_url: str = field(
        default_factory=lambda: os.getenv("QDRANT_URL", "").strip()
    )
    qdrant_api_key: str = field(repr=False, default_factory=lambda: os.getenv("QDRANT_API_KEY", ""))
    qdrant_collection: str = field(
        default_factory=lambda: os.getenv(
            "QDRANT_COLLECTION", "netvuln_vulnerabilities_v1"
        )
    )
    embedding_provider: str = field(
        default_factory=lambda: os.getenv("EMBEDDING_PROVIDER", "").strip().lower()
    )
    embedding_model: str = field(default_factory=lambda: os.getenv("EMBEDDING_MODEL", "").strip())
    embedding_device: str | None = field(
        default_factory=lambda: os.getenv("EMBEDDING_DEVICE", "").strip().lower() or None
    )
    embedding_cache_dir: Path | None = field(
        default_factory=lambda: _path_from_env("EMBEDDING_CACHE_DIR", Path("."))
        if os.getenv("EMBEDDING_CACHE_DIR")
        else None
    )
    embedding_batch_size: int = field(
        default_factory=lambda: int(os.getenv("EMBEDDING_BATCH_SIZE", "32"))
    )
    embedding_dimensions: int | None = None
    # None selects the prefix the embedding model was trained with. See __post_init__.
    embedding_document_prefix: str | None = field(
        default_factory=lambda: os.getenv("EMBEDDING_DOCUMENT_PREFIX")
    )
    embedding_query_prefix: str | None = field(
        default_factory=lambda: os.getenv("EMBEDDING_QUERY_PREFIX")
    )

    llm_provider: str = field(default_factory=lambda: os.getenv("LLM_PROVIDER", "").strip().lower())
    llm_timeout: float = field(
        default_factory=lambda: float(os.getenv("LLM_TIMEOUT", "120"))
    )
    gemini_api_key: str = field(
        repr=False,
        default_factory=lambda: os.getenv("GEMINI_API_KEY", "").strip()
    )
    gemini_model: str = field(
        default_factory=lambda: os.getenv("GEMINI_MODEL", "").strip()
    )
    groq_api_key: str = field(
        repr=False,
        default_factory=lambda: os.getenv("GROQ_API_KEY", "").strip()
    )
    groq_model: str = field(
        default_factory=lambda: os.getenv("GROQ_MODEL", "").strip()
    )
    ollama_url: str = field(
        default_factory=lambda: os.getenv("OLLAMA_URL", "").strip()
    )
    ollama_model: str = field(
        default_factory=lambda: os.getenv("OLLAMA_MODEL", "").strip()
    )
    openai_api_key: str = field(repr=False, default_factory=lambda: os.getenv("OPENAI_API_KEY", ""))
    openai_model: str = field(
        default_factory=lambda: os.getenv("OPENAI_MODEL", "").strip()
    )

    top_k: int = field(default_factory=lambda: int(os.getenv("TOP_K", "20")))
    rag_retrieval_mode: str = field(
        default_factory=lambda: os.getenv("RAG_RETRIEVAL_MODE", "hybrid_structured")
    )
    rag_reranker: str = field(
        default_factory=lambda: os.getenv("RAG_RERANKER", "cross_encoder").strip().lower()
    )
    rag_scope_model: str = field(default_factory=lambda: os.getenv("RAG_SCOPE_MODEL", "").strip())
    min_score: float = field(default_factory=lambda: float(os.getenv("MIN_SCORE", "0")))
    llm_max_output_tokens: int = field(
        default_factory=lambda: int(os.getenv("LLM_MAX_OUTPUT_TOKENS", "2048"))
    )
    context_max_chars: int = field(
        default_factory=lambda: int(os.getenv("CONTEXT_MAX_CHARS", "6000"))
    )
    rag_prompts_file: Path | None = field(
        default_factory=lambda: (resolve_app_file(Path(os.environ["RAG_PROMPTS_FILE"]))
                                 if os.getenv("RAG_PROMPTS_FILE") else None),
    )
    collector_url: str = field(default_factory=lambda: os.getenv("COLLECTOR_URL", "").strip())
    collector_read_token: str = field(
        repr=False, default_factory=lambda: os.getenv("COLLECTOR_READ_TOKEN", "").strip()
    )
    collector_ca_file: Path | None = field(
        default_factory=lambda: (_path_from_env("COLLECTOR_CA_FILE", Path("."))
                                 if os.getenv("COLLECTOR_CA_FILE") else None),
    )
    collector_snapshot_file: Path | None = field(
        default_factory=lambda: (_path_from_env("COLLECTOR_SNAPSHOT_FILE", Path("."))
                                 if os.getenv("COLLECTOR_SNAPSHOT_FILE") else None),
    )
    collector_timeout: float = field(default_factory=lambda: float(os.getenv("COLLECTOR_TIMEOUT", "5")))
    collector_max_age_seconds: float = field(
        default_factory=lambda: float(os.getenv("COLLECTOR_MAX_AGE_SECONDS", "300"))
    )
    chunking: ChunkOptions | None = None

    def __post_init__(self) -> None:
        if self.rag_retrieval_mode not in RETRIEVAL_MODES:
            raise ValueError(f"Unknown RAG_RETRIEVAL_MODE: {self.rag_retrieval_mode}")
        if self.rag_reranker not in RERANKERS:
            raise ValueError(f"Unknown RAG_RERANKER: {self.rag_reranker}")
        if self.embedding_device == "auto":
            object.__setattr__(self, "embedding_device", None)
        is_e5 = "multilingual-e5" in self.embedding_model.lower()
        for name, prefix in (("embedding_document_prefix", "passage: "), ("embedding_query_prefix", "query: ")):
            if getattr(self, name) is None:
                object.__setattr__(self, name, prefix if is_e5 else "")
        for name, value in (
            ("SOURCE_PAGE_SIZE", self.source_page_size),
            ("EMBEDDING_BATCH_SIZE", self.embedding_batch_size),
            ("TOP_K", self.top_k),
            ("SOURCE_REQUEST_TIMEOUT", self.source_request_timeout),
            ("LLM_TIMEOUT", self.llm_timeout),
            ("LLM_MAX_OUTPUT_TOKENS", self.llm_max_output_tokens),
            ("CONTEXT_MAX_CHARS", self.context_max_chars),
            ("COLLECTOR_TIMEOUT", self.collector_timeout),
            ("COLLECTOR_MAX_AGE_SECONDS", self.collector_max_age_seconds),
        ):
            if not isfinite(value) or value <= 0:
                raise ValueError(f"{name} must be finite and positive")
        for name, value in (
            ("SOURCE_REQUEST_DELAY", self.source_request_delay),
            ("SOURCE_MAX_RETRIES", self.source_max_retries),
            ("SOURCE_RETRY_BACKOFF", self.source_retry_backoff),
        ):
            if not isfinite(value) or value < 0:
                raise ValueError(f"{name} must be finite and nonnegative")
        if self.collector_url and self.collector_snapshot_file is not None:
            raise ValueError("Configure only one of COLLECTOR_URL and COLLECTOR_SNAPSHOT_FILE")

    def with_storage(self, *, data_dir: Path | None = None, artifacts_dir: Path | None = None) -> Settings:
        """Apply storage overrides for one invocation without changing shared settings."""
        paths: dict[str, Path] = {}
        if data_dir is not None:
            root = _resolve_project_path(data_dir)
            paths.update(
                raw_data_dir=root / "raw",
                processed_data_dir=root / "processed",
                curated_data_dir=root / "curated",
                reference_data_dir=root / "reference",
            )
        if artifacts_dir is not None:
            paths["artifacts_dir"] = _resolve_project_path(artifacts_dir)
        return replace(self, **paths) if paths else self

    def with_qdrant(self, *, url: str | None = None, collection: str | None = None) -> Settings:
        if url is None and collection is None:
            return self
        return replace(
            self,
            qdrant_url=self.qdrant_url if url is None else url,
            qdrant_collection=self.qdrant_collection if collection is None else collection,
        )

    def resolve_chunking(self) -> ChunkOptions:
        return self.chunking if self.chunking is not None else ChunkOptions.from_env()

    def require_embedding(self) -> None:
        if self.embedding_provider not in EMBEDDING_PROVIDERS:
            raise ValueError("Set EMBEDDING_PROVIDER or --embedding-provider to local or qdrant_cloud")
        if not self.embedding_model.strip():
            raise ValueError("Set EMBEDDING_MODEL or pass --embedding-model")

    def cloud_embedding_dimensions(self) -> int:
        value = (self.embedding_dimensions if self.embedding_dimensions is not None
                 else os.getenv("EMBEDDING_DIMENSIONS"))
        try:
            dimensions = int(value) if value is not None else 0
        except ValueError:
            dimensions = 0
        if dimensions < 1:
            raise ValueError("Set EMBEDDING_DIMENSIONS or --embedding-dimensions to the Qdrant Cloud model's vector size")
        return dimensions

    def raw_product_source_dir(self, product_id: str, source: str | None = None) -> Path:
        return self.raw_data_dir / product_id / (source or self.data_source)

    def source_file_reference(self, path: Path) -> str | None:
        resolved = path.resolve()
        for namespace, directory in (("raw", self.raw_data_dir), ("curated", self.curated_data_dir)):
            root = directory.resolve()
            if resolved.is_relative_to(root):
                return (Path(namespace) / resolved.relative_to(root)).as_posix()
        return None

    @property
    def structured_data_dir(self) -> Path:
        return self.processed_data_dir / "structured"

    @property
    def chunks_data_dir(self) -> Path:
        return self.processed_data_dir / "chunks"

    def structured_file(self, product_id: str) -> Path:
        return self.structured_data_dir / product_id / "vulnerabilities.jsonl"

    def chunks_file(self, product_id: str) -> Path:
        return self.chunks_data_dir / product_id / "chunks.jsonl"

    @property
    def processed_manifest(self) -> Path:
        return self.processed_data_dir / MANIFEST_FILENAME

    @property
    def normalized_manifest(self) -> Path:
        return self.processed_data_dir / "normalized-manifest.json"

    @property
    def nvd_catalog_dir(self) -> Path:
        return self.reference_data_dir / "nvd"

    @property
    def all_cve_ids_file(self) -> Path:
        return self.nvd_catalog_dir / "all_cve_ids.txt"

    @property
    def evaluation_dir(self) -> Path:
        return self.artifacts_dir / "evaluation"

    @property
    def evaluation_questions_file(self) -> Path:
        return self.evaluation_dir / "questions.jsonl"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    load_dotenv(PROJECT_ROOT / ".env")
    return Settings()
