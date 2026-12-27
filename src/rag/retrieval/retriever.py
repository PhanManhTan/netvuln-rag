"""Structured-first retrieval with BM25/dense reciprocal-rank fusion."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import replace
from functools import cached_property, lru_cache
from pathlib import Path
from threading import Lock
from typing import TYPE_CHECKING, Any

from qdrant_client import QdrantClient, models

from config.products import get_product_catalog
from config.settings import Settings, get_settings
from data_pipeline.process import iter_snapshot_chunks, processed_snapshot_paths
from data_pipeline.schemas import TextChunk, VulnerabilityRecord
from data_pipeline.vector_store import connect_qdrant
from data_pipeline.versioning import MatchStatus, VersionDecision, VersionMatcher, rule_matches
from rag.retrieval.bm25 import BM25Index
from rag.retrieval.models import ParsedQuery, QueryIntent, SearchBundle, SearchResult
from rag.retrieval.parser import parse_query

if TYPE_CHECKING:
    from sentence_transformers import SentenceTransformer


RRF_RANK_OFFSET = 60
RERANKER_MODEL = "cross-encoder/mmarco-mMiniLMv2-L12-H384-v1"
RERANKER_REVISION = "1427fd652930e4ba29e8149678df786c240d8825"


def ranking_metadata(settings: Settings) -> dict[str, Any]:
    return {
        "rrf_offset": RRF_RANK_OFFSET,
        "reranker": settings.rag_reranker,
        "model": RERANKER_MODEL if settings.rag_reranker == "cross_encoder" else None,
        "revision": RERANKER_REVISION if settings.rag_reranker == "cross_encoder" else None,
    }


@lru_cache(maxsize=2)
def _sentence_transformer(model: str, device: str | None, cache: str | None) -> SentenceTransformer:
    """Load once per process, because each product search creates its own Retriever."""
    from sentence_transformers import SentenceTransformer

    return SentenceTransformer(model, device=device, cache_folder=cache)


@lru_cache(maxsize=2)
def _cross_encoder(device: str | None, cache: Path | None):
    from sentence_transformers import CrossEncoder

    return CrossEncoder(RERANKER_MODEL, revision=RERANKER_REVISION, device=device, cache_folder=cache)


def _rerank_verified(question: str, results: list[SearchResult], settings: Settings) -> list[SearchResult]:
    """Only reorder verified evidence. Never use model output as a CVE or URL."""
    if not results or settings.rag_reranker == "none":
        return results
    ranker = _cross_encoder(settings.embedding_device, settings.embedding_cache_dir)
    scores = ranker.predict([(question, hit.text) for hit in results], show_progress_bar=False)
    scored = [
        replace(hit, payload={**hit.payload, "pre_rerank_position": position, "rerank_score": float(score)})
        for position, (hit, score) in enumerate(zip(results, scores, strict=True), 1)
    ]
    return sorted(scored, key=lambda hit: hit.payload["rerank_score"], reverse=True)


def format_evidence_context(
    results: list[SearchResult],
    version_matches: list[VersionDecision] | None = None,
    *,
    max_chars: int | None = None,
) -> tuple[str, list[dict[str, str]]]:
    matches = {match.vulnerability_id: match for match in version_matches or []}
    blocks: list[str] = []
    citations: list[dict[str, str]] = []
    separator = "\n\n---\n\n"
    context_chars = 0
    for result in results:
        label = f"S{len(blocks) + 1}"
        decision = matches.get(result.vulnerability_id)
        decision_text = f"\nVersion decision: {decision.status.value}. {decision.reason}" if decision else ""
        block = (
            f"[{label}] {result.vulnerability_id}\nSource: {result.source_url}{decision_text}\n{result.text}"
        )
        if max_chars is not None and len(block) > max_chars:
            continue
        context_chars += len(block) + (len(separator) if blocks else 0)
        if max_chars is not None and context_chars > max_chars:
            break
        blocks.append(block)
        citations.append(
            {"source_id": label, "vulnerability_id": result.vulnerability_id, "url": result.source_url}
        )
    return separator.join(blocks), citations


def selected_cvss(record: VulnerabilityRecord, version: str | None) -> dict | None:
    if version is not None:
        legacy = record.cvss if (record.cvss or {}).get("version") == version else None
        return record.cvss_by_version.get(version) or legacy
    return next(
        (record.cvss_by_version[v] for v in ("4.0", "3.1", "3.0") if v in record.cvss_by_version), record.cvss
    )


def _in_query_scope(record: VulnerabilityRecord, query: ParsedQuery) -> bool:
    if query.published_year and (record.published or "")[:4] != query.published_year:
        return False
    cvss = selected_cvss(record, query.cvss_version)
    if query.cvss_version and not cvss:
        return False
    return not query.severity or str((cvss or {}).get("severity", "")).casefold() == query.severity


class Retriever:
    """Use validated records for conclusions and chunks only as supporting evidence."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        snapshot_paths: dict[str, list[Path]] | None = None,
        client: QdrantClient | None = None,
        embedding_model: SentenceTransformer | None = None,
        rank_structured: bool = True,
    ) -> None:
        self.settings = settings or get_settings()
        self.catalog = get_product_catalog(self.settings.product_config_file)
        self.version_matcher = VersionMatcher()
        self.rank_structured = rank_structured
        self._client = client
        self._embedding_model = embedding_model
        self._records: dict[tuple[str, str], VulnerabilityRecord] | None = None
        self._chunks: list[TextChunk] | None = None
        self._bm25: BM25Index | None = None
        self._snapshot_paths = snapshot_paths
        self._snapshot_lock = Lock()

    @property
    def client(self) -> QdrantClient:
        if self._client is None:
            self._client = connect_qdrant(self.settings)
        return self._client

    @property
    def embedding_model(self) -> SentenceTransformer:
        if self._embedding_model is None:
            self.settings.require_embedding()
            cache_folder = self.settings.embedding_cache_dir
            self._embedding_model = _sentence_transformer(
                self.settings.embedding_model,
                self.settings.embedding_device,
                str(cache_folder) if cache_folder else None,
            )
        return self._embedding_model

    @property
    def _artifact_paths(self) -> dict[str, list[Path]]:
        with self._snapshot_lock:
            if self._snapshot_paths is None:
                self._snapshot_paths = processed_snapshot_paths(self.settings)
            return self._snapshot_paths

    @property
    def records(self) -> dict[tuple[str, str], VulnerabilityRecord]:
        if self._records is None:
            records = {}
            for path in self._artifact_paths["structured"]:
                with path.open("r", encoding="utf-8") as file:
                    for line in file:
                        if line.strip():
                            record = VulnerabilityRecord.model_validate_json(line)
                            records[(record.product_id, record.vulnerability_id)] = record
            self._records = records
        return self._records

    @property
    def chunks(self) -> list[TextChunk]:
        if self._chunks is None:
            self._chunks = list(iter_snapshot_chunks(self._artifact_paths["chunks"]))
        return self._chunks

    @cached_property
    def _chunks_by_id(self) -> dict[str, TextChunk]:
        return {chunk.chunk_id: chunk for chunk in self.chunks}

    @cached_property
    def _chunks_by_record(self) -> dict[tuple[str, str], list[TextChunk]]:
        chunks = defaultdict(list)
        for chunk in self.chunks:
            chunks[chunk.product_id, chunk.vulnerability_id].append(chunk)
        return dict(chunks)

    @property
    def bm25(self) -> BM25Index:
        if self._bm25 is None:
            self._bm25 = BM25Index([chunk.text for chunk in self.chunks])
        return self._bm25

    def parse(self, question: str, *, use_default_product: bool = True) -> ParsedQuery:
        return parse_query(
            question,
            default_product=self.settings.default_product_id if use_default_product else None,
            catalog=self.catalog,
        )

    def search(self, question: str, top_k: int | None = None) -> SearchBundle:
        return self.search_parsed(self.parse(question), top_k)

    def search_parsed(
        self, query: ParsedQuery, top_k: int | None = None, *, scope_to_product: bool = False
    ) -> SearchBundle:
        limit = top_k if top_k is not None else self.settings.top_k
        if limit < 1:
            raise ValueError("top_k phải lớn hơn 0")
        if query.multiple_targets or query.needs_filter_clarification:
            return SearchBundle(query, [], [])
        if scope_to_product and query.product_id and self._snapshot_paths is None:
            paths = processed_snapshot_paths(self.settings, product_id=query.product_id)
            return Retriever(
                self.settings,
                snapshot_paths=paths,
                client=self._client,
                embedding_model=self._embedding_model,
                rank_structured=self.rank_structured,
            ).search_parsed(query, top_k)
        mode = self.settings.rag_retrieval_mode
        if mode == "vector_only":
            results = self._dense_search(query.original, limit, query.product_id, per_cve=True)
            return SearchBundle(query, results, [])
        if query.intent == QueryIntent.VERSION_INVENTORY and mode in {"hybrid_cpe", "hybrid_structured"}:
            return self._version_inventory(query, limit, structured=mode == "hybrid_structured")

        decisions = self._structured_decisions(query)
        if query.intent in {QueryIntent.VULNERABILITY_CHECK, QueryIntent.VERSION_INVENTORY}:
            results = self._evidence_for_decisions(query, decisions)
            # Keep the evidence for every version decision.
            pending = self._conditional_candidates(query, decisions)
            return SearchBundle(query, self._deduplicate(results), decisions, pending)
        if query.intent == QueryIntent.VULNERABILITY_DETAIL:
            results = self._deduplicate(self._local_exact(query.vulnerability_id, query.product_id))[:limit]
        else:
            # Deduplication orders by fused score, so rerank the top-K afterwards.
            results = self._deduplicate(self._hybrid_search(query.original, limit, query.product_id))[:limit]
            results = _rerank_verified(query.original, results, self.settings)
        return SearchBundle(query, results, decisions)

    def _version_inventory(self, query: ParsedQuery, limit: int, *, structured: bool) -> SearchBundle:
        """Keep confirmed matches separate from missing or conditional CPE evidence."""
        priorities = self._inventory_priorities(query, limit) if structured and self.rank_structured else {}
        evaluated = self._structured_decisions(query)
        decisions = [decision for decision in evaluated if decision.status == MatchStatus.AFFECTED]
        if priorities:
            # Stable sorting preserves every unranked match after the RRF shortlist.
            decisions.sort(key=lambda item: priorities.get(item.vulnerability_id, len(priorities)))

        unverified = self._conditional_candidates(query, evaluated) + self._unverified_candidates(query, limit)
        if structured:
            results = self._confirmed_inventory(query, decisions)
            if self.rank_structured:
                results = _rerank_verified(query.original, results, self.settings)
                order = {hit.vulnerability_id: i for i, hit in enumerate(results)}
                decisions.sort(key=lambda item: order.get(item.vulnerability_id, len(order)))
        else:
            results = self._ranked_version_evidence(query, decisions, limit)
        return SearchBundle(query, results, decisions, unverified)

    def _inventory_priorities(self, query: ParsedQuery, limit: int) -> dict[str, int]:
        """RRF controls presentation order. Version rules determine which CVEs qualify."""
        candidates = {
            cve
            for (product, cve), record in self.records.items()
            if product == query.product_id and _in_query_scope(record, query)
        }
        if not candidates:
            return {}
        ranked = self._hybrid_search(query.original, limit, query.product_id, allowed_cves=candidates)
        return {item.vulnerability_id: rank for rank, item in enumerate(ranked)}

    def _conditional_candidates(
        self, query: ParsedQuery, decisions: list[VersionDecision],
    ) -> list[SearchResult]:
        """A release can match a CPE range without satisfying its other requirements."""
        if query.product_id != "routeros" or not query.version:
            return []
        pending = []
        for decision in decisions:
            if decision.status != MatchStatus.UNKNOWN:
                continue
            record = self.records[(query.product_id, decision.vulnerability_id)]
            alternatives = set()
            for clause in record.conditional_cpes:
                if not rule_matches(clause.scope, query.version):
                    continue
                if query.software_edition and clause.software_edition not in (None, query.software_edition):
                    continue
                checks = []
                if clause.software_edition and not query.software_edition:
                    checks.append(f"software_edition={clause.software_edition}")
                if clause.update:
                    checks.append(f"update={clause.update}")
                if clause.requires_environment:
                    checks.append("environment=AND")
                checks.extend(clause.date_bounds)
                if checks:
                    alternatives.add(" & ".join(checks))
            source = next((s for s in record.sources if s.authority == "nvd" and s.url), None)
            if alternatives and source:
                pending.append(SearchResult(
                    point_id=record.record_id, score=0.0, vulnerability_id=record.vulnerability_id,
                    section="applicability", text=record.description, source_url=source.url,
                    payload={"conditions": sorted(alternatives)},
                ))
        return pending

    def _unverified_candidates(self, query: ParsedQuery, limit: int) -> list[SearchResult]:
        candidates = self._records_without_cpe(query)
        if not candidates:
            return []
        return self._dense_search(
            query.original, limit, query.product_id, allowed_cves=candidates, per_cve=True
        )

    def _ranked_version_evidence(
        self,
        query: ParsedQuery,
        decisions: list[VersionDecision],
        limit: int,
    ) -> list[SearchResult]:
        """Keep hybrid scores while preferring the evidence that supports each version decision."""
        if not decisions:
            return []
        confirmed = {decision.vulnerability_id for decision in decisions}
        ranked = self._hybrid_search(query.original, limit, query.product_id, allowed_cves=confirmed)
        evidence_by_cve = {}
        for result in self._evidence_for_decisions(query, decisions):
            evidence_by_cve.setdefault(result.vulnerability_id, result)
        return [replace(evidence_by_cve.get(hit.vulnerability_id, hit), score=hit.score) for hit in ranked]

    def _records_without_cpe(self, query: ParsedQuery) -> set[str]:
        numeric_version = (query.version or "").lower().removeprefix("v")
        can_scope_candidates = all(part.isascii() and part.isdecimal() for part in numeric_version.split("."))
        candidates = set()
        for record in self.records.values():
            if record.product_id != query.product_id or record.nvd_configurations_present is not False:
                continue
            if not _in_query_scope(record, query):
                continue
            ranges = record.nvd_candidate_ranges
            if (
                can_scope_candidates
                and ranges
                and not any(rule_matches(rule, numeric_version) for rule in ranges)
            ):
                continue
            candidates.add(record.vulnerability_id)
        return candidates

    def _confirmed_inventory(
        self, query: ParsedQuery, decisions: list[VersionDecision]
    ) -> list[SearchResult]:
        results = []
        for decision in decisions:
            cve = decision.vulnerability_id
            record = self.records[(query.product_id, cve)]
            sources = [
                source for source in record.sources if source.source_id in decision.source_ids and source.url
            ]
            if not sources:
                continue
            source = next((source for source in sources if source.authority == "vendor"), sources[0])
            cvss = selected_cvss(record, query.cvss_version) or {}
            results.append(
                SearchResult(
                    point_id=record.record_id,
                    score=1.0,
                    vulnerability_id=cve,
                    section="applicability",
                    text=record.description or "",
                    source_url=source.url,
                    payload={"published": record.published, "severity": cvss.get("severity")},
                )
            )
        return results

    def _structured_decisions(self, query: ParsedQuery) -> list[VersionDecision]:
        if not query.version or not query.product_id:
            return []
        candidates = [
            record
            for (product_id, cve), record in self.records.items()
            if product_id == query.product_id
            and (not query.vulnerability_id or cve == query.vulnerability_id)
            and _in_query_scope(record, query)
        ]
        return [
            self.version_matcher.evaluate_record(record, query.version, software_edition=query.software_edition)
            for record in sorted(candidates, key=lambda item: item.vulnerability_id)
        ]

    def _evidence_for_decisions(
        self, query: ParsedQuery, decisions: list[VersionDecision]
    ) -> list[SearchResult]:
        selected: list[SearchResult] = []
        for decision in decisions:
            if decision.status == MatchStatus.UNKNOWN:
                continue
            if query.intent == QueryIntent.VERSION_INVENTORY and decision.status != MatchStatus.AFFECTED:
                continue
            candidate_chunks = self._chunks_by_record.get((query.product_id, decision.vulnerability_id), [])
            if decision.source_ids:
                candidate_chunks = [
                    chunk for chunk in candidate_chunks if chunk.source_id in decision.source_ids
                ]
            if query.version:
                candidate_chunks = [
                    chunk
                    for chunk in candidate_chunks
                    if chunk.version_rule is None or rule_matches(chunk.version_rule, query.version)
                ]
            applicability = [chunk for chunk in candidate_chunks if chunk.version_rule is not None]
            if applicability and query.intent == QueryIntent.VERSION_INVENTORY:
                candidate_chunks = applicability
            selected.extend(self._chunk_result(chunk, 1.0) for chunk in candidate_chunks)
        return selected

    def _local_exact(self, vulnerability_id: str | None, product_id: str | None) -> list[SearchResult]:
        return [
            self._chunk_result(chunk, 1.0)
            for chunk in self.chunks
            if (not vulnerability_id or chunk.vulnerability_id == vulnerability_id)
            and (not product_id or chunk.product_id == product_id)
        ]

    def search_bm25(self, question: str, top_k: int) -> list[SearchResult]:
        query = self.parse(question)
        return self._bm25_search(question, top_k, query.product_id)

    def _bm25_search(
        self, question: str, top_k: int, product_id: str | None, *, allowed_cves: set[str] | None = None
    ) -> list[SearchResult]:
        scored = [
            (score, chunk)
            for score, chunk in zip(self.bm25.scores(question), self.chunks, strict=True)
            if score > 0
            and (not product_id or chunk.product_id == product_id)
            and (allowed_cves is None or chunk.vulnerability_id in allowed_cves)
        ]
        scored.sort(key=lambda item: item[0], reverse=True)
        if allowed_cves is None:
            return [self._chunk_result(chunk, score) for score, chunk in scored[:top_k]]
        by_cve = {}
        for score, chunk in scored:
            by_cve.setdefault(chunk.vulnerability_id, (score, chunk))
        return [self._chunk_result(chunk, score) for score, chunk in list(by_cve.values())[:top_k]]

    def _dense_search(
        self,
        question: str,
        top_k: int,
        product_id: str | None,
        *,
        allowed_cves: set[str] | None = None,
        per_cve: bool = False,
    ) -> list[SearchResult]:
        self.settings.require_embedding()
        query_text = self.settings.embedding_query_prefix + question
        if self.settings.embedding_provider == "qdrant_cloud":
            vector = models.Document(
                text=query_text,
                model=self.settings.embedding_model,
            )
        else:
            vector = self.embedding_model.encode(query_text, normalize_embeddings=True).tolist()
        options = {
            "collection_name": self.settings.qdrant_collection,
            "query": vector,
            "query_filter": self._make_filter(product_id=product_id, allowed_cves=allowed_cves),
            "limit": top_k,
            "score_threshold": self.settings.min_score or None,
            "with_payload": ["chunk_id", "embedding_model", "vulnerability_id"],
        }
        if per_cve:
            groups = self.client.query_points_groups(
                group_by="vulnerability_id", group_size=1, **options
            ).groups
            points = [group.hits[0] for group in groups]
        else:
            points = self.client.query_points(**options).points
        results = []
        for point in points:
            payload = point.payload or {}
            embedding_model = payload.get("embedding_model")
            if embedding_model and embedding_model != self.settings.embedding_model:
                continue
            chunk = self._chunks_by_id.get(str(payload.get("chunk_id") or point.id))
            if chunk is not None and (not product_id or chunk.product_id == product_id):
                results.append(self._chunk_result(chunk, point.score))
        return results

    def _hybrid_search(
        self, question: str, top_k: int, product_id: str | None, *, allowed_cves: set[str] | None = None
    ) -> list[SearchResult]:
        pool_size = max(top_k * 3, 10)
        if allowed_cves is None:
            bm25 = self._bm25_search(question, pool_size, product_id)
            dense = self._dense_search(question, pool_size, product_id)
        else:
            bm25 = self._bm25_search(question, pool_size, product_id, allowed_cves=allowed_cves)
            dense = self._dense_search(
                question, pool_size, product_id, allowed_cves=allowed_cves, per_cve=True
            )
        scores: defaultdict[str, float] = defaultdict(float)
        values: dict[str, SearchResult] = {}
        for ranked in (bm25, dense):
            for rank, result in enumerate(ranked, 1):
                key = result.point_id if allowed_cves is None else result.vulnerability_id
                scores[key] += 1 / (RRF_RANK_OFFSET + rank)
                values[key] = result
        return [
            replace(values[key], score=score)
            for key, score in sorted(scores.items(), key=lambda item: item[1], reverse=True)[:top_k]
        ]

    def format_context(
        self, bundle: SearchBundle, *, max_chars: int | None = None
    ) -> tuple[str, list[dict[str, str]]]:
        return format_evidence_context(bundle.results, bundle.version_matches, max_chars=max_chars)

    def health(self) -> dict[str, Any]:
        if not self.records or not self.chunks:
            raise ValueError("Processed snapshot is empty")
        collection = self.client.get_collection(self.settings.qdrant_collection)
        return {
            "vector_store": "ok",
            "collection": self.settings.qdrant_collection,
            "points_count": collection.points_count,
            "structured_records": len(self.records),
            "local_chunks": len(self.chunks),
        }

    @staticmethod
    def _deduplicate(results: list[SearchResult]) -> list[SearchResult]:
        unique: dict[str, SearchResult] = {}
        for result in results:
            previous = unique.get(result.point_id)
            if previous is None or result.score > previous.score:
                unique[result.point_id] = result
        return sorted(unique.values(), key=lambda item: item.score, reverse=True)

    @staticmethod
    def _make_filter(
        vulnerability_id: str | None = None,
        product_id: str | None = None,
        *,
        allowed_cves: set[str] | None = None,
    ) -> models.Filter | None:
        conditions: list[models.FieldCondition] = []
        if vulnerability_id:
            conditions.append(
                models.FieldCondition(
                    key="vulnerability_id", match=models.MatchValue(value=vulnerability_id.upper())
                )
            )
        if product_id:
            conditions.append(
                models.FieldCondition(key="product_id", match=models.MatchValue(value=product_id))
            )
        if allowed_cves is not None:
            conditions.append(
                models.FieldCondition(key="vulnerability_id", match=models.MatchAny(any=sorted(allowed_cves)))
            )
        return models.Filter(must=conditions) if conditions else None

    @staticmethod
    def _chunk_result(chunk: TextChunk, score: float) -> SearchResult:
        payload = chunk.model_dump(mode="json")
        return SearchResult(
            chunk.chunk_id,
            score,
            chunk.vulnerability_id,
            chunk.section,
            chunk.text,
            chunk.source_url,
            payload,
        )
