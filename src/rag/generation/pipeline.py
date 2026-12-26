"""Route a question, retrieve evidence and return a grounded response."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, replace
from datetime import datetime
from pathlib import Path
from typing import Any

from requests import RequestException

from collector.models import CollectorInventory
from config.products import get_product_catalog
from config.settings import Settings, get_settings
from rag.generation.answers import (
    STRUCTURED_ANSWER_INSTRUCTION,
    VERSION_LIST_ANSWER_INSTRUCTION,
    VERSION_LIST_SELECTION_INSTRUCTION,
    ground_answer,
    parse_answer,
    parse_version_list_selection,
)
from rag.generation.client import LLMClient
from rag.generation.scope import ScopeRouter, resolve_scope
from rag.generation.structured_version_answer import (
    build_structured_version_answer,
    unverified_candidate_citations,
)
from rag.identifiers import find_cve_ids
from rag.inventory import (
    DeviceObservation,
    InventoryUnavailable,
    ObservedService,
    observe_devices,
    is_device_question,
    read_inventory,
    select_service,
)
from rag.retrieval.models import ParsedQuery, QueryIntent, SearchBundle
from rag.retrieval.parser import parse_query
from rag.retrieval.retriever import Retriever

PROMPTS_PATH = Path(__file__).with_name("prompts.json")
INVENTORY_PROBLEMS = {
    "not_configured": "Connect a collector to check the version running on the device.",
    "unavailable": "The collector inventory is unavailable.",
    "unknown_device": "The device could not be identified in the inventory. Please provide its name.",
    "ambiguous": "Multiple devices or components match. Please specify the device or software to check.",
    "incomplete": "The inventory is incomplete or stale, or the running service could not be confirmed.",
}
INVENTORY_PROBLEMS_VI = {
    "not_configured": "Cần kết nối Collector để kiểm tra phiên bản đang chạy trên thiết bị.",
    "unavailable": "Hiện chưa thể đọc dữ liệu từ Collector.",
    "unknown_device": "Không xác định được thiết bị trong danh sách. Vui lòng cung cấp tên thiết bị.",
    "ambiguous": "Có nhiều thiết bị hoặc thành phần phù hợp. Vui lòng chỉ rõ một đối tượng.",
    "incomplete": "Dữ liệu chưa đầy đủ, đã cũ hoặc chưa xác nhận được phiên bản dịch vụ đang chạy.",
}
FILTER_QUESTIONS = {
    "en": {
        "published_year": "Which publication year should I use? Please give one four-digit year.",
        "severity": "Which severity should I use: Critical, High, Medium, or Low?",
        "cvss_version": "Which CVSS version should I use: 4.0, 3.1, or 3.0?",
    },
    "vi": {
        "published_year": "Bạn muốn lọc theo năm công bố nào? Vui lòng cho biết một năm gồm bốn chữ số.",
        "severity": "Bạn muốn lọc theo mức độ nào? Chọn một mức trong Critical, High, Medium và Low.",
        "cvss_version": "Bạn muốn dùng phiên bản CVSS nào trong các bản 4.0, 3.1 và 3.0?",
    },
}
SCOPE_CLARIFICATIONS = {
    "unclear_intent": "Please specify the CVE, software and version, or device you want to check.",
    "unknown_target": "Please specify a device from the inventory.",
    "ambiguous_target": "Please specify one device or one software release.",
    "multiple_targets": "Please ask about one product and version at a time.",
    "unsupported_filter": "Please specify a supported filter, such as one publication year or severity.",
}


SCOPE_CLARIFICATIONS_VI = {
    "unclear_intent": "Vui lòng chỉ rõ mã CVE, phần mềm kèm phiên bản hoặc thiết bị cần kiểm tra.",
    "unknown_target": "Vui lòng chỉ rõ một thiết bị có trong danh sách.",
    "ambiguous_target": "Vui lòng chọn một thiết bị hoặc một phiên bản phần mềm.",
    "multiple_targets": "Vui lòng hỏi từng sản phẩm và phiên bản một.",
    "unsupported_filter": "Vui lòng chọn một năm công bố hoặc một mức độ nghiêm trọng.",
}


def load_prompts(path: Path = PROMPTS_PATH) -> dict[str, str]:
    with path.open("r", encoding="utf-8") as file:
        prompts = json.load(file)
    required = {"rag_system_prompt", "rag_user_template", "baseline_system_prompt"}
    missing = required - prompts.keys()
    if missing:
        raise ValueError(f"Prompt file is missing keys: {sorted(missing)}")
    return {key: str(value) for key, value in prompts.items()}


class RAG:
    """Combine a retriever and a text-generation client."""

    def __init__(
        self,
        settings: Settings | None = None,
        retriever: Retriever | None = None,
        llm: LLMClient | None = None,
        prompts: dict[str, str] | None = None,
        *,
        summarize_structured: bool = True,
        compact_version_list: bool = False,
        frozen_inventory: CollectorInventory | None = None,
        inventory_reference_time: datetime | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.retriever = retriever or Retriever(self.settings)
        self.llm = llm or LLMClient(self.settings)
        self.scope_router = None
        if self.settings.rag_scope_model:
            router_client = (
                self.llm if self.settings.rag_scope_model == "shared" else LLMClient(self.settings)
            )
            # A streaming answer callback must never receive the router's internal JSON.
            if isinstance(router_client, LLMClient) and router_client.on_chunk is not None:
                router_client = LLMClient(self.settings)
            self.scope_router = ScopeRouter(router_client, self.settings.rag_scope_model)
        self.prompts = prompts or load_prompts(self.settings.rag_prompts_file or PROMPTS_PATH)
        self.summarize_structured = summarize_structured
        self.compact_version_list = compact_version_list
        self.frozen_inventory = frozen_inventory
        self.inventory_reference_time = inventory_reference_time

    def search(self, query: str, top_k: int | None = None) -> dict[str, Any]:
        return self.retriever.search(query, top_k).to_dict()

    def ask(
        self,
        question: str,
        provider: str | None = None,
        top_k: int | None = None,
        *,
        max_context_chars: int | None = None,
        device_id: str | None = None,
    ) -> dict[str, Any]:
        """Classify once, then dispatch to a device lookup or a public advisory search."""
        query = parse_query(question, catalog=get_product_catalog(self.settings.product_config_file))
        inventory, inventory_problem = self._inventory_for_query(query, device_id)

        action = None
        if self.scope_router is not None:
            try:
                action = self.scope_router.decide(question, inventory, device_id, provider=provider)
            except (RequestException, RuntimeError):
                return self._scope_response(
                    "error", "router_unavailable",
                    "Không thể phân loại câu hỏi. Vui lòng thử lại." if query.language == "vi"
                    else "The scope router is unavailable. Please try again."
                )
            except ValueError:
                return self._scope_clarification("unclear_intent", query.language)

        scope = resolve_scope(query, action, inventory, device_id)
        if scope.action == "clarify":
            return self._scope_clarification(scope.reason, query.language)
        if scope.action == "out_of_scope":
            message = (
                "Hãy hỏi về CVE đã công bố, kèm tên phần mềm và phiên bản cụ thể, tên thiết bị hoặc một mã CVE."
                if query.language == "vi"
                else "Ask about published vulnerabilities using a software name and version, a device, or one CVE ID."
            )
            return self._scope_response("out_of_scope", scope.reason, message)
        if scope.action in {"device", "fleet"} and inventory is None:
            return self._inventory_problem(inventory_problem, language=query.language)
        if scope.action == "fleet":
            return self._ask_fleet(question, top_k, inventory=inventory, scope=scope)
        if scope.action == "device":
            return self._ask_device(
                question,
                provider,
                top_k,
                max_context_chars=max_context_chars,
                device_id=scope.device_id,
                inventory=inventory,
                products=scope.products,
            )

        bundle = self.retriever.search(question, top_k)
        return self.answer_search(bundle, provider, max_context_chars=max_context_chars)

    def _inventory_for_query(
        self,
        query: ParsedQuery,
        device_id: str | None,
    ) -> tuple[CollectorInventory | None, str]:
        """Prefer the frozen evaluation snapshot and avoid unnecessary Collector requests."""
        if self.frozen_inventory is not None:
            return self.frozen_inventory, "ready"
        needs_inventory = (
            self.scope_router is not None
            or device_id
            or is_device_question(query.original)
            or not query.version
        )
        configured = self.settings.collector_url or self.settings.collector_snapshot_file
        if not needs_inventory or not configured:
            return None, "not_configured"
        try:
            return read_inventory(self.settings), "ready"
        except InventoryUnavailable:
            return None, "unavailable"

    @staticmethod
    def _scope_response(status: str, reason: str, answer: str) -> dict[str, Any]:
        return {
            "status": status,
            "routing_reason": reason,
            "answer": answer,
            "verdict": "insufficient_evidence",
            "asserted_cves": [],
            "affected_cves": [],
            "citations": [],
        }

    def _scope_clarification(self, reason: str, language: str = "en") -> dict[str, Any]:
        prompts = SCOPE_CLARIFICATIONS_VI if language == "vi" else SCOPE_CLARIFICATIONS
        return self._scope_response("clarification_needed", reason, prompts[reason])

    def _ask_device(
        self,
        question: str,
        provider: str | None,
        top_k: int | None,
        *,
        max_context_chars: int | None,
        device_id: str | None,
        inventory: CollectorInventory,
        products: frozenset[str] | None = None,
    ) -> dict[str, Any]:
        query = self.retriever.parse(question, use_default_product=False)
        selection = select_service(
            inventory,
            question,
            query.product_id,
            device_id.upper() if device_id else None,
            self.settings.collector_max_age_seconds,
            reference_time=self.inventory_reference_time,
            products=products,
        )
        service = selection.service
        if service is None:
            return self._inventory_problem(selection.status, selection.device_ids, query.language)
        if service.product_id not in {p.product_id for p in self.retriever.catalog.products}:
            return {
                **self._scope_response(
                    "out_of_scope", "unsupported_product",
                    "Phần mềm này nằm ngoài danh mục hỗ trợ." if query.language == "vi"
                    else "This software is outside the product catalog."
                ),
                "inventory_status": "ready",
                "device": asdict(service),
            }
        scoped = replace(
            query,
            product_id=service.product_id,
            version=service.version,
            software_edition=None,  # A user-supplied channel cannot replace a Collector observation.
            intent=QueryIntent.VULNERABILITY_CHECK
            if query.vulnerability_id
            else QueryIntent.VERSION_INVENTORY,
        )
        bundle = self.retriever.search_parsed(scoped, top_k, scope_to_product=True)
        return self.answer_search(bundle, provider, max_context_chars=max_context_chars, service=service)

    def _ask_fleet(
        self, question: str, top_k: int | None, *, inventory: CollectorInventory, scope: Any,
    ) -> dict[str, Any]:
        """Check every requested device. The list is built from version rules without a model summary."""
        query = self.retriever.parse(question, use_default_product=False)
        vietnamese = query.language == "vi"
        if query.unresolved_filters:
            questions = FILTER_QUESTIONS[query.language]
            return {
                **self._scope_response(
                    "clarification_needed", "unsupported_filter",
                    " ".join(questions[name] for name in query.unresolved_filters),
                ),
                "clarification_fields": list(query.unresolved_filters),
            }
        observations = observe_devices(
            inventory, self.settings.collector_max_age_seconds, products=scope.products,
            device_ids=scope.device_ids, reference_time=self.inventory_reference_time,
        )
        if not observations:
            return self._inventory_problem("unknown_device", scope.device_ids or (), query.language)
        catalog = {p.product_id for p in self.retriever.catalog.products}
        devices, citations, unverified, sections = [], {}, {}, []
        for observation in observations:
            entry, text = self._fleet_entry(observation, query, top_k, catalog, citations, unverified)
            devices.append(entry)
            sections.append(text)
        answered = [entry for entry in devices if entry["status"] == "answered"]
        heading = (
            f"Đã kiểm tra {len(devices)} dịch vụ trên các thiết bị trong inventory. "
            "Kết quả dựa trên phiên bản đang chạy và quy tắc phiên bản của NVD; cần kiểm tra thêm cấu hình và bản vá."
            if vietnamese else
            f"Checked {len(devices)} services on the devices in the inventory. Matches use the running version "
            "and NVD version rules; device configuration and package patches still require verification."
        )
        identifiers = list(citations)
        return {
            "status": "answered" if answered else "insufficient_evidence",
            "routing_reason": scope.reason,
            "answer": heading + "\n\n" + "\n\n".join(sections),
            "verdict": "affected" if identifiers else "insufficient_evidence",
            "asserted_cves": identifiers,
            "affected_cves": identifiers,
            "citations": list(citations.values()),
            "unverified_cve_candidates": list(unverified.values()),
            "devices": devices,
            "answer_format": "structured_fleet",
            "inventory_status": "ready",
            "parsed_query": asdict(query),
        }

    def _fleet_entry(
        self, observation: DeviceObservation, query: ParsedQuery, top_k: int | None, catalog: set[str],
        citations: dict[str, dict[str, str]], unverified: dict[str, dict[str, Any]],
    ) -> tuple[dict[str, Any], str]:
        vietnamese = query.language == "vi"
        service = observation.service
        entry: dict[str, Any] = {"device_id": observation.device_id, "product_id": observation.product_id,
                                 "affected_cves": [], "source_ids": []}
        label = f"{observation.device_id} · {observation.product_id or '?'}"
        if service is None:
            entry["status"] = "incomplete" if observation.status == "incomplete" else "no_service"
            return entry, f"{label}: " + (
                "chưa xác nhận được phiên bản đang chạy (dữ liệu thiếu, đã cũ hoặc dịch vụ đã dừng)."
                if vietnamese else "the running version could not be confirmed (missing, stale or stopped)."
            )
        entry.update(component=service.component, version=service.version, collected_at=service.collected_at)
        label = f"{observation.device_id} · {service.product_id} {service.version}"
        if service.product_id not in catalog:
            entry["status"] = "unsupported_product"
            return entry, f"{label}: " + (
                "phần mềm này chưa có trong cơ sở tri thức, nên chưa kiểm tra được."
                if vietnamese else "this software is outside the knowledge base, so it was not checked."
            )
        scoped = replace(
            query, product_id=service.product_id, version=service.version, software_edition=None,
            multiple_targets=False, unresolved_filters=(), intent=QueryIntent.VERSION_INVENTORY,
        )
        bundle = self.retriever.search_parsed(scoped, top_k, scope_to_product=True)
        _, response = build_structured_version_answer(bundle, self.settings.context_max_chars)
        lines = []
        for item in response["citations"]:
            cve = item["vulnerability_id"]
            if cve in entry["affected_cves"]:
                continue
            if cve not in citations:
                citations[cve] = {**item, "source_id": f"S{len(citations) + 1}"}
            source_id = citations[cve]["source_id"]
            entry["affected_cves"].append(cve)
            entry["source_ids"].append(source_id)
            lines.append(f"[{source_id}] {cve} | {item['url']}")
        for item in response.get("unverified_cve_candidates", []):
            unverified.setdefault(item["vulnerability_id"], item)
        entry["unverified_cve_candidates"] = [item["vulnerability_id"] for item in
                                              response.get("unverified_cve_candidates", [])]
        entry["status"] = response["status"]
        if not lines:
            # No confirmed match is not evidence that the device is safe.
            return entry, f"{label}: " + (
                "chưa đủ bằng chứng CPE để xác định CVE ảnh hưởng; điều này không có nghĩa thiết bị an toàn."
                if vietnamese else
                "the indexed CPE evidence is insufficient to identify applicable CVEs; this does not mean it is safe."
            )
        count = f"{len(lines)} CVE" if vietnamese else f"{len(lines)} CVEs"
        return entry, f"{label}: {count}\n" + "\n".join(lines)

    @staticmethod
    def _inventory_problem(status: str, device_ids: tuple[str, ...] = (), language: str = "en") -> dict[str, Any]:
        return {
            "status": "insufficient_evidence",
            "verdict": "insufficient_evidence",
            "answer": (INVENTORY_PROBLEMS_VI if language == "vi" else INVENTORY_PROBLEMS)[status],
            "asserted_cves": [],
            "affected_cves": [],
            "citations": [],
            "inventory_status": status,
            "candidate_device_ids": list(device_ids),
        }

    def answer_search(
        self,
        bundle: SearchBundle,
        provider: str | None = None,
        *,
        max_context_chars: int | None = None,
        service: ObservedService | None = None,
    ) -> dict[str, Any]:
        query = bundle.query
        if query.multiple_targets:
            return self._scope_clarification("multiple_targets", query.language)
        if query.needs_filter_clarification:
            questions = FILTER_QUESTIONS[query.language]
            return self._with_retrieval_trace(
                bundle,
                {
                    "status": "clarification_needed",
                    "verdict": "insufficient_evidence",
                    "answer": " ".join(questions[name] for name in query.unresolved_filters),
                    "clarification_fields": list(query.unresolved_filters),
                    "asserted_cves": [],
                    "affected_cves": [],
                    "citations": [],
                    "prompt_cves": [],
                    "answer_format": "deterministic",
                },
            )

        budget = self.settings.context_max_chars if max_context_chars is None else max_context_chars
        mode = self.settings.rag_retrieval_mode
        version_inventory = query.intent == QueryIntent.VERSION_INVENTORY
        if query.intent == QueryIntent.VULNERABILITY_CHECK and bundle.unverified_candidates and not bundle.results:
            _, response = build_structured_version_answer(bundle, budget)
        elif version_inventory and mode == "hybrid_structured":
            context, response = build_structured_version_answer(bundle, budget)
            if context and self.summarize_structured:
                self._summarize_inventory(query.original, context, response, provider, query.language)
        else:
            response = self._answer_retrieved(bundle, provider, budget, service)
            if version_inventory and mode == "hybrid_cpe":
                response["unverified_cve_candidates"] = unverified_candidate_citations(bundle)
        if service is not None:
            response.update(inventory_status="ready", device=asdict(service))
        return self._with_retrieval_trace(bundle, response)

    def _answer_retrieved(
        self,
        bundle: SearchBundle,
        provider: str | None,
        budget: int,
        service: ObservedService | None,
    ) -> dict[str, Any]:
        inventory_context = ""
        if service is not None:
            inventory_context = (
                f"Collector inventory: {service.device_id} is running {service.component} from "
                f"{service.product_id} version {service.version}. Use this observed version for the device. "
                "Base upgrade advice on the advisory excerpts. If applicability or a fixed version is unclear, say what is missing. "
                "Missing advisories do not establish that the device is safe.\n\n"
            )
        context, sources = self.retriever.format_context(
            bundle, max_chars=max(0, budget - len(inventory_context))
        )
        response = self.answer_with_evidence(
            bundle.query.original,
            inventory_context + context,
            sources,
            provider,
            version_inventory=bundle.query.intent == QueryIntent.VERSION_INVENTORY,
        )
        if service is not None and (not sources or response["status"] == "error"):
            response.update(
                status="insufficient_evidence",
                verdict="insufficient_evidence",
                asserted_cves=[],
                affected_cves=[],
                citations=[],
                answer_format="deterministic",
                verdict_source="no_evidence" if not sources else "generation_unavailable",
                answer=(
                    f"The collector reports that {service.device_id} is running {service.product_id} "
                    f"{service.version} ({service.component}). The available advisories provide insufficient "
                    "evidence to determine whether this device needs an upgrade."
                ),
            )
            response.pop("raw_answer", None)
        response = self._check_version_verdict(bundle, response)
        response["prompt_cves"] = list(dict.fromkeys(source["vulnerability_id"] for source in sources))
        return response

    @staticmethod
    def _check_version_verdict(bundle: SearchBundle, response: dict[str, Any]) -> dict[str, Any]:
        if (
            bundle.query.intent == QueryIntent.VULNERABILITY_CHECK
            and len(bundle.version_matches) == 1
            and response.get("answer_format") == "structured"
            and response.get("status") == "answered"
            and response.get("verdict") in {"affected", "not_affected"}
            and response["verdict"] != bundle.version_matches[0].status.value
        ):
            return {
                **response,
                "status": "insufficient_evidence",
                "model_verdict": response["verdict"],
                "model_asserted_cves": response.get("asserted_cves"),
                "verdict": "insufficient_evidence",
                "asserted_cves": [],
                "affected_cves": [],
                "answer": "The model's conclusion conflicts with the version evidence.",
                "output_error": "version_verdict_conflict",
                "citations": [],
            }
        return response

    @staticmethod
    def _with_retrieval_trace(bundle: SearchBundle, response: dict[str, Any]) -> dict[str, Any]:
        return {
            **response,
            "parsed_query": asdict(bundle.query),
            "matches": [asdict(match) for match in bundle.version_matches],
            "ranked_retrieved_cves": list(
                dict.fromkeys(result.vulnerability_id for result in bundle.results)
            ),
        }

    def _summarize_inventory(
        self, question: str, context: str, response: dict[str, Any], provider: str | None, language: str
    ) -> None:
        instruction = (
            "Write one short sentence summarizing the scope and severity shown in the supplied evidence. "
            "The evidence may be a subset of the confirmed inventory. Avoid totals, CVE IDs, and URLs."
        )
        if language == "vi":
            instruction += " Write the summary in Vietnamese."
        try:
            summary = self.llm.generate(
                instruction,
                f"{question}\n\n{context}",
                provider,
            ).strip()
        except Exception as error:  # noqa: BLE001 - A failed optional summary must preserve the cited list.
            response["summary_status"] = type(error).__name__
            return
        # The summary is optional. Preserve the complete cited inventory on failure.
        levels = {line.split("|")[1].strip().lower() for line in context.splitlines() if line.count("|") == 2}
        claims = set(re.findall(r"\b(?:low|medium|high|critical)\b", summary.lower()))
        if language == "vi":
            grades = {"nghiêm trọng": "critical", "cao": "high", "trung bình": "medium", "thấp": "low"}
            normalized = re.sub(r"\bmức độ nghiêm trọng\b", "mức", summary.casefold())
            claims.update(grades[word] for word in re.findall(
                r"\b(nghiêm trọng|cao|trung bình|thấp)\b", normalized
            ))
        unsupported = (
            not claims <= levels
            or len(summary) > 280
            or len(summary.splitlines()) != 1 or r"\n" in summary
            or (language == "vi" and not re.search(r"[àáảãạăâèéẻẽẹêìíỉĩịòóỏõọôơùúủũụưỳýỷỹỵđẠ-ỹ]", summary.casefold()))
            or re.search(
                r"\d|[{}\[\]]|\b(?:all|none|only|safe|patched|fixed|secure|unaffected|"
                r"exploitable|compromised|confirmed exposure|no vulnerabilities|tất cả|toàn bộ|duy nhất|"
                r"an toàn|đã (?:được )?(?:vá|sửa|khắc phục|xâm nhập)|không (?:có|còn) (?:lỗi|lỗ hổng|cve)|"
                r"không (?:bị )?ảnh hưởng|chắc chắn|có thể (?:bị )?khai thác|đã bị ảnh hưởng)\b",
                summary,
                re.IGNORECASE,
            )
        )
        if not summary or find_cve_ids(summary) or "://" in summary or unsupported:
            response["summary_status"] = "invalid_summary"
            return
        response.update(
            summary_status="generated", model_summary=summary, answer=summary + "\n\n" + response["answer"]
        )

    def answer_with_evidence(
        self,
        question: str,
        context: str,
        sources: list[dict[str, str]],
        provider: str | None = None,
        *,
        version_inventory: bool = False,
    ) -> dict[str, Any]:
        allowed_ids = {source["vulnerability_id"].upper() for source in sources}
        metadata = {"retrieved_evidence_cves": sorted(allowed_ids)}
        if not sources:
            return {
                "status": "insufficient_evidence",
                "verdict": "insufficient_evidence",
                "asserted_cves": [],
                "affected_cves": [],
                "answer_format": "deterministic",
                "verdict_source": "no_evidence",
                "answer": ("Chưa đủ bằng chứng trong kho để kết luận." if parse_query(question).language == "vi"
                           else "There is insufficient evidence in the indexed advisories to reach a conclusion."),
                **metadata,
                "citations": [],
            }

        compact = self.compact_version_list and version_inventory
        if compact:
            user_prompt = f"Question:\n{question}\n\nEvidence:\n{context}"
            system_prompt = VERSION_LIST_SELECTION_INSTRUCTION
        else:
            user_prompt = self.prompts["rag_user_template"].format(question=question, context=context)
            system_prompt = self.prompts["rag_system_prompt"] + "\n\n" + STRUCTURED_ANSWER_INSTRUCTION
            if version_inventory:
                system_prompt += "\n\n" + VERSION_LIST_ANSWER_INSTRUCTION
        try:
            raw_answer = self.llm.generate(system_prompt, user_prompt, provider)
        except Exception as exc:  # noqa: BLE001 - Provider errors share the same API response contract.
            return {
                "status": "error",
                "answer": f"The model request failed: {exc}",
                **metadata,
                "citations": [],
            }

        if compact:
            evidence = {source["source_id"]: source["vulnerability_id"] for source in sources}
            parsed = parse_version_list_selection(raw_answer, evidence)
        else:
            parsed = parse_answer(raw_answer)
        return {**metadata, **ground_answer(parsed, raw_answer, sources, allowed_ids)}


def main() -> int:
    """Keep the original python -m rag.generation.pipeline entry point."""
    from rag.generation.cli import main as run_cli

    return run_cli()


if __name__ == "__main__":
    raise SystemExit(main())
