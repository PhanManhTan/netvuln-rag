"""RAG chatbot orchestration and terminal interaction."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any

from config.settings import EMBEDDING_PROVIDERS, Settings, add_qdrant_arguments, add_storage_arguments, get_settings
from rag.generation.answers import (
    STRUCTURED_ANSWER_INSTRUCTION, VERSION_LIST_ANSWER_INSTRUCTION, find_citation_ids, parse_answer,
)
from rag.generation.client import LLMClient
from rag.generation.structured_version_answer import build_structured_version_answer
from rag.identifiers import find_cve_ids
from rag.inventory import InventoryUnavailable, ObservedService, is_device_question, read_inventory, select_service
from rag.retrieval.models import QueryIntent, SearchBundle
from rag.retrieval.retriever import Retriever


PROMPTS_PATH = Path(__file__).with_name("prompts.json")
SOURCE_LIST_SEPARATOR = "\n\nSources:\n"
INVENTORY_PROBLEMS = {
    "not_configured": "Connect a collector to check the version running on the device.",
    "unavailable": "The collector inventory is unavailable.",
    "unknown_device": "The device could not be identified in the inventory. Please provide its name.",
    "ambiguous": "Multiple devices or components match. Please specify the device or software to check.",
    "incomplete": "The inventory is incomplete or stale, or the running service could not be confirmed.",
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


def load_prompts(path: Path = PROMPTS_PATH) -> dict[str, str]:
    with path.open("r", encoding="utf-8") as file:
        prompts = json.load(file)
    required = {"rag_system_prompt", "rag_user_template", "baseline_system_prompt"}
    missing = required - prompts.keys()
    if missing:
        raise ValueError(f"Prompt file is missing keys: {sorted(missing)}")
    return {key: str(value) for key, value in prompts.items()}


class RAGChatbot:
    """Combine a retriever and a text-generation client."""

    def __init__(
        self,
        settings: Settings | None = None,
        retriever: Retriever | None = None,
        llm: LLMClient | None = None,
        prompts: dict[str, str] | None = None,
        *,
        summarize_structured: bool = True,
    ) -> None:
        self.settings = settings or get_settings()
        self.retriever = retriever or Retriever(self.settings)
        self.llm = llm or LLMClient(self.settings)
        self.prompts = prompts or load_prompts(self.settings.rag_prompts_file or PROMPTS_PATH)
        self.summarize_structured = summarize_structured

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
        if device_id or is_device_question(question):
            return self._ask_device(question, provider, top_k, max_context_chars=max_context_chars, device_id=device_id)
        bundle = self.retriever.search(question, top_k)
        return self.answer_search(bundle, provider, max_context_chars=max_context_chars)

    def _ask_device(
        self, question: str, provider: str | None, top_k: int | None, *,
        max_context_chars: int | None, device_id: str | None,
    ) -> dict[str, Any]:
        if not (self.settings.collector_url or self.settings.collector_snapshot_file):
            return self._inventory_problem("not_configured")
        try:
            inventory = read_inventory(self.settings)
        except InventoryUnavailable:
            return self._inventory_problem("unavailable")
        query = self.retriever.parse(question, use_default_product=False)
        selection = select_service(
            inventory, question, query.product_id, device_id.upper() if device_id else None,
            self.settings.collector_max_age_seconds,
        )
        service = selection.service
        if service is None:
            return self._inventory_problem(selection.status, selection.device_ids)
        scoped = replace(
            query, product_id=service.product_id, version=service.version,
            intent=QueryIntent.VULNERABILITY_CHECK if query.vulnerability_id else QueryIntent.VERSION_INVENTORY,
        )
        bundle = self.retriever.search_parsed(scoped, top_k, scope_to_product=True)
        return self.answer_search(bundle, provider, max_context_chars=max_context_chars, service=service)

    @staticmethod
    def _inventory_problem(status: str, device_ids: tuple[str, ...] = ()) -> dict[str, Any]:
        return {
            "status": "insufficient_evidence", "verdict": "insufficient_evidence", "answer": INVENTORY_PROBLEMS[status],
            "asserted_cves": [], "affected_cves": [], "citations": [],
            "inventory_status": status, "candidate_device_ids": list(device_ids),
        }

    def answer_search(
        self,
        bundle: SearchBundle,
        provider: str | None = None,
        *,
        max_context_chars: int | None = None,
        service: ObservedService | None = None,
    ) -> dict[str, Any]:
        if bundle.query.needs_filter_clarification:
            questions = FILTER_QUESTIONS[bundle.query.language]
            return self._with_retrieval_trace(bundle, {
                "status": "clarification_needed",
                "verdict": "insufficient_evidence",
                "answer": " ".join(questions[name] for name in bundle.query.unresolved_filters),
                "clarification_fields": list(bundle.query.unresolved_filters),
                "asserted_cves": [], "affected_cves": [], "citations": [], "prompt_cves": [],
                "answer_format": "deterministic",
            })
        budget = self.settings.context_max_chars if max_context_chars is None else max_context_chars
        if self.settings.rag_retrieval_mode == "hybrid_structured" and bundle.query.intent == QueryIntent.VERSION_INVENTORY:
            context, response = build_structured_version_answer(bundle, budget)
            if context and self.summarize_structured:
                self._summarize_inventory(bundle.query.original, context, response, provider, bundle.query.language)
            if service is not None:
                response.update(inventory_status="ready", device=asdict(service))
            return self._with_retrieval_trace(bundle, response)
        inventory_context = ""
        if service is not None:
            inventory_context = (
                f"Collector inventory: {service.device_id} is running {service.component} from "
                f"{service.product_id} version {service.version}. Use this observed version for the device. "
                "Base upgrade advice on the advisory excerpts. If applicability or a fixed version is unclear, say what is missing. "
                "Missing advisories do not establish that the device is safe.\n\n"
            )
        context, sources = self.retriever.format_context(bundle, max_chars=max(0, budget - len(inventory_context)))
        response = self.answer_with_evidence(
            bundle.query.original, inventory_context + context, sources, provider,
            version_inventory=bundle.query.intent == QueryIntent.VERSION_INVENTORY,
        )
        if service is not None:
            response.update(inventory_status="ready", device=asdict(service))
            if not sources or response["status"] == "error":
                reason = "no_evidence" if not sources else "generation_unavailable"
                response.update(
                    status="insufficient_evidence", verdict="insufficient_evidence", asserted_cves=[], affected_cves=[], citations=[],
                    answer_format="deterministic", verdict_source=reason,
                    answer=(f"The collector reports that {service.device_id} is running {service.product_id} "
                            f"{service.version} ({service.component}). The available advisories provide insufficient "
                            "evidence to determine whether this device needs an upgrade."),
                )
                response.pop("raw_answer", None)
        if (
            bundle.query.intent == QueryIntent.VULNERABILITY_CHECK
            and len(bundle.version_matches) == 1
            and response.get("answer_format") == "structured"
            and response.get("status") == "answered"
            and response.get("verdict") in {"affected", "not_affected"}
            and response["verdict"] != bundle.version_matches[0].status.value
        ):
            response = {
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
        response["prompt_cves"] = list(dict.fromkeys(source["vulnerability_id"] for source in sources))
        if self.settings.rag_retrieval_mode == "hybrid_cpe" and bundle.query.intent == QueryIntent.VERSION_INVENTORY:
            response["unverified_cve_candidates"] = [
                {"vulnerability_id": item.vulnerability_id, "url": item.source_url, "status": "unverified_missing_cpe"}
                for item in bundle.unverified_candidates
            ]
        return self._with_retrieval_trace(bundle, response)

    @staticmethod
    def _with_retrieval_trace(bundle: SearchBundle, response: dict[str, Any]) -> dict[str, Any]:
        return {
            **response,
            "parsed_query": asdict(bundle.query),
            "matches": [asdict(match) for match in bundle.version_matches],
            "ranked_retrieved_cves": list(dict.fromkeys(result.vulnerability_id for result in bundle.results)),
        }

    def _summarize_inventory(self, question: str, context: str, response: dict[str, Any], provider: str | None, language: str) -> None:
        instruction = (
            "Write one short sentence summarizing the scope and severity shown in the supplied evidence. "
            "The evidence may be a subset of the confirmed inventory. Avoid totals, CVE IDs, and URLs."
        )
        if language == "vi":
            instruction += " Write the summary in Vietnamese."
        try:
            summary = self.llm.generate(
                instruction, f"{question}\n\n{context}", provider,
            ).strip()
        except Exception as error:
            response["summary_status"] = type(error).__name__
            return
        if not summary or find_cve_ids(summary) or "://" in summary:
            response["summary_status"] = "invalid_summary"
            return
        response.update(summary_status="generated", model_summary=summary, answer=summary + "\n\n" + response["answer"])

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
                "answer": (
                    "There is insufficient evidence in the indexed advisories to reach a conclusion."
                ),
                **metadata,
                "citations": [],
            }

        user_prompt = self.prompts["rag_user_template"].format(question=question, context=context)
        system_prompt = self.prompts["rag_system_prompt"] + "\n\n" + STRUCTURED_ANSWER_INSTRUCTION
        if version_inventory:
            system_prompt += "\n\n" + VERSION_LIST_ANSWER_INSTRUCTION
        try:
            raw_answer = self.llm.generate(system_prompt, user_prompt, provider)
        except Exception as exc:
            return {
                "status": "error",
                "answer": f"The model request failed: {exc}",
                **metadata,
                "citations": [],
            }

        parsed = parse_answer(raw_answer)
        trace = {
            "raw_answer": raw_answer,
            "answer_format": "structured" if parsed.structured else "legacy",
            "verdict_source": "structured" if parsed.structured else "legacy_text",
            "verdict": parsed.verdict,
            "asserted_cves": list(parsed.asserted_cves) if parsed.asserted_cves is not None else None,
            "affected_cves": list(parsed.affected_cves) if parsed.affected_cves is not None else None,
        }
        if parsed.error:
            return {
                "status": "error",
                "answer": "The model response did not match the required format.",
                **metadata,
                **trace,
                "output_error": parsed.error,
                "citations": [],
            }
        answer = parsed.answer
        cited_ids = find_citation_ids(answer)
        allowed_source_ids = {item["source_id"] for item in sources}
        rejected_cves = set(find_cve_ids(answer)) - allowed_ids
        rejected_source_ids = cited_ids - allowed_source_ids
        if rejected_cves or rejected_source_ids:
            return {
                "status": "insufficient_evidence",
                "answer": (
                    "The model response contained CVE IDs or citations unsupported by the retrieved evidence."
                ),
                **metadata,
                **trace,
                "verdict": "insufficient_evidence",
                "model_verdict": parsed.verdict,
                "model_asserted_cves": trace["asserted_cves"],
                "asserted_cves": [],
                "affected_cves": [],
                "output_error": "unsupported_identifier_or_citation",
                "rejected_cves": sorted(rejected_cves),
                "rejected_source_ids": sorted(rejected_source_ids),
                "citations": [],
            }

        citations = [item for item in sources if item["source_id"] in cited_ids]
        return {
            "status": "answered",
            "answer": self._append_sources(answer, citations),
            **metadata,
            **trace,
            "citations": citations,
        }

    @staticmethod
    def _append_sources(answer: str, citations: list[dict[str, str]]) -> str:
        if not citations:
            return answer
        lines = [
            f"- [{item['source_id']}] {item['vulnerability_id']}: {item['url']}"
            for item in citations
        ]
        return answer.rstrip() + SOURCE_LIST_SEPARATOR + "\n".join(lines)


def _print_response(response: dict[str, Any]) -> None:
    print(f"\nBot [{response['status']}]:\n{response['answer']}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Chat with NetVuln RAG")
    add_storage_arguments(parser)
    add_qdrant_arguments(parser)
    parser.add_argument("--text", help="Send one question and exit")
    parser.add_argument("--provider", type=str.lower, choices=LLMClient.supported_providers, help="Override LLM_PROVIDER")
    parser.add_argument("--model", help="Override the generation model for the selected provider")
    parser.add_argument("--embedding-provider", type=str.lower, choices=EMBEDDING_PROVIDERS, help="Override EMBEDDING_PROVIDER")
    parser.add_argument("--embedding-model", type=str.strip, help="Override EMBEDDING_MODEL")
    parser.add_argument("--embedding-device", type=str.lower, help="Override EMBEDDING_DEVICE for local embedding")
    parser.add_argument("--top-k", type=int)
    parser.add_argument("--stream", action="store_true", help="Show live LLM output before the final checked answer")
    args = parser.parse_args()
    if args.top_k is not None and args.top_k < 1:
        parser.error("--top-k must be positive")

    settings = get_settings().with_storage(data_dir=args.data_dir)
    settings = settings.with_qdrant(url=args.qdrant_url, collection=args.qdrant_collection)
    provider = (args.provider or settings.llm_provider).strip().lower()
    if args.model is not None:
        if provider not in LLMClient.supported_providers or not args.model.strip():
            parser.error("--model requires a supported LLM provider and a nonempty model")
        settings = replace(settings, **{f"{provider}_model": args.model.strip()})
    try:
        settings = replace(
            settings,
            embedding_provider=args.embedding_provider if args.embedding_provider is not None else settings.embedding_provider,
            embedding_model=args.embedding_model if args.embedding_model is not None else settings.embedding_model,
            embedding_device=args.embedding_device if args.embedding_device is not None else settings.embedding_device,
        )
    except ValueError as exc:
        parser.error(str(exc))
    chatbot = RAGChatbot(settings)
    if args.stream:
        chatbot.llm.on_chunk = lambda text: print(text, end="", flush=True)
    top_k = settings.top_k if args.top_k is None else args.top_k

    if args.text:
        if args.stream:
            print("LLM draft (streaming; final validation follows):", flush=True)
        _print_response(chatbot.ask(args.text, provider=provider, top_k=top_k))
        return 0

    print("NetVuln RAG CLI")
    supported = "|".join(chatbot.llm.supported_providers)
    print(f"Commands: /provider {supported}, /topk N, /exit")
    print(f"Provider: {provider}; top_k: {top_k}")
    while True:
        try:
            question = input("\nYou: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nGoodbye.")
            return 0

        if not question:
            continue
        if question.lower() in {"/exit", "/quit"}:
            print("Goodbye.")
            return 0
        if question.startswith("/provider "):
            candidate = question.split(maxsplit=1)[1].strip().lower()
            if candidate not in chatbot.llm.supported_providers:
                supported = ", ".join(chatbot.llm.supported_providers)
                print(f"Supported providers: {supported}")
                continue
            provider = candidate
            print(f"Selected provider: {provider}")
            continue
        if question.startswith("/topk "):
            try:
                top_k = max(1, min(20, int(question.split(maxsplit=1)[1])))
            except ValueError:
                print("Top-K must be an integer between 1 and 20.")
                continue
            print(f"Set top_k={top_k}")
            continue

        if args.stream:
            print("LLM draft (streaming; final validation follows):", flush=True)
        _print_response(chatbot.ask(question, provider=provider, top_k=top_k))


if __name__ == "__main__":
    raise SystemExit(main())
