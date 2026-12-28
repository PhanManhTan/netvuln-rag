"""Run a single question or an interactive terminal session."""

import argparse
from dataclasses import replace
from pathlib import Path
from typing import Any

from collector.mock_inventory import build_mock_inventory, parse_mock_device
from config.settings import EMBEDDING_PROVIDERS, add_qdrant_arguments, add_ranking_arguments, add_storage_arguments, get_settings
from rag.generation.client import LLMClient
from rag.generation.pipeline import RAG
from rag.inventory import InventoryUnavailable, read_inventory


def _print_response(response: dict[str, Any]) -> None:
    print(f"\nRAG [{response['status']}]:\n{response['answer']}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Ask NetVuln RAG a question")
    add_storage_arguments(parser)
    add_qdrant_arguments(parser)
    add_ranking_arguments(parser)
    parser.add_argument("--text", help="Send one question and exit")
    parser.add_argument(
        "--provider", type=str.lower, choices=LLMClient.supported_providers, help="Override LLM_PROVIDER"
    )
    parser.add_argument("--model", help="Override the generation model for the selected provider")
    parser.add_argument(
        "--embedding-provider",
        type=str.lower,
        choices=EMBEDDING_PROVIDERS,
        help="Override EMBEDDING_PROVIDER",
    )
    parser.add_argument("--embedding-model", type=str.strip, help="Override EMBEDDING_MODEL")
    parser.add_argument(
        "--embedding-device", type=str.lower, help="Override EMBEDDING_DEVICE for local embedding"
    )
    parser.add_argument("--top-k", type=int)
    parser.add_argument(
        "--stream", action="store_true", help="Show live LLM output before the final checked answer"
    )
    inventory_source = parser.add_mutually_exclusive_group()
    inventory_source.add_argument(
        "--device", action="append", metavar="NAME=PRODUCT:VERSION",
        help="Describe a device by hand, for example WEB=nginx:1.24.0. Repeat for more devices",
    )
    inventory_source.add_argument(
        "--inventory", type=Path, metavar="FILE",
        help="Read devices from a mock list or a saved Collector snapshot, whatever its age",
    )
    args = parser.parse_args()
    if args.top_k is not None and args.top_k < 1:
        parser.error("--top-k must be positive")

    settings = get_settings().with_storage(data_dir=args.data_dir)
    settings = settings.with_qdrant(url=args.qdrant_url, collection=args.qdrant_collection)
    settings = replace(settings, rag_retrieval_mode=args.retrieval_mode or settings.rag_retrieval_mode,
                       rag_reranker=args.reranker or settings.rag_reranker)
    provider = (args.provider or settings.llm_provider).strip().lower()
    if args.model is not None:
        if provider not in LLMClient.supported_providers or not args.model.strip():
            parser.error("--model requires a supported LLM provider and a nonempty model")
        settings = replace(settings, **{f"{provider}_model": args.model.strip()})
    try:
        settings = replace(
            settings,
            embedding_provider=args.embedding_provider
            if args.embedding_provider is not None
            else settings.embedding_provider,
            embedding_model=args.embedding_model
            if args.embedding_model is not None
            else settings.embedding_model,
            embedding_device=args.embedding_device
            if args.embedding_device is not None
            else settings.embedding_device,
        )
    except ValueError as exc:
        parser.error(str(exc))
    inventory = None
    try:
        if args.device:
            inventory = build_mock_inventory([parse_mock_device(item) for item in args.device])
        elif args.inventory:
            inventory = read_inventory(replace(settings, collector_url="", collector_snapshot_file=args.inventory))
    except InventoryUnavailable as exc:
        parser.error(f"Cannot read {args.inventory}: {exc.__cause__}")
    except ValueError as exc:
        parser.error(str(exc))
    # The user chose these observations, so judge them at the time they were made.
    observed_at = max((item.collected_at for item in inventory.snapshots), default=None) if inventory else None
    rag = RAG(settings, frozen_inventory=inventory, inventory_reference_time=observed_at)
    if args.stream:
        rag.llm.on_chunk = lambda text: print(text, end="", flush=True)
    top_k = settings.top_k if args.top_k is None else args.top_k

    if args.text:
        if args.stream:
            print("LLM draft (streaming; final validation follows):", flush=True)
        _print_response(rag.ask(args.text, provider=provider, top_k=top_k))
        return 0

    print("NetVuln RAG CLI")
    supported = "|".join(rag.llm.supported_providers)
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
            if candidate not in rag.llm.supported_providers:
                supported = ", ".join(rag.llm.supported_providers)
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
        _print_response(rag.ask(question, provider=provider, top_k=top_k))


if __name__ == "__main__":
    raise SystemExit(main())
