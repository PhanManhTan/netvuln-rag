"""Package a configured snapshot for a GitHub-backed Kaggle RAG run."""

from __future__ import annotations

import argparse
from dataclasses import replace
import json
import os
from pathlib import Path
import re
from urllib.parse import urlsplit
from zipfile import ZIP_DEFLATED, ZipFile

from config.settings import PROJECT_ROOT


ROOT = PROJECT_ROOT
BUNDLE_NAME = "netvuln-rag-inputs.zip"
PRODUCT_CONFIG = "config/products.json"
PROMPT_CONFIG = "rag/generation/prompts.json"
SMOKE_SCRIPT = "evaluation/kaggle_rag_smoke.py"
OVERLAY_FILES = (
    SMOKE_SCRIPT, "config/settings.py", "collector/models.py", "data_pipeline/process.py",
    "data_pipeline/vector_store.py", "rag/generation/answers.py", "rag/generation/pipeline.py",
    "rag/generation/scope.py", "rag/generation/structured_version_answer.py", "rag/inventory.py", "rag/retrieval/retriever.py",
)


def write_json(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def run_smoke(
    question: str, runtime: dict, output: Path = Path("/kaggle/working"), *, commit: str | None = None,
) -> dict:
    from kaggle_secrets import UserSecretsClient

    from config.settings import Settings
    from data_pipeline.process import load_processed_manifest
    from rag.generation.pipeline import RAG
    from rag.generation.client import LLMClient
    from rag.retrieval.retriever import Retriever

    settings = Settings(**runtime, processed_data_dir=ROOT / "data/processed", product_config_file=ROOT / PRODUCT_CONFIG)
    provider = settings.llm_provider
    snapshot = load_processed_manifest(settings)
    retriever = Retriever(settings)
    bundle = retriever.search(question)
    _, sources = retriever.format_context(bundle, max_chars=settings.context_max_chars)
    status = {
        "question": question, "provider": provider, "model": LLMClient(settings).model_name(), "github_commit": commit,
        "snapshot_built_at": snapshot["built_at"], "snapshot_products": snapshot["products"],
        "retrieved_sources": sources,
    }
    if not sources:
        status["state"] = "no_evidence"
    else:
        if provider != "ollama":
            secret_name = f"{provider.upper()}_API_KEY"
            try:
                api_key = UserSecretsClient().get_secret(secret_name)
            except Exception:
                api_key = None
            if not api_key:
                status["state"] = f"missing_{provider}_secret"
                write_json(output / "rag-status.json", status)
                return status
            settings = replace(settings, **{secret_name.lower(): api_key})

        result = RAG(settings, retriever=retriever).answer_search(bundle)
        if result["status"] == "error":
            status["state"] = "generation_error"
            status["output_error"] = result.get("output_error")
            code = re.search(r"\bHTTP (\d{3})\b", result.get("answer", ""))
            if code:
                status["http_status"] = int(code[1])
        else:
            status["state"] = result["status"]
            status["citation_count"] = len(result["citations"])
            write_json(output / "rag-response.json", {"question": question, **result})
    write_json(output / "rag-status.json", status)
    return status


def build_dataset(output: Path, dataset: str, product_id: str, prompts_file: Path) -> None:
    from config.products import get_product_catalog
    from config.settings import get_settings, resolve_app_file
    from data_pipeline.process import load_processed_manifest, resolve_processed_artifact
    from rag.generation.pipeline import load_prompts

    settings = get_settings()
    catalog = get_product_catalog(settings.product_config_file)
    profile = catalog.by_id(product_id)
    manifest = load_processed_manifest(settings)
    product = next((item for item in manifest["products"] if item["product_id"] == product_id), None)
    if product is None:
        raise ValueError(f"The processed snapshot has no data for {product_id}")
    records = resolve_processed_artifact(settings, product, "structured")
    chunks = resolve_processed_artifact(settings, product, "chunks")
    structured_path = f"structured/{product_id}/vulnerabilities.jsonl"
    chunks_path = f"chunks/{product_id}/chunks.jsonl"
    prompts = load_prompts(prompts_file)
    snapshot = {
        **manifest,
        "record_count": product["record_count"],
        "chunk_count": product["chunk_count"],
        "products": [{
            **product, "structured_path": structured_path, "chunks_path": chunks_path,
        }],
    }
    output.mkdir(parents=True, exist_ok=True)
    with ZipFile(output / BUNDLE_NAME, "w", compression=ZIP_DEFLATED) as bundle:
        bundle.write(records, f"data/processed/{structured_path}")
        bundle.write(chunks, f"data/processed/{chunks_path}")
        bundle.writestr("data/processed/manifest.json", json.dumps(snapshot, ensure_ascii=False, indent=2))
        bundle.writestr(PRODUCT_CONFIG, catalog.model_dump_json(indent=2))
        bundle.writestr(PROMPT_CONFIG, json.dumps(prompts, ensure_ascii=False, indent=2))
        for path in OVERLAY_FILES:
            source = Path(__file__) if path == SMOKE_SCRIPT else resolve_app_file(ROOT / path)
            bundle.write(source, path)
    write_json(output / "dataset-metadata.json", {
        "id": dataset, "title": f"NetVuln {profile.display_name} RAG inputs"[:50],
        "description": "Existing normalized records, evidence chunks, and local notebook code updates. Files retain their original terms.",
        "licenses": [{"name": "other"}],
    })


def build_notebook(output: Path, kernel: str, dataset: str, repo: str, commit: str, question: str, runtime: dict) -> None:
    cells = [
        {
            "id": "about", "cell_type": "markdown", "metadata": {},
            "source": "# NetVuln RAG smoke test\nChecks out NetVuln and runs one CVE question against the attached snapshot.",
        },
        {
            "id": "setup", "cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [],
            "source": (
                "from pathlib import Path\nfrom shutil import copy2, copytree\n"
                "import subprocess\nimport sys\nimport tempfile\nfrom zipfile import ZipFile\n\n"
                "work = tempfile.TemporaryDirectory()\n"
                "checkout = Path(work.name) / 'checkout'\n"
                f"repo, commit = {repo!r}, {commit!r}\n"
                "subprocess.run(['git', 'init', '--quiet', str(checkout)], check=True)\n"
                "subprocess.run(['git', 'fetch', '--depth=1', repo, commit], cwd=checkout, check=True)\n"
                "subprocess.run(['git', 'checkout', '--detach', commit], cwd=checkout, check=True)\n"
                "mount = Path('/kaggle/input')\n"
                f"archive = next(mount.rglob({BUNDLE_NAME!r}), None)\n"
                "if archive is None:\n"
                "    snapshot = next(mount.rglob('data/processed/manifest.json')).parents[2]\n"
                "else:\n"
                "    snapshot = Path(work.name) / 'snapshot'\n"
                "    with ZipFile(archive) as bundle:\n"
                "        bundle.extractall(snapshot)\n"
                "copytree(snapshot / 'data/processed', checkout / 'data/processed', dirs_exist_ok=True)\n"
                "source_roots = (checkout / 'src', checkout / 'app', checkout)\n"
                "knowledge = checkout / 'src' / 'knowledge'\n"
                "if knowledge.is_dir() and not knowledge.with_name('data_pipeline').is_dir():\n"
                "    copytree(knowledge, knowledge.with_name('data_pipeline'))\n"
                f"for path in {(*OVERLAY_FILES, PRODUCT_CONFIG, PROMPT_CONFIG)!r}:\n"
                "    target = next(root / path for root in source_roots if (root / path).parent.is_dir())\n"
                "    copy2(snapshot / path, target)\n"
                "packages = {'pydantic', 'python-dotenv', 'requests', 'packaging', 'qdrant-client'}\n"
                "requirements = (checkout / 'requirements.txt').read_text(encoding='utf-8').splitlines()\n"
                "runtime = [line for line in requirements if line.partition('>=')[0] in packages]\n"
                "subprocess.run([sys.executable, '-m', 'pip', 'install', '-q', *runtime], check=True)\n"
                "sys.path[:0] = [str(root) for root in source_roots if root.is_dir()]\n"
            ),
        },
        {
            "id": "smoke", "cell_type": "code", "metadata": {}, "execution_count": None, "outputs": [],
            "source": f"from evaluation.kaggle_rag_smoke import run_smoke\nrun_smoke({question!r}, {runtime!r}, commit=commit)\n",
        },
    ]
    metadata = {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"}}
    notebook = {"cells": cells, "metadata": metadata, "nbformat": 4, "nbformat_minor": 5}
    output.mkdir(parents=True, exist_ok=True)
    write_json(output / "netvuln-rag-smoke.ipynb", notebook)
    write_json(output / "kernel-metadata.json", {
        "id": kernel, "title": kernel.split("/", 1)[1].replace("-", " ").title(),
        "code_file": "netvuln-rag-smoke.ipynb", "language": "python", "kernel_type": "notebook",
        "is_private": True, "enable_gpu": False, "enable_internet": True,
        "dataset_sources": [dataset], "competition_sources": [], "kernel_sources": [], "model_sources": [],
    })


def main() -> None:
    from config.settings import get_settings, resolve_app_file
    from rag.generation.client import LLMClient
    from rag.identifiers import find_cve_ids

    settings = get_settings()
    output_dir = os.getenv("KAGGLE_OUTPUT_DIR")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", default=os.getenv("KAGGLE_KERNEL", ""), help="Kaggle notebook owner/slug")
    parser.add_argument("--dataset", default=os.getenv("KAGGLE_DATASET", ""), help="Kaggle input dataset owner/slug")
    parser.add_argument("--repo", default=os.getenv("KAGGLE_GITHUB_REPO", ""), help="Public GitHub HTTPS URL")
    parser.add_argument("--commit", default=os.getenv("KAGGLE_GITHUB_COMMIT", ""), help="Full Git commit hash")
    parser.add_argument("--output", type=Path, default=ROOT / output_dir if output_dir else settings.artifacts_dir / "kaggle")
    parser.add_argument("--product", default=os.getenv("KAGGLE_SMOKE_PRODUCT") or settings.default_product_id)
    parser.add_argument("--question", default=os.getenv("KAGGLE_SMOKE_QUESTION", ""))
    parser.add_argument("--model", help="Override the model configured for LLM_PROVIDER")
    args = parser.parse_args()
    if any(not re.fullmatch(r"[a-zA-Z0-9_-]+/[a-z0-9-]+", slug) for slug in (args.kernel, args.dataset)):
        parser.error("Set KAGGLE_KERNEL and KAGGLE_DATASET to owner/slug, or pass --kernel and --dataset")
    if not re.fullmatch(r"https://github\.com/[\w.-]+/[\w.-]+", args.repo):
        parser.error("Set KAGGLE_GITHUB_REPO to a GitHub HTTPS URL without credentials, or pass --repo")
    if not re.fullmatch(r"[a-f0-9]{40}", args.commit):
        parser.error("Set KAGGLE_GITHUB_COMMIT to a full Git commit hash, or pass --commit")
    question = args.question.strip()
    if not find_cve_ids(question):
        parser.error("Set KAGGLE_SMOKE_QUESTION to a question with a CVE ID, or pass --question")
    product = args.product.strip().lower()
    provider = settings.llm_provider.strip().lower()
    if provider not in LLMClient.supported_providers:
        parser.error(f"Unsupported LLM_PROVIDER: {provider}")
    model = (LLMClient(settings).model_name(provider) if args.model is None else args.model).strip()
    if not model:
        parser.error(f"Set {provider.upper()}_MODEL or pass --model")
    runtime = {
        "default_product_id": product,
        "llm_provider": provider,
        f"{provider}_model": model,
        "llm_timeout": settings.llm_timeout,
        "llm_max_output_tokens": settings.llm_max_output_tokens,
        "context_max_chars": settings.context_max_chars,
        "top_k": settings.top_k,
    }
    if provider == "ollama":
        url = urlsplit(settings.ollama_url)
        if (url.scheme not in {"http", "https"} or not url.hostname
                or url.username is not None or url.password is not None or url.query or url.fragment):
            parser.error("OLLAMA_URL must be an HTTP(S) URL without credentials, query or fragment")
        runtime["ollama_url"] = settings.ollama_url

    prompts_file = resolve_app_file(Path(os.getenv("KAGGLE_SMOKE_PROMPTS_FILE") or "src/rag/generation/prompts.en.json"))
    try:
        build_dataset(args.output / "dataset", args.dataset, product, prompts_file)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    build_notebook(args.output / "notebook", args.kernel, args.dataset, args.repo, args.commit, question, runtime)


if __name__ == "__main__":
    main()
