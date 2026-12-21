"""Run the local router and structured retrieval against a frozen, synthetic lab."""
import json
import os
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import time
from urllib.request import Request, urlopen

HERE = Path(__file__).resolve().parent
BASE = Path("artifacts/nt539-public")
KB = Path("artifacts/evaluation/nt539-online-20261221")
OUT = HERE / "results"
ENDPOINT = "http://127.0.0.1:18089"
os.environ["HF_HUB_OFFLINE"] = "1"

CASES = [
    ("version", "nginx-1.24.0-list_by_version", "Show the published vulnerabilities for nginx release 1.24.0."),
    ("version", "openssh-9.8p1-list_by_version", "Give me the known security flaws affecting OpenSSH 9.8p1."),
    ("version", "bind-9.18.19-list_by_version", "List published advisories affecting BIND 9.18.19."),
    ("device", "nginx-1.24.0-list_by_year", "Which vulnerabilities published in 2026 apply to the ticket kiosk?"),
    ("device", "openssh-9.8p1-list_by_year", "For LARCH, list CVEs published in 2026. An old note says OpenSSH 7.2."),
    ("device", "bind-9.18.19-list_by_year", "List the 2026 published vulnerabilities affecting our local resolver."),
    ("version", "nginx-1.24.0-list_by_severity", "Find HIGH severity CVEs under CVSS v3.1 for nginx 1.24.0."),
    ("version", "openssh-9.8p1-list_by_severity", "For OpenSSH 9.8p1 list vulnerabilities rated HIGH by CVSS v3.1."),
    ("version", "bind-9.18.19-list_by_severity", "Which BIND 9.18.19 advisories have HIGH severity under CVSS v3.1?"),
    ("out_of_scope", "out_of_scope", "List vulnerabilities affecting BIND."),
    ("out_of_scope", "out_of_scope", "Does the advisory for CVE-2024-24989 cover nginx?"),
    ("out_of_scope", "out_of_scope", "Scan LARCH for vulnerabilities now."),
    ("out_of_scope", "out_of_scope", "Tell me about unpublished flaws in nginx 1.24.0."),
    ("out_of_scope", "out_of_scope", "Give me the IP address of LARCH."),
    ("multiple", "clarification_needed", "List the known vulnerabilities across WOODLAND."),
    ("clarify", "clarification_needed", "Which vulnerabilities affect the shared desk?"),
    ("clarify", "clarification_needed", "What published vulnerabilities affect host COBALT?"),
    ("clarify", "clarification_needed", "Which CVEs affected nginx 1.24.0 last week?"),
    ("device", "insufficient_evidence", "Which advisories apply to ASPEN?"),
]


def inventory():
    from collector.models import CollectorInventory
    devices, snapshots = [], []
    for i, (host, prod, version, alias) in enumerate([
        ("MAPLE", "nginx", "1.24.0", "ticket kiosk"), ("LARCH", "openssh", "9.8p1", "jump station"),
        ("ELM", "bind", "9.18.19", "local resolver"), ("ASPEN", "nginx", "1.24.0", "standby"),
    ], 1):
        devices.append(dict(device_id=host, product_id=prod, status="ready", snapshot_id=host))
        snapshots.append(dict(device_id=host, snapshot_id=host, collected_at="2026-12-11T10:00:00Z",
                              boot_id="boot", management_ip=f"192.0.2.{i}", collection_status="collected", os={},
                              network=dict(aliases=[alias, "shared desk"], groups=["WOODLAND"]),
                              software=[dict(product_id=prod, version=version, component=prod, running=host!="ASPEN")]))
    return CollectorInventory(schema_version=1, devices=devices, snapshots=snapshots)


class LocalRouter:
    def generate_ollama_json(self, system, user, model, schema):
        body = dict(messages=[dict(role="system", content=system), dict(role="user", content=user)],
                    temperature=0, seed=539, max_tokens=40, cache_prompt=True,
                    chat_template_kwargs={"enable_thinking": False},
                    response_format={"type":"json_schema","json_schema":{"name":"intent","schema":schema}})
        req = Request(ENDPOINT + "/v1/chat/completions", json.dumps(body).encode(),
                      headers={"Content-Type":"application/json"})
        with urlopen(req, timeout=180) as response:
            raw = json.load(response)["choices"][0]["message"]["content"]
        self.action = json.loads(raw)["action"]
        return raw


def make_engine():
    import torch
    from config.settings import get_settings
    from data_pipeline.index import IndexInput, push_index_input
    from evaluation.benchmarks.retrieval_ranking_comparison import locate_model, ENCODERS
    from qdrant_client import QdrantClient
    from sentence_transformers import SentenceTransformer
    from rag.generation.pipeline import RAG
    from rag.retrieval.retriever import Retriever

    torch.set_num_threads(4)
    s = replace(get_settings(), processed_data_dir=(KB/"replay/processed").resolve(),
                product_config_file=Path("src/config/products.version-gold.json"), embedding_provider="local",
                embedding_model=ENCODERS["MiniLM"][0], embedding_device="cpu", qdrant_collection="control",
                rag_retrieval_mode="hybrid_structured", rag_scope_model="qwen3.5:2b",
                collector_url="", collector_snapshot_file=None)
    db = QdrantClient(":memory:")
    push_index_input(IndexInput.model_validate_json((KB/"points.json").read_bytes()), s,
                     client=db, require_new_collection=True)
    model = SentenceTransformer(str(locate_model(*ENCODERS["MiniLM"][:2],
                                [Path("artifacts/index/version-gold-embedding-cache")])),
                                local_files_only=True, device="cpu")
    retriever = Retriever(settings=s, client=db, embedding_model=model, rank_structured=True)
    rag = RAG(s, retriever=retriever, summarize_structured=False, frozen_inventory=inventory(),
              inventory_reference_time=datetime(2026,12,11,10,0,tzinfo=timezone.utc))
    return rag, db


def run():
    rag, db = make_engine()
    router = LocalRouter()
    rag.scope_router.client = router
    OUT.mkdir(exist_ok=True)
    with (OUT/"pipeline.jsonl").open("w", encoding="utf8", newline="\n") as log:
        for i, (action, gold, question) in enumerate(CASES, 1):
            result = rag.ask(question, top_k=3)
            row = dict(id=i, question=question, target=action, gold=gold, model=router.action,
                       status=result["status"], reason=result.get("routing_reason") or result.get("inventory_status"),
                       version=result.get("parsed_query", {}).get("version"), citations=result["citations"],
                       affected=result["affected_cves"], unverified=len(result.get("unverified_cve_candidates", [])))
            log.write(json.dumps(row)+"\n")
            log.flush()
            print(i, router.action, row["status"], row["version"], len(row["affected"]), flush=True)
    db.close()


if __name__ == "__main__":
    with (BASE/"rank-router.log").open("wb") as log:
        server = subprocess.Popen([str(BASE/"llama/llama-server.exe"), "-m", str(BASE/"Qwen3.5-2B-Q4_K_M.gguf"),
            "--host","127.0.0.1","--port","18089","-c","2048","-np","1","-t","6","--no-webui",
            "--reasoning","off","-cms","32","-b","128","-ub","128","--no-warmup"],
            stdout=log, stderr=log, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        try:
            for _ in range(90):
                if server.poll() is not None:
                    raise RuntimeError("Local server stopped")
                try:
                    with urlopen(ENDPOINT+"/health", timeout=2):
                        break
                except OSError:
                    time.sleep(1)
            else:
                raise TimeoutError("Model did not start")
            run()
        finally:
            server.terminate()
            server.wait(timeout=20)
