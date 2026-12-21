"""Run the application scope checks, Qdrant hybrid search and complete version matching."""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from qdrant_client import QdrantClient

if __name__ in {"__main__", "retrieve"}:
    sys.path.insert(0, str(Path(sys.argv[1]) / "src"))
from collector.models import CollectorInventory
from config.settings import Settings
from data_pipeline.index import IndexInput, push_index_input
from rag.generation.pipeline import RAG
from rag.generation.scope import ScopeRouter
from rag.retrieval.retriever import Retriever

clock = datetime(2026,12,11,10,0,tzinfo=timezone.utc)


def inventory(item):
    if not item:
        return None
    host, product = item["device_id"],item["product_id"]
    return CollectorInventory(schema_version=1,
        devices=[dict(device_id=host, product_id=product,status="ready",snapshot_id="observed")],
        snapshots=[dict(device_id=host,snapshot_id="observed",collected_at=clock,boot_id="synthetic",
                        management_ip="192.0.2.1",collection_status="collected",os={},network={},
                        software=[dict(product_id=product,component=item["component"],
                                       version=item["version"],running=item["running"])])])


class QueryVectors:
    def __init__(self, path):
        self.vectors = json.loads(path.read_bytes())

    def encode(self, text, normalize_embeddings=True):
        return np.array(self.vectors[text],dtype=np.float32)


class Capture:
    def __init__(self, messages):
        self.messages = messages

    def generate_ollama_json(self,system,user,model,schema):
        self.messages.append([dict(role="system",content=system),dict(role="user",content=user)])
        return '{"action":"clarify"}'


def classify(prompts, model, tokenizer, **chat_options):
    import torch
    labels = ["device","version","public_cve","multiple","clarify","out_of_scope"]
    paths = [tokenizer.encode(json.dumps(dict(action=x),separators=(",",":")),add_special_tokens=False)
             for x in labels]
    result=[]
    for offset in range(0,len(prompts),6):
        batch = [tokenizer.apply_chat_template(p,add_generation_prompt=True,tokenize=True,
                    return_dict=False, **chat_options) for p in prompts[offset:offset+6]]
        width = max(map(len,batch))
        pad = tokenizer.pad_token_id
        ids = torch.tensor([[pad]*(width-len(p))+p for p in batch],device="cuda")
        def allowed(_, tokens):
            suffix = tokens[width:].tolist()
            if suffix in paths or tokenizer.eos_token_id in suffix:
                return [tokenizer.eos_token_id]
            return sorted({p[len(suffix)] for p in paths if p[:len(suffix)]==suffix and len(p)>len(suffix)})
        with torch.inference_mode():
            out = model.generate(input_ids=ids,attention_mask=ids.ne(pad),do_sample=False,
                   max_new_tokens=max(map(len,paths))+1,prefix_allowed_tokens_fn=allowed,
                   pad_token_id=pad,eos_token_id=tokenizer.eos_token_id)
        for raw in tokenizer.batch_decode(out[:,width:],skip_special_tokens=True):
            result.append(json.loads(raw)["action"])
        print("Router",len(result),flush=True)
    return result


def run_retrieval(model, tokenizer, model_name, *, smoke=False):
    """Share the loaded base model across both tasks. Route before attaching answer adapters."""
    DATA, OUT = map(Path,sys.argv[1:3])
    cases = [json.loads(x) for x in (DATA/"questions.jsonl").read_bytes().splitlines()]
    index=IndexInput.model_validate_json((DATA/"points.json").read_bytes())
    catalog = DATA / "src/config/products.json"
    if not catalog.exists():
        # The immutable 2026 evaluation archive predates the shared catalog.
        catalog, = catalog.parent.glob("products.*.json")
    settings=Settings(processed_data_dir=DATA/"processed",product_config_file=catalog,
        embedding_provider="local",embedding_model=index.embedding_model,embedding_device="cpu",
        qdrant_collection="nt539-evaluation",rag_retrieval_mode="hybrid_structured",rag_scope_model=model_name,
        collector_url="",collector_snapshot_file=None,top_k=20,min_score=0.0)
    db=QdrantClient(":memory:")
    push_index_input(index,settings,client=db,require_new_collection=True)
    retriever=Retriever(settings,client=db,embedding_model=QueryVectors(DATA/"vectors.json"),rank_structured=True)
    assert len(retriever.records)==322 and len(index.points)==2518


    try:
        retrieve_cases(cases, OUT, retriever, model, tokenizer, model_name, smoke=smoke)
    finally:
        db.close()


def retrieve_cases(cases, output, retriever, model, tokenizer, model_name, *, smoke=False, **chat_options):
    """Route the synthetic questions once and share the verified evidence across answer arms."""
    settings = retriever.settings
    messages=[]
    capture=ScopeRouter(Capture(messages),model_name)
    for case in cases:
        capture.decide(case["question"],inventory(case["inventory"]),None)
    if smoke:
        actions=["clarify"]*len(messages)
    else:
        actions=classify(messages,model,tokenizer, **chat_options)

    class Decision:
        def generate_ollama_json(self,system,user,model,schema):
            assert messages[i][1]["content"]==user and messages[i][0]["content"]==system
            return json.dumps(dict(action=action))


    with (output/"retrieval.jsonl").open("w") as f:
        for i,(case,action) in enumerate(zip(cases,actions,strict=True)):
            app=RAG(settings,retriever=retriever,summarize_structured=False,
                    inventory_reference_time=clock,frozen_inventory=inventory(case["inventory"]))
            app.scope_router.client=Decision()
            out=app.ask(case["question"],top_k=settings.top_k)
            row=dict(id=case["id"],action=action,status=out["status"],answer=out["answer"],
                     version=out.get("parsed_query",{}).get("version"),citations=out["citations"],
                     affected=out["affected_cves"],candidates=out.get("unverified_cve_candidates",[]))
            assert set(row["affected"])=={c["vulnerability_id"] for c in row["citations"]}
            f.write(json.dumps(row)+"\n")
    print("Retrieval complete",len(cases),flush=True)


if __name__=="__main__" and "--smoke" in sys.argv:
    run_retrieval(None,None,"smoke",smoke=True)
