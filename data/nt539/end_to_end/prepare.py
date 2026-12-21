"""Build a private, minimal Kaggle input with public KB data and synthetic lab questions."""
import hashlib
import shutil
import json
import sys
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED

HERE = Path(__file__).resolve().parent
DATA = HERE.parent
ROOT = HERE.parents[2]
BASE = ROOT/"artifacts/nt539-public"
OUT = BASE/"end-input"
KB = ROOT/"artifacts/evaluation/nt539-online-20261221"
SRC = ROOT/"src"
sys.path[:0] = [str(ROOT),str(SRC)]
MODULES = """config.products config.settings data_pipeline.chunker data_pipeline.index
data_pipeline.nvd data_pipeline.process data_pipeline.schemas data_pipeline.vector_store
data_pipeline.versioning rag.generation.answers rag.generation.client rag.generation.pipeline
rag.generation.scope rag.generation.streaming rag.generation.structured_version_answer
rag.identifiers rag.inventory rag.query_routing rag.retrieval.bm25 rag.retrieval.models
rag.retrieval.parser rag.retrieval.retriever""".split()


def read(name):
    return [json.loads(x) for x in (DATA/name).read_bytes().splitlines()]


def lines(rows):
    return "".join(json.dumps(r,separators=(",",":"))+"\n" for r in rows).encode()


def prepare():
    import torch
    from sentence_transformers import SentenceTransformer
    from evaluation.benchmarks.retrieval_ranking_comparison import locate_model, ENCODERS
    torch.set_num_threads(4)
    OUT.mkdir(parents=True,exist_ok=True)
    cases = []
    gold = {}
    for r in read("qa/questions.jsonl"):
        cases.append(dict(id=r["id"],question=r["question"],inventory=None))
        gold[r["id"]] = dict(status="answered",ids=r["expected_cves"])
    for r in read("qa/controls.jsonl"):
        cases.append({k:r[k] for k in ("id","question","inventory")})
        gold[r["id"]] = dict(status=r["expected_status"],ids=gold[r["gold_id"]]["ids"] if r["gold_id"] else [])
    assert len(cases)==len(gold)==39
    questions = list(dict.fromkeys(r["question"] for r in cases))
    model = SentenceTransformer(str(locate_model(*ENCODERS["MiniLM"][:2],
                                [ROOT/"artifacts/index/version-gold-embedding-cache"])),
                                local_files_only=True,device="cpu")
    embeddings = model.encode(questions,normalize_embeddings=True).tolist()
    payload = OUT/"nt539-eval.bin"
    with ZipFile(payload,"w",compression=ZIP_DEFLATED,compresslevel=5) as z:
        for module in MODULES:
            path = module.replace(".","/")+".py"
            z.write(SRC/path,"src/"+path)
        for package in ("config","collector","data_pipeline","rag","rag/generation","rag/retrieval"):
            z.writestr("src/"+package+"/__init__.py","")
        for path in ("config/products.version-gold.json","rag/generation/prompts.json"):
            z.write(SRC/path,"src/"+path)
        z.write(ROOT/"collector/models.py","src/collector/models.py")
        z.write(KB/"points.json","points.json")
        folder = KB/"replay/processed"
        manifest = json.loads((folder/"manifest.json").read_bytes())
        manifest["chunking"]["tokenizer"] = ENCODERS["MiniLM"][0]
        z.writestr("processed/manifest.json",json.dumps(manifest))
        for product in manifest["products"]:
            for key in ("structured_path","chunks_path"):
                path = product[key]
                assert (folder/path).resolve().is_relative_to(folder.resolve())
                z.write(folder/path,"processed/"+path)
        z.writestr("questions.jsonl",lines(cases))
        z.writestr("gold.json",json.dumps(gold))
        z.writestr("vectors.json",json.dumps(dict(zip(questions,embeddings,strict=True))))
        for path in ("catalog/all_cve_ids.txt","catalog/manifest.json","training/test.jsonl"):
            z.write(DATA/path,path)
        demo = ROOT/"data/benchmarks/rag-greenbone/demo"
        for file in ("greenbone.xml","manifest.json"):
            z.write(demo/file,"demo/"+file)
        import csv
        with (demo/"gold.csv").open(encoding="utf-8-sig") as f:
            z.writestr("demo/gold.jsonl",lines({k:r[k] for k in ("device_id","cve_id","label")} for r in csv.DictReader(f)))
        z.write(HERE/"aws_check.json","aws_check.json")
    meta = dict(id="sukemcute/netvuln-nt539-eval-input-20261221",title="NetVuln NT539 Eval Input 20261221",
                licenses=[dict(name="other")])
    (OUT/"dataset-metadata.json").write_text(json.dumps(meta))
    print(payload.stat().st_size,hashlib.sha256(payload.read_bytes()).hexdigest())


if __name__=="__main__":
    if "--rebuild" in sys.argv:
        prepare()
    else:
        OUT.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(HERE/"frozen-input.zip",OUT/"nt539-eval.bin")
        shutil.copyfile(HERE/"dataset-metadata.json",OUT/"dataset-metadata.json")
        print("Restored the original Kaggle data package",OUT)
