"""Build a single self-contained Kaggle notebook and its private launch metadata."""
import hashlib
import json
from pathlib import Path

HERE=Path(__file__).resolve().parent
BASE=HERE.parents[2]/"artifacts/nt539-public"
OUT=BASE/"end-kernel"
OUT.mkdir(exist_ok=True,parents=True)
cells=[]


def add(name,source,markdown=False):
    if not markdown and not source.startswith("%%"):
        compile(source,name,"exec")
    extra={} if markdown else {"outputs":[],"execution_count":None}
    cells.append(dict(id=name,cell_type="markdown" if markdown else "code",metadata={},
                      source=source.strip().splitlines(True),**extra))


add("overview","""# NT539 | End-to-end evaluation

Run all cells on one Kaggle T4 with the attached private inputs. Use the same Qwen2.5-1.5B-Instruct generator for all four arms. Compare no retrieval, RAG, RAG with SFT and RAG with SFT plus GRPO. No training or checkpoint selection occurs here.

* **Application** runs 18 release questions and 21 inventory and scope controls. The LLM-only arm receives the same question and synthetic observation without retrieval. The three RAG arms share one Qwen2.5 model for routing and generation, scope checks, hybrid search and release matching.
* **Optional diagnostic** uses the 96 previously examined questions from eight families. Only the three RAG conditions receive the supplied evidence. This measures generation with a fixed context.
* **Greenbone** is deferred. No demo finding is treated as a real scan.

This follow-up evaluates the 39 application cases by default. The original run used a separate router. The base routes once before the SFT and GRPO answer adapters are applied.""",True)
add("setup",'''from pathlib import Path
import hashlib, json, os, sys, subprocess, zipfile
INPUT=Path("/kaggle/input")
DATA=Path("/kaggle/temp/nt539")
OUT=Path("/kaggle/working/evaluation")
DATA.mkdir(parents=True,exist_ok=True)
OUT.mkdir(parents=True,exist_ok=True)
payload=next(INPUT.rglob("nt539-eval.bin"))
assert hashlib.sha256(payload.read_bytes()).hexdigest()=="DIGEST"
with zipfile.ZipFile(payload) as package:
    assert all((DATA/name).resolve().is_relative_to(DATA) for name in package.namelist())
    package.extractall(DATA)
print("Inputs verified. Greenbone deferred.")
def pip(*args):
    subprocess.run([sys.executable,"-m","pip",*args],check=True)
def run(name,*args):
    subprocess.run([sys.executable, str(DATA.parent/name),str(DATA),str(OUT),*map(str,args)],check=True)
APPLICATION_ONLY=True  # False also runs the original 96 diagnostics.
pip("install","-q","transformers==4.57.6","peft==0.17.1","qdrant-client==1.19.1","sentence-transformers>=5,<6","python-dotenv","pydantic>=2.11,<3")'''.replace("DIGEST",hashlib.sha256((BASE/"end-input/nt539-eval.bin").read_bytes()).hexdigest()))
add("lookup-method","""## 1. Route questions and retrieve evidence

The 322-record KB contains 2,518 indexed chunks. MiniLM document and query vectors were computed before upload. Rebuild an in-memory Qdrant collection, run the application parser, route with constrained decoding, fuse BM25 and dense rankings at k = 20 and evaluate every eligible version rule. Report candidates missing CPE separately. Gold labels are used only in the scoring step.""",True)
for name in ("retrieve","generate"):
    if name=="generate":
        add("arms","""## 2. Run four answer conditions

Generation uses greedy decoding, seed 539 and 1,600 new tokens for application lists or 320 for the shorter diagnostic. Keep model responses even when they fail validation. The two adapted conditions use the same parent SFT and the rank-8 deltas immediately before and after GRPO. The base and RAG base run before any adapter is loaded.""",True)
    add(name,"%%writefile /kaggle/temp/"+name+".py\n"+(HERE/(name+".py")).read_text())
add("run-shared",'''run("generate.py",INPUT,*(["--application-only"] if APPLICATION_ONLY else []))''')
add("metric-definitions","""## 3. Compare predictions

Accuracy requires a correct verdict and exact affected, asserted and prose IDs. Strict accuracy additionally requires every reference to be correct and no clipping. Citation precision divides correct links by attempted links. Coverage divides distinct correctly cited claims by required claims. The catalog miss rate counts CVE identifiers absent from 450,599 catalog entries, deduplicated per answer, including malformed text. Empty denominators are undefined. Metrics do not verify every sentence or patch status.

Separate the raw generation experiment from the common structured answer. The backend can render the matched records and URLs without asking the model to enumerate them again. Application abstentions from the scope gate count as decisions. Inspect the lists-only slice to remove that advantage.""",True)
add("audit",(HERE/"score.py").read_text().split('if __name__==')[0])
add("results",'''report=evaluate_saved(DATA,OUT,write=True)
import pandas as pd
for suite in ("application","diagnostic"):
    if not report[suite]:\n        continue\n    print(suite.title())
    for group in ["all",*next(iter(report[suite].values()))["by_category"]]:
        print(group)
        table={name:(v["all"] if group=="all" else v["by_category"][group]) for name,v in report[suite].items()}
        display(pd.DataFrame(table).T[["n","exact","accuracy","strict","citation_precision","citation_coverage",
                                        "absent","raw_ids","absent_rate","affected_recall","clipped","gated"]])
print("Verified backend",report["verified_backend"])
print("Greenbone",report["greenbone"])
print("Evaluation complete",flush=True)''')
notebook=dict(nbformat=4,nbformat_minor=5,metadata={"kernelspec":dict(name="python3",display_name="Python 3",language="python")},cells=cells)
name="nt539_evaluation.ipynb"
for dest in (HERE,OUT):
    (dest/name).write_bytes((json.dumps(notebook,indent=1)+"\n").encode())
metadata=dict(id="sukemcute/netvuln-nt539-end-to-end-20261221",title="NetVuln NT539 End to End 20261221",code_file=name,
              language="python",kernel_type="notebook",is_private=True,enable_gpu=True,enable_internet=True,
              dataset_sources=["sukemcute/netvuln-nt539-eval-input-20261221","sukemcute/netvuln-nt539-rank-deltas-20261221"],
              kernel_sources=["sukemcute/netvuln-nt539-english-pilot-20261221"],competition_sources=[],model_sources=[])
(OUT/"kernel-metadata.json").write_bytes((json.dumps(metadata,indent=2)+"\n").encode())
print(len(cells),"cells")
