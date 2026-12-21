"""Verify Kaggle outputs before importing a scored run and publishing the notebook summary."""
import hashlib
import json
from pathlib import Path
from shutil import copyfile
import sys
from zipfile import ZipFile

from score import evaluate_saved, rows, STAGES
from diagnose import inspect_mentions

HERE=Path(__file__).resolve().parent
DATA=HERE.parent
RESULTS=HERE/"results"
NAMES=("LLM only","RAG + LLM","RAG + SFT","RAG + SFT + GRPO")


def pct(x):
    return "undefined" if x is None else f"{x*100:.2f}%"


def table(report,suite,category="all"):
    lines=["| Condition | Exact | Accuracy | Strict | Citation precision | Citation coverage | Catalog misses / IDs |",
           "| --- | ---: | ---: | ---: | ---: | ---: | ---: |"]
    for arm,label in zip(STAGES,NAMES,strict=True):
        summary=report[suite][arm]
        m=summary["all"] if category=="all" else summary["by_category"][category]
        lines.append(f"| {label} | {m['exact']}/{m['n']} | {pct(m['accuracy'])} | {m['strict']}/{m['n']} | "
                     f"{pct(m['citation_precision'])} | {pct(m['citation_coverage'])} | "
                     f"{m['absent']}/{m['raw_ids']} |")
    return "\n".join(lines)


def render(report):
    backend=report["verified_backend"]
    return "\n\n".join(["## Recorded Kaggle results",
        "This summary was regenerated offline from the downloaded predictions. The model columns precede backend fallback.",
        "### Application including scope controls",table(report,"application"),
        "### Answerable application lists",table(report,"application","lists"),
        f"The common backend got {backend['correct']}/{backend['n']} statuses and confirmed sets right. "
        f"It returned {backend['correct_links']}/{backend['required']} required cited occurrences, with "
        f"{backend['pending']} candidate occurrences kept separate. The generator can omit a match even after retrieval found it.",
        "### Fixed-evidence generation diagnostic",table(report,"diagnostic"),
        "Greenbone is deferred. No scanner score is included."])


def audit(folder):
    report=evaluate_saved(DATA,folder)
    run=json.loads((folder/"run.json").read_bytes())
    assert run["model"]=="Qwen/Qwen2.5-1.5B-Instruct" and run["top_k"]==20 and run["seed"]==539
    parent=json.loads((DATA/"rank_pilot/results/qwen25/run.json").read_bytes())["parent"]
    adapters=json.loads((DATA/"rank_pilot/results/adapters.json").read_bytes())
    assert run["parent"]==parent
    for name in ("r8","grpo"):
        assert run["adapters"][name]==next(iter(adapters.values()))[f"ranks/{name}/r8/adapter_model.safetensors"]["sha256"]
    with ZipFile(HERE/"frozen-input.zip") as z:
        assert z.testzip() is None
        for name in ("training/test.jsonl","catalog/all_cve_ids.txt"):
            assert z.read(name)==(DATA/name).read_bytes()
        questions=list(map(json.loads,z.read("questions.jsonl").splitlines()))
        active=rows(DATA/"qa/questions.jsonl")+rows(DATA/"qa/controls.jsonl")
        assert [(x["id"],x["question"],x["inventory"]) for x in questions]==[
            (x["id"],x["question"],x.get("inventory")) for x in active]
    trace=rows(folder/"retrieval.jsonl")
    assert len(trace)==39 and len({r["id"] for r in trace})==39
    for r in trace:
        for c in r["citations"]:
            assert f"[{c['source_id']}] {c['vulnerability_id']} |" in r["answer"]
            assert c["url"] in r["answer"]
    return report


def install(folder):
    report=audit(folder)
    RESULTS.mkdir(exist_ok=True)
    for name in ["run.json","retrieval.jsonl","summary.json","graded.jsonl",*[x+".jsonl" for x in STAGES]]:
        copyfile(folder/name,RESULTS/name)
    notebook=HERE/"nt539_evaluation.ipynb"
    doc=json.loads(notebook.read_bytes())
    assert hashlib.sha256((HERE/"frozen-input.zip").read_bytes()).hexdigest() in "".join(doc["cells"][1]["source"])
    diagnostic=inspect_mentions(DATA,RESULTS)
    (RESULTS/"mentions.json").write_bytes((json.dumps(diagnostic,indent=2)+"\n").encode())
    lines=["### Format-independent check after the run", "",
           "The application prompt specified arrays for the two ID fields but left the type of answer implicit. The original scorer expects a nonempty string. All 27 list replies from each RAG condition failed the envelope check. Several use arrays of objects. The original scores above are unchanged.", "",
           "The table counts raw ID mentions regardless of JSON validity. It includes identifiers in URLs and does not establish whether the model actually asserted a claim or linked it correctly.", "",
           "| Arm | Valid envelopes / 27 | Exact ID sets / 27 | Matching IDs / 587 | Extra IDs | Recall |",
           "| --- | ---: | ---: | ---: | ---: | ---: |"]
    for name,label in zip(STAGES,NAMES,strict=True):
        r=diagnostic[name]
        lines.append(f"| {label} | {r['valid_envelopes']} | {r['exact_mention_sets']} | {r['hits']} | {r['extra']} | {pct(r['mention_recall'])} |")
    snapshot=render(report)+"\n\n"+"\n".join(lines)
    doc["cells"]=[cell for cell in doc["cells"] if cell["id"] not in ("saved-results","diagnostics")]
    review=(HERE/"diagnose.py").read_text().split("if __name__==")[0]
    review+="\n# Offline follow-up added after the Kaggle run. No model is called.\ndisplay(pd.DataFrame(inspect_mentions(DATA,OUT)).T)\n"
    doc["cells"].append(dict(cell_type="code",id="diagnostics",source=review.splitlines(True),
                              metadata={},outputs=[],execution_count=None))
    doc["cells"].append(dict(cell_type="markdown",id="saved-results",metadata={},source=snapshot.splitlines(True)))
    notebook.write_bytes((json.dumps(doc,indent=1)+"\n").encode())
    readme=HERE/"README.md"
    text=readme.read_text(encoding="utf8")
    header="## What is compared?"
    text=text.split("## Recorded Kaggle results")[0].split(header)[0]+snapshot+"\n\n"+header+text.split(header)[1]
    readme.write_bytes(text.encode())
    print(snapshot)


if __name__=="__main__":
    if len(sys.argv)==2:
        install(Path(sys.argv[1]))
    else:
        assert inspect_mentions(DATA,RESULTS)==json.loads((RESULTS/"mentions.json").read_bytes())
        print(render(audit(RESULTS)))
