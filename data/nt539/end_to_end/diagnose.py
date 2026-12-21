"""Post-run analysis of format failures. Never substitutes for the original scoring rule."""
from pathlib import Path
import json
import re


def inspect_mentions(data, out):
    pattern=re.compile(r"\bCVE-\d{4}-\d{4,}\b",re.I)
    def read(file):
        return list(map(json.loads,file.read_bytes().splitlines()))
    if (data/"gold.json").is_file():
        expected={k:set(v["ids"]) for k,v in json.loads((data/"gold.json").read_bytes()).items()}
    else:
        expected={r["id"]:set(r["expected_cves"]) for r in read(data/"qa/questions.jsonl")}
        for r in read(data/"qa/controls.jsonl"):
            expected[r["id"]]=expected.get(r["gold_id"],set())
    expected={k:v for k,v in expected.items() if v}
    graded={(r["stage"],r["id"]):r for r in read(out/"graded.jsonl") if r["suite"]=="application"}
    assert len(expected)==27
    result={}
    for name in ("llm","rag","rag_sft","rag_sft_grpo"):
        predictions={r["id"]:r["raw"] for r in read(out/(name+".jsonl")) if r["suite"]=="application"}
        counts=dict(valid_envelopes=0,exact_mention_sets=0,hits=0,extra=0,required=0)
        for key,required in expected.items():
            actual=set(pattern.findall((predictions[key] or "").upper()))
            counts["valid_envelopes"]+=int(graded[name,key]["valid"])
            counts["exact_mention_sets"]+=int(actual==required)
            counts["hits"]+=len(actual & required)
            counts["extra"]+=len(actual-required)
            counts["required"]+=len(required)
        counts["mention_recall"]=round(counts["hits"]/counts["required"],6)
        result[name]=counts
    return result


if __name__=="__main__" and "__file__" in globals():
    folder=Path(__file__).resolve().parent
    results=inspect_mentions(folder.parent,folder/"results")
    print(json.dumps(results,indent=2))
