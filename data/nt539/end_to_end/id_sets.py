"""Score declared CVE sets independently of prose, citations, field order and presentation order."""
import json
from pathlib import Path
import re

PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def declared_ids(text):
    if not text:
        return None
    fence = re.fullmatch(r"\x60{3}(?:json)?\s*(.*?)\s*\x60{3}", text.strip(), re.I|re.S)
    try:
        obj = json.loads(fence[1] if fence else text)
    except ValueError:
        return None
    values = obj.get("affected_cves") if isinstance(obj, dict) else None
    if not isinstance(values,list) or any(not isinstance(x,str) or not PATTERN.fullmatch(x) for x in values):
        return None
    return {x.upper() for x in values}


def compare_sets(text, expected):
    ids = declared_ids(text)
    predicted = ids or set()
    gold = set(expected)
    return dict(readable=ids is not None, exact=ids==gold, hits=len(predicted & gold),
                missed=len(gold-predicted), extra=len(predicted-gold), required=len(gold))


def set_metrics(data, folder):
    def read(path):
        return list(map(json.loads, path.read_bytes().splitlines()))
    if (data/"gold.json").exists():
        gold = {k:v["ids"] for k,v in json.loads((data/"gold.json").read_bytes()).items()}
    else:
        gold = {r["id"]:r["expected_cves"] for r in read(data/"qa/questions.jsonl")}
        for r in read(data/"qa/controls.jsonl"):
            if r["gold_id"]:
                gold[r["id"]] = gold[r["gold_id"]]
    gold = {k:v for k,v in gold.items() if v}
    assert len(gold)==27
    report={}
    for name in ("llm","rag","rag_sft","rag_sft_grpo"):
        replies={r["id"]:r["raw"] for r in read(folder/(name+".jsonl")) if r["suite"]=="application"}
        metrics=[compare_sets(replies[k],v) for k,v in gold.items()]
        counts={k:sum(m[k] for m in metrics) for k in metrics[0]}
        counts["recall"]=round(counts["hits"]/counts["required"],6)
        report[name]=counts
    return report


if __name__=="__main__" and "__file__" in globals():
    base=Path(__file__).resolve().parent
    for folder in (base/"results",base/"shared_results"):
        print(folder.name,set_metrics(base.parent,folder))
