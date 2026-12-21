"""Measure model outputs before and after deterministic evidence validation."""
import hashlib
import json
from pathlib import Path
import re

STAGES=("llm","rag","rag_sft","rag_sft_grpo")
ID=re.compile(r"\bCVE-\d{4}-\d{4,}\b",re.I)
URL=re.compile(r"https://nvd\.nist\.gov/vuln/detail/(CVE-\d{4}-\d{4,})\b",re.I)
TAG=re.compile(r"\[(S\d+)\]",re.I)
REF=re.compile(r"\b(CVE-\d{4}-\d{4,})\s*(?:\[(S\d+)\]|[<(\[]?https://nvd\.nist\.gov/vuln/detail/(CVE-\d{4}-\d{4,})\b)",re.I)


def rows(path):
    return list(map(json.loads,path.read_bytes().splitlines()))


def parse(text):
    try:
        clean=text.strip()
        fence=re.fullmatch(r"\x60{3}(?:json)?\s*(.*?)\s*\x60{3}",clean,re.S|re.I)
        reply=json.loads(fence[1] if fence else clean)
        if not isinstance(reply,dict) or not isinstance(reply["answer"],str) or not reply["answer"].strip():
            return None
        if reply["verdict"] not in ("affected","out_of_scope","insufficient_evidence"):
            return None
        for key in ("asserted_cves","affected_cves"):
            vals=reply[key]
            if not isinstance(vals,list) or any(not isinstance(v,str) or not ID.fullmatch(v) for v in vals):
                return None
            if len(set(v.upper() for v in vals))!=len(vals):
                return None
        return reply
    except (TypeError,ValueError,KeyError):
        return None


def grade(row,gold,labels,catalog):
    raw=row["raw"] or ""
    ids=set(ID.findall(raw.upper()))
    reply=parse(raw) if not row["gate"] else dict(verdict=row["gate"],asserted_cves=[],affected_cves=[],answer="")
    answer=reply["answer"] if reply else raw
    pairs=REF.findall(answer.upper())
    correct=[cid for cid,tag,urlid in pairs if (labels.get(tag) if tag else urlid)==cid and cid in gold["claims"]]
    refs=len(TAG.findall(answer))+len(re.findall(r"https?://",answer,re.I))
    body=URL.sub("",answer)
    mentions=set(ID.findall(body.upper()))
    actual=set(v.upper() for v in reply["affected_cves"]) if reply else set()
    claims=set(v.upper() for v in reply["asserted_cves"]) if reply else set()
    needed=set(gold["claims"])
    verdict=bool(reply and reply["verdict"]==gold["verdict"])
    exact=bool(verdict and actual==set(gold["ids"]) and claims==mentions==needed and ids==needed)
    cited=(set(correct)==needed and len(correct)==refs==len(ID.findall(body)))
    return dict(valid=bool(reply),verdict=verdict,exact=exact,strict=exact and cited and not row["clipped"],
                clipped=row["clipped"],gated=bool(row["gate"]),recovered=len(actual & set(gold["ids"])),
                required=len(gold["ids"]),links=refs,correct_links=len(correct),
                cited=len(set(correct)),needed=len(needed),raw_ids=len(ids),absent=len(ids-catalog),
                absent_ids=sorted(ids-catalog))


def summarize(items):
    def total(k):
        return sum(r[k] for r in items)
    def ratio(a,b):
        return round(total(a)/total(b),6) if total(b) else None
    keys="valid verdict exact strict clipped gated recovered required correct_links links cited needed raw_ids absent"
    return dict(n=len(items),**{k:total(k) for k in keys.split()},accuracy=round(total("exact")/len(items),6),
                citation_precision=ratio("correct_links","links"),citation_coverage=ratio("cited","needed"),
                absent_rate=ratio("absent","raw_ids"),affected_recall=ratio("recovered","required"))


def evaluate_saved(data,out,write=False):
    meta=json.loads((data/"catalog/manifest.json").read_bytes())
    catalog_file=(data/"catalog"/meta["file"]).read_bytes()
    assert hashlib.sha256(catalog_file).hexdigest()==meta["sha256"]
    catalog=set(catalog_file.decode().splitlines())
    assert len(catalog)==450599
    if (data/"gold.json").is_file():
        gold=json.loads((data/"gold.json").read_bytes())
    else:
        gold={r["id"]:dict(status="answered",ids=r["expected_cves"]) for r in rows(data/"qa/questions.jsonl")}
        for r in rows(data/"qa/controls.jsonl"):
            gold[r["id"]]=dict(status=r["expected_status"],ids=gold[r["gold_id"]]["ids"] if r["gold_id"] else [])
    run=json.loads((out/"run.json").read_bytes())
    application_only=run.get("application_only",False)
    test={} if application_only else {r["id"]:r for r in rows(data/"training/test.jsonl")}
    trace={r["id"]:r for r in rows(out/"retrieval.jsonl")}
    assert len(gold)==len(trace)==39 and set(gold)==set(trace) and len(test)==(0 if application_only else 96)
    report={"greenbone":{"status":"deferred","real_score":None},"application":{},"diagnostic":{}}
    details=[]
    prompts={}
    for stage in STAGES:
        raw=rows(out/(stage+".jsonl"))
        assert len(raw)==len(gold)+len(test) and {(r["suite"],r["id"]) for r in raw}==(
            {("application",k) for k in gold}|{("diagnostic",k) for k in test})
        for r in raw:
            key=r["id"]
            labels={}
            if stage!="llm":
                token=(r["suite"],key)
                assert prompts.setdefault(token,r.get("prompt_sha256"))==r.get("prompt_sha256")
            if r["suite"]=="application":
                rec=trace[key]
                expect=gold[key]
                target=dict(ids=expect["ids"],claims=expect["ids"],
                            verdict="affected" if expect["status"]=="answered" else expect["status"])
                if stage!="llm":
                    labels={c["source_id"]:c["vulnerability_id"] for c in rec["citations"]}
                    assert r["gate"]==(None if rec["status"]=="answered" else rec["status"])
                category="lists" if expect["status"]=="answered" else "abstentions"
            else:
                item=test[key]
                reply=json.loads(item["messages"][2]["content"])
                target=dict(ids=reply["affected_cves"],claims=reply["asserted_cves"],verdict=reply["verdict"])
                if stage!="llm":
                    labels=item["metadata"]["evidence_map"]
                category=item["metadata"]["category"]
            assert not r["gate"] or (r["suite"]=="application" and stage!="llm" and r["raw"] is None)
            result=grade(r,target,labels,catalog)
            details.append(dict(stage=stage,suite=r["suite"],id=key,category=category,**result))
        for suite in ("application","diagnostic"):
            selected=[r for r in details if r["stage"]==stage and r["suite"]==suite]
            if not selected:
                continue
            report[suite][stage]=dict(all=summarize(selected),by_category={
                c:summarize([r for r in selected if r["category"]==c]) for c in sorted({r["category"] for r in selected})})
    # Do not read labels when choosing the response. Check them only after rendering.
    validated=[]
    for key,rec in trace.items():
        refs=rec["citations"]
        ids=[c["vulnerability_id"] for c in refs]
        assert set(ids)==set(rec["affected"]) and len(set(ids))==len(ids)==len(rec["affected"])
        assert all(c["url"]=="https://nvd.nist.gov/vuln/detail/"+c["vulnerability_id"] for c in refs)
        assert set(ids).isdisjoint(c["vulnerability_id"] for c in rec["candidates"])
        correct=rec["status"]==gold[key]["status"] and set(ids)==set(gold[key]["ids"])
        validated.append(dict(id=key,correct=correct,hits=len(set(ids)&set(gold[key]["ids"])),links=len(ids)))
    report["verified_backend"]=dict(n=len(validated),correct=sum(r["correct"] for r in validated),
         correct_links=sum(r["hits"] for r in validated),links=sum(r["links"] for r in validated),
         required=sum(len(g["ids"]) for g in gold.values()),
         pending=sum(len(r["candidates"]) for r in trace.values()))
    if write:
        (out/"graded.jsonl").write_text("".join(json.dumps(r)+"\n" for r in details),encoding="utf8")
        (out/"summary.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf8")
    else:
        assert json.loads((out/"summary.json").read_bytes())==report
        assert rows(out/"graded.jsonl")==details
    return report


if __name__=="__main__" and "__file__" in globals():
    folder=Path(__file__).resolve().parent
    print(evaluate_saved(folder.parent,folder/"results")["verified_backend"])
