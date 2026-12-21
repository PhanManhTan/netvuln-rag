"""Replay the actual P0 reward against paired greedy completions and archived training groups."""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT))
from training.p0_reward import facts, score

DATA = HERE.parent


def indexed(path):
    rows = list(map(json.loads,path.read_bytes().splitlines()))
    data = {r["id"]:r for r in rows}
    assert len(data)==len(rows)
    return data


def expected(row):
    ref=json.loads(row["messages"][-1]["content"])
    return ref["affected_cves"],ref["asserted_cves"],row["metadata"]["evidence_map"],facts(row)


def paired(targets, left, right):
    results={}
    for label,predictions in (("sft",left),("grpo",right)):
        scores={k:score(predictions[k]["raw"],*ref) for k,ref in targets.items()}
        values={k:row["reward"] for k,row in scores.items()}
        results[label]=dict(mean=round(sum(values.values())/len(values),6),
                            valid=sum(x["valid"] for x in scores.values()),
                            exact=sum(x["exact"] for x in scores.values()),by_question=values)
    a,b=results["sft"]["by_question"],results["grpo"]["by_question"]
    results.update(n=len(a),improved=sum(a[k]<b[k] for k in a),regressed=sum(a[k]>b[k] for k in a),
                   tied=sum(a[k]==b[k] for k in a),
                   changed_text=[k for k in a if left[k]["raw"]!=right[k]["raw"]])
    return results


def audit_reward():
    original=indexed(DATA/"training/train.jsonl")
    train=indexed(DATA/"p0/cases/varied.jsonl")
    pilot=DATA/"rank_pilot/results/qwen25"
    groups=json.loads((pilot/"groups.json").read_bytes())
    updates=[]
    for group in groups:
        row=train[group["id"]]
        reference=expected(row)
        scores=[score(text,*reference) for text in group["texts"]]
        assert len(scores)==4
        rewards=[s["reward"] for s in scores]
        assert all(abs(a-b)<1e-6 for a,b in zip(rewards,group["rewards"],strict=True))
        used=not group["clipped"] and len(set(rewards))>1
        assert used==("grad_norm" in group)
        updates.append(dict(id=group["id"],required=len(reference[0]),updated=used,rewards=rewards,
                            recovered=[len(reference[0])-g.get("missed",len(reference[0])) for g in scores]))
    probe={k:expected(v) for k,v in indexed(DATA/"p0/cases/probe.jsonl").items()}
    diagnostic={k:expected(v) for k,v in indexed(DATA/"training/test.jsonl").items()}
    analysis={"rollouts":updates,"updates":sum(r["updated"] for r in updates),
              "pilot":paired(probe,indexed(pilot/"r8.jsonl"),indexed(pilot/"grpo.jsonl"))}
    for path,key in [(HERE/"results","v1"),(HERE/"shared_results","v2")]:
        left=indexed(path/"rag_sft.jsonl")
        right=indexed(path/"rag_sft_grpo.jsonl")
        if key=="v1":
            analysis["diagnostic"]=paired(diagnostic,left,right)
        # Score the copying task against independently labeled IDs. The evidence map
        # supplies the source binding only, without filling in any missing model IDs.
        gold={k:r["expected_cves"] for k,r in indexed(DATA/"qa/questions.jsonl").items()}
        for k,r in indexed(DATA/"qa/controls.jsonl").items():
            if r["gold_id"]:
                gold[k]=gold[r["gold_id"]]
        trace=indexed(path/"retrieval.jsonl")
        targets={}
        for k,ids in gold.items():
            labels={c["source_id"]:c["vulnerability_id"] for c in trace[k]["citations"]}
            assert set(ids)==set(labels.values())
            targets[k]=(ids,ids,labels,{"scenario":"verified"})
        assert len(targets)==27
        analysis[key]=paired(targets,left,right)
    analysis["list_sizes"]={k:dict(sorted(Counter(map(len,items)).items())) for k,items in (
        ("initial",[r["metadata"]["gold_affected"] for r in original.values()]),
        ("continuation",[r["metadata"]["gold_affected"] for r in train.values()]),
        ("application",list(gold.values())))}
    return analysis


if __name__=="__main__":
    result=audit_reward()
    path=HERE/"shared_results/reward_audit.json"
    if "--write" in sys.argv:
        path.write_bytes((json.dumps(result,indent=2)+"\n").encode())
    assert json.loads(path.read_bytes())==json.loads(json.dumps(result))
    for key in ("pilot","diagnostic","v1","v2"):
        r=result[key]
        print(key, r["sft"]["mean"],r["grpo"]["mean"],r["improved"],r["tied"],r["regressed"])
