"""Measure compact complete answers with the tokenizer used by the Qwen2.5 Kaggle run."""
import hashlib
import json
from pathlib import Path

from tokenizers import Tokenizer

HERE = Path(__file__).resolve().parent
OUT = HERE/"results"
path = HERE.parents[2]/"artifacts/nt539-public/q25-tokenizer.json"
tokenizer = Tokenizer.from_file(str(path))


def length(ids):
    prose = " ".join(f"{cid} [S{i}]" for i,cid in enumerate(ids,1))
    answer = dict(verdict="affected",answer=prose,asserted_cves=ids,affected_cves=ids)
    text = json.dumps(answer,separators=(",",":"))
    return len(tokenizer.encode(text,add_special_tokens=False).ids)+1  # include EOS


result = dict(tokenizer_sha256=hashlib.sha256(path.read_bytes()).hexdigest(), max_new_tokens=480, cases=[])
for row in map(json.loads,(OUT/"pipeline.jsonl").read_bytes().splitlines()):
    ids = row["affected"]
    if ids:
        result["cases"].append(dict(id=row["id"],count=len(ids),whole=length(ids),
                                    four=[length(ids[i:i+4]) for i in range(0,len(ids),4)]))
(OUT/"budget.json").write_bytes((json.dumps(result,indent=2)+"\n").encode())
print([r["whole"] for r in result["cases"]])
print("Maximum batch length",max(max(r["four"]) for r in result["cases"]))
