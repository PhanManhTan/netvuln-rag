"""Compare adapters on paired inputs and unordered sets, independently of weight serialization."""
import json

import pytest

from evaluation.adapter_comparison import STAGES, choose_example, paired_replies, weight_changes
from evaluation.bilingual import save
from evaluation.generation_validation import messages, prompt_digest


def test_unordered_sets_and_shared_stops(tmp_path):
    ids = ["CVE-2000-0001", "CVE-2000-0002"]
    case = dict(id="q", lang="en", split="dev", question="Which CVEs affect BIND 1.0?",
                inventory=None, expected=ids)
    evidence = dict(version="1.0", status="answered", citations=[
        dict(vulnerability_id=cid, url="https://nvd.nist.gov/vuln/detail/" + cid, source_id=f"S{i}")
        for i, cid in enumerate(ids, 1)])
    digest = prompt_digest(messages(case, evidence))
    trace = {"q": evidence, "stop": dict(status="out_of_scope")}
    cases = [case, {"id": "stop"}]
    for stage, order in zip(STAGES, (ids, ids[::-1]), strict=True):
        raw = json.dumps(dict(verdict="affected", answer=" ".join(order), affected_cves=order, asserted_cves=order))
        stopped = dict(id="stop", gate="out_of_scope", raw=None)
        prediction = dict(id="q", raw=raw, prompt_sha256=digest, gate=None)
        save(tmp_path / f"{stage}.jsonl", [stopped, prediction])
    save(tmp_path / "graded.jsonl", [dict(stage=s, id="q", valid=True, recovered=2, cited=0, exact=True)
                                     for s in STAGES])
    pair, = paired_replies(cases, trace, tmp_path)
    assert pair["raw_changed"] and not pair["set_changed"] and pair["delta"] == 0
    changed = dict(pair, id="changed", delta=-1)
    assert choose_example([pair, changed]) == changed
    save(tmp_path / "rag_sft_grpo.jsonl", [stopped, dict(prediction, prompt_sha256="other")])
    with pytest.raises(ValueError, match="Unmatched"):
        list(paired_replies(cases, trace, tmp_path))


def test_weight_comparison_counts_elements_in_corresponding_layers():
    torch = pytest.importorskip("torch")

    class TinyModel:
        def named_parameters(self):
            yield "layer.base.weight", torch.tensor([100.0])
            yield "layer.lora_A.default.weight", torch.tensor([0.0, 0.5])
            yield "layer.lora_A.grpo.weight", torch.tensor([0.0, 0.75])

    layer, = weight_changes(TinyModel())
    assert layer == dict(layer="layer.lora_A.weight", parameters=2, changed=1, max_absolute_change=0.25)
