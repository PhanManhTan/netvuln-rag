"""Keep the base prompt equal to the published one and the selection rule fixed before any run."""
import json

import pytest

from evaluation.generation_validation import (CITE, CONTRACT, PROMPTS, load_prompt, messages, system_prompt,
                                              token_limit)
from evaluation.prompt_comparison import DEFAULT_PROMPTS, MARGIN, choose, paired

EVIDENCE = dict(version="9.8p1", status="answered", citations=[
    dict(source_id="S1", vulnerability_id="CVE-2024-6387", severity="HIGH", published="2024-07-01",
         url="https://nvd.nist.gov/vuln/detail/CVE-2024-6387")])


def test_base_variant_is_the_built_in_rag_prompt():
    base = load_prompt("base")
    assert base["system"] == CONTRACT + CITE and "system_vi" not in base
    case = dict(id="a", question="Which CVEs affect OpenSSH 9.8p1?", inventory=None, lang="vi")
    assert messages(case, EVIDENCE, base) == messages(case, EVIDENCE)


def test_every_variant_keeps_the_four_key_contract():
    assert sorted(p.stem for p in PROMPTS.glob("*.json")) == sorted(DEFAULT_PROMPTS)
    for name in DEFAULT_PROMPTS:
        prompt = load_prompt(name)
        for text in (prompt["system"], prompt.get("system_vi", prompt["system"])):
            assert all(key in text for key in ("verdict", "answer", "asserted_cves", "affected_cves"))
            assert "[S" in text


def test_language_variants_change_only_vietnamese_questions():
    prompt = load_prompt("vi_system")
    english = dict(id="a", question="Which CVEs affect OpenSSH 9.8p1?", inventory=None, lang="en")
    vietnamese = {**english, "lang": "vi"}
    assert system_prompt(english, EVIDENCE, prompt) == CONTRACT + CITE
    assert system_prompt(vietnamese, EVIDENCE, prompt) == prompt["system_vi"] != CONTRACT + CITE
    # Without a language the variant would silently run as base, so it must stop.
    with pytest.raises(ValueError, match="depends on the language"):
        system_prompt({k: v for k, v in english.items() if k != "lang"}, EVIDENCE, prompt)
    assert system_prompt({"id": "a"}, EVIDENCE, load_prompt("once"))


def test_prompt_files_reject_unknown_fields(tmp_path, monkeypatch):
    import evaluation.generation_validation as module
    (tmp_path / "x.json").write_text(json.dumps(dict(id="x", change="c", system="s", user="u")))
    monkeypatch.setattr(module, "PROMPTS", tmp_path)
    with pytest.raises(ValueError, match="Unknown fields"):
        module.load_prompt("x")


def test_token_limit_grows_with_the_longest_supplied_list():
    assert token_limit([1, 52], 6144) == 6144
    assert token_limit([1, 3], 6144, per_id=100) == 812
    assert token_limit([52], 6144, per_id=100) == 5712
    assert token_limit([80], 6144, per_id=100) == 6144


def graded(strict, lang="en"):
    return [dict(id=f"q{i}", lang=lang, strict=s, exact=s, faithful=s, cited=int(s)) for i, s in enumerate(strict)]


def test_paired_counts_wins_and_losses_on_the_same_questions():
    base = graded([True, False, False, True])
    variant = graded([True, True, True, False])
    assert paired(variant, base) == dict(wins=2, losses=1, changed=3, wins_en=2, losses_en=1,
                                         wins_vi=0, losses_vi=0, net=1)
    with pytest.raises(ValueError, match="different questions"):
        paired(variant[:3], base)


def test_selection_keeps_base_below_the_declared_margin():
    def row(prompt, strict, net, stage="rag", faithful=0, clipped=0):
        return dict(stage=stage, prompt=prompt, strict=strict, net=net, faithful=faithful, clipped=clipped)

    assert choose([row("base", 80, 0), row("once", 80 + MARGIN - 1, MARGIN - 1)]) == "base"
    assert choose([row("base", 80, 0), row("once", 83, 3), row("legend", 84, 4)]) == "legend"
    assert choose([row("base", 80, 0), row("once", 83, 3, faithful=70), row("legend", 83, 3, faithful=71)]) == "legend"
    # rag_sft is diagnostic only and never changes the selection.
    assert choose([row("base", 80, 0), row("once", 90, 10, stage="rag_sft")]) == "base"
