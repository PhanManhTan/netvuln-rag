"""The demo must reuse the application's evidence and describe each reply correctly."""
import json

from evaluation.model_demo import attempt, chat_for, check, command, inputs, selected

CITED = [dict(source_id="S1", vulnerability_id="CVE-2024-0001", url="u"),
         dict(source_id="S2", vulnerability_id="CVE-2024-0002", url="u")]


def found(status="answered", intent="version_inventory", device=None):
    return dict(status=status, citations=CITED, device=device, parsed_query=dict(intent=intent, version="1.0"))


def test_inputs_use_the_observed_version_and_stop_other_questions():
    device = dict(device_id="WEB", product_id="nginx", version="1.24.0", component="nginx", observed_at="now")
    case, evidence = inputs("q", found(device=device))
    assert evidence == dict(version="1.24.0", citations=CITED)
    assert case["inventory"] == dict(device_id="WEB", product_id="nginx", version="1.24.0", component="nginx",
                                     running=True)
    assert inputs("q", found())[1]["version"] == "1.0"
    assert inputs("q", found(status="out_of_scope"))[1] is None
    assert inputs("q", found(intent="exact_cve"))[1] is None


def test_check_counts_copied_and_other_ids():
    ids = ["CVE-2024-0001", "CVE-2024-9999"]
    text = json.dumps(dict(verdict="affected", answer="x", asserted_cves=ids, affected_cves=ids))
    evidence = dict(version="1.0", citations=CITED)
    assert check(text, evidence) == dict(format="JSON", copied="1/2", other=1)
    assert check(text + '"', evidence)["format"] == "bad JSON"
    assert check(text, evidence, stopped=False)["format"] == "cut off"
    assert check(text, None) == dict(format="JSON", copied="no search", other=2)


def test_a_mode_runs_one_condition_and_all_runs_four():
    assert selected("sft") == ["sft"]
    assert selected("all") == ["llm", "rag", "sft", "grpo"]


def test_a_lost_connection_does_not_end_the_session(capsys):
    def fail(question):
        raise ConnectionError(question)

    attempt(fail, "q")
    assert "ConnectionError: q" in capsys.readouterr().out


def test_a_mode_can_be_typed_in_several_ways():
    for line in ("/mode sft", "mode sft", "--mode sft", "/sft", "sft", "SFT"):
        assert command(line) == ("sft", "")
    assert command("/sft Which CVEs affect BIND 9.18.41?") == ("sft", "Which CVEs affect BIND 9.18.41?")
    assert command("/mode rag q") == ("rag", "q")
    for line in ("", "/foo", "Which CVEs affect BIND 9.18.41?", "RAG là gì"):
        assert command(line) == (None, line)


def test_the_model_alone_has_its_own_prompt_and_answers_in_text():
    case, evidence = inputs("Which CVEs?", found())
    alone = chat_for("llm", dict(question="Which CVEs?"), None)
    assert alone[1]["content"] == "Which CVEs?"
    assert "JSON" not in alone[0]["content"] and "JSON" in chat_for("rag", case, evidence)[0]["content"]
    assert check("BIND has CVE-2024-9999.", None) == dict(format="text", copied="no search", other=1)
